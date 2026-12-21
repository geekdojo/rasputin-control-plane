package obs

// Seeding VictoriaMetrics for the functional dashboard tests, and the gate
// that holds the panels' queries back until the whole seed is searchable
// (geekdojo/geekdojo-brain#1052, the TC-1052-23 flake).
//
// One import is not searchable all at once on the pinned v1.103.0:
// /api/v1/import/prometheus reads the body in blocks, one Read each
// (lib/protoparser/common/lines_reader.go), hands them to concurrent workers
// (lib/protoparser/prometheus/stream), and each worker's rows land in a
// round-robin raw-rows shard that is "not visible for search" until that
// shard is flushed, up to pendingRowsFlushInterval (2s) later
// (lib/storage/partition.go). So a gate that sees one sample of one series
// says nothing about the rest, and a rate() panel, which needs two samples in
// its window, can still come back empty.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// vmSeedWithin bounds only how long VictoriaMetrics may take to make an
// accepted import searchable; the outcome is decided by the export answer.
const vmSeedWithin = 90 * time.Second

// seedVM imports body, Prometheus text with a timestamp on every line, into
// the VictoriaMetrics at base, and returns once every series in it is
// searchable with every one of its samples.
func seedVM(t *testing.T, base string, body []byte) {
	t.Helper()
	if err := seedVMWithin(&http.Client{Timeout: 10 * time.Second}, base, body, vmSeedWithin, 500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
}

func seedVMWithin(c *http.Client, base string, body []byte, within, poll time.Duration) error {
	want, err := seededSampleCounts(body)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for k := range want {
		names[k[:strings.IndexByte(k, '{')]] = true
	}
	var alt []string
	for n := range names {
		alt = append(alt, n)
	}
	sort.Strings(alt)

	resp, err := c.Post(base+"/api/v1/import/prometheus", "text/plain", strings.NewReader(string(body)))
	if err != nil {
		return fmt.Errorf("seed VM: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("seed VM: HTTP %d", resp.StatusCode)
	}

	// /api/v1/export returns raw samples with every label, __name__ included,
	// and does not go through the rollup result cache (ExportHandler,
	// app/vmselect/prometheus), so a partial answer cannot be served back.
	exportURL := base + "/api/v1/export?" + url.Values{
		"match[]": {`{__name__=~"` + strings.Join(alt, "|") + `"}`},
	}.Encode()
	deadline := time.Now().Add(within)
	var last string
	for {
		// A speed-up only, never the gate: the pinned v1.103.0 documents
		// /internal/force_flush as flushing in-memory buffers to searchable
		// parts. The gate is the export answer below.
		if r, err := c.Get(base + "/internal/force_flush"); err == nil {
			_ = r.Body.Close()
		}
		r, err := c.Get(exportURL)
		if err == nil {
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if r.StatusCode != http.StatusOK {
				last = fmt.Sprintf("export HTTP %d: %.300s", r.StatusCode, b)
			} else if missing := missingSamples(b, want); missing == "" {
				return nil
			} else {
				last = missing
			}
		} else {
			last = err.Error()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("VictoriaMetrics never made all %d seeded series searchable with every sample within %s (last: %.400s)",
				len(want), within, last)
		}
		time.Sleep(poll)
	}
}

// seededSampleCounts returns how many samples body holds per series, keyed
// by vmSeriesKey. Each line is `name{labels} value timestamp`, the shape
// encodeSeries writes; the labels are read by parseLabels.
func seededSampleCounts(body []byte) (map[string]int, error) {
	out := map[string]int{}
	for _, line := range strings.Split(string(body), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		brace := strings.IndexByte(line, '{')
		if brace <= 0 {
			return nil, fmt.Errorf("seed line %q has no label set", line)
		}
		labels, rest, err := parseLabels(line[brace+1:])
		if err != nil {
			return nil, fmt.Errorf("seed line %q: %w", line, err)
		}
		if len(strings.Fields(rest)) != 2 {
			return nil, fmt.Errorf("seed line %q needs a value and a timestamp", line)
		}
		labels["__name__"] = line[:brace]
		out[vmSeriesKey(labels)]++
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("seed body holds no samples")
	}
	return out, nil
}

// vmSeriesKey renders labels canonically. A label with an empty value is no
// label at all to VictoriaMetrics, so it is left out, as VM leaves it out of
// the series it stores.
func vmSeriesKey(labels map[string]string) string {
	var ks []string
	for k, v := range labels {
		if k != "__name__" && v != "" {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	var b strings.Builder
	b.WriteString(labels["__name__"])
	b.WriteByte('{')
	for i, k := range ks {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k + "=" + strconv.Quote(labels[k]))
	}
	b.WriteByte('}')
	return b.String()
}

// missingSamples compares an /api/v1/export answer with the seeded counts.
// It returns "" when every seeded series is there with every sample, and
// otherwise names the first series that is not.
func missingSamples(export []byte, want map[string]int) string {
	got := map[string]int{}
	for _, line := range strings.Split(string(export), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row struct {
			Metric     map[string]string `json:"metric"`
			Timestamps []int64           `json:"timestamps"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return fmt.Sprintf("export line %.200q: %v", line, err)
		}
		// VM may split one series over several lines; the counts add up.
		got[vmSeriesKey(row.Metric)] += len(row.Timestamps)
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if got[k] != want[k] {
			return fmt.Sprintf("%s has %d of %d samples (%d of %d series complete)", k, got[k], want[k], complete(got, want), len(want))
		}
	}
	return ""
}

func complete(got, want map[string]int) int {
	n := 0
	for k, w := range want {
		if got[k] == w {
			n++
		}
	}
	return n
}

// fakeVM answers the import, force_flush and export calls seedVMWithin
// makes. export returns the n-th answer on the n-th export call, the last
// one from then on.
type fakeVM struct {
	imported   string
	flushes    int
	exportArgs []url.Values
	answers    []string
}

func (f *fakeVM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/import/prometheus":
		b, _ := io.ReadAll(r.Body)
		f.imported = string(b)
		w.WriteHeader(http.StatusNoContent)
	case "/internal/force_flush":
		f.flushes++
	case "/api/v1/export":
		f.exportArgs = append(f.exportArgs, r.URL.Query())
		_, _ = io.WriteString(w, f.answers[min(len(f.exportArgs), len(f.answers))-1])
	default:
		http.NotFound(w, r)
	}
}

// exportLine renders one /api/v1/export line holding n samples.
func exportLine(metric map[string]string, n int) string {
	row := struct {
		Metric     map[string]string `json:"metric"`
		Values     []float64         `json:"values"`
		Timestamps []int64           `json:"timestamps"`
	}{Metric: metric}
	for i := 0; i < n; i++ {
		row.Values = append(row.Values, 1)
		row.Timestamps = append(row.Timestamps, int64(i)*10000)
	}
	b, _ := json.Marshal(row)
	return string(b) + "\n"
}

// twoSeriesSeed is three samples each of a door counter and a series whose
// empty error label VictoriaMetrics does not store.
func twoSeriesSeed() []byte {
	var b []byte
	for i := 3; i >= 1; i-- {
		b = append(b, encodeSeries("cp-func", time.UnixMilli(int64(1_700_000_000_000-i*10_000)), []Series{
			{Name: MetricSigninDoorRequests, Labels: []Label{{Name: "door", Value: "home"}}, Value: float64(i)},
			{Name: MetricIdentityUserEvents, Labels: []Label{{Name: "event", Value: "login"}, {Name: "error", Value: ""}}, Value: 1},
		})...)
	}
	return b
}

var (
	doorSeries  = map[string]string{"__name__": "rasputin_" + MetricSigninDoorRequests, "nodeId": "cp-func", "door": "home"}
	loginSeries = map[string]string{"__name__": "rasputin_" + MetricIdentityUserEvents, "nodeId": "cp-func", "event": "login"}
)

// The gate holds until every seeded series has every sample: an answer with
// one sample of one series (the TC-1052-23 flake) and an answer short of one
// sample are both refused; it asks VM to flush and matches every seeded name.
func TestSeedVM_WaitsForEverySampleOfEverySeries(t *testing.T) {
	f := &fakeVM{answers: []string{
		exportLine(loginSeries, 1),
		exportLine(loginSeries, 3) + exportLine(doorSeries, 2),
		exportLine(doorSeries, 3) + exportLine(loginSeries, 1) + exportLine(loginSeries, 2),
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	body := twoSeriesSeed()

	if err := seedVMWithin(srv.Client(), srv.URL, body, 5*time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if f.imported != string(body) {
		t.Errorf("VM was sent %q, want the seed body", f.imported)
	}
	if len(f.exportArgs) != 3 {
		t.Errorf("returned after %d export answers, want 3 (the first two are partial)", len(f.exportArgs))
	}
	if f.flushes < len(f.exportArgs) {
		t.Errorf("force_flush called %d times for %d polls", f.flushes, len(f.exportArgs))
	}
	want := `{__name__=~"rasputin_` + MetricIdentityUserEvents + `|rasputin_` + MetricSigninDoorRequests + `"}`
	if got := f.exportArgs[0].Get("match[]"); got != want {
		t.Errorf("export match[] = %q, want %q", got, want)
	}
}

// A seed that never becomes whole fails at the deadline, naming what never
// happened and the series that is short.
func TestSeedVM_DeadlineNamesTheShortSeries(t *testing.T) {
	f := &fakeVM{answers: []string{exportLine(loginSeries, 3) + exportLine(doorSeries, 1)}}
	srv := httptest.NewServer(f)
	defer srv.Close()

	err := seedVMWithin(srv.Client(), srv.URL, twoSeriesSeed(), 20*time.Millisecond, time.Millisecond)
	if err == nil {
		t.Fatal("a seed VM never served whole was accepted")
	}
	for _, want := range []string{"never made all 2 seeded series searchable", `door="home"`, "1 of 3 samples"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
}

// A refused import fails at once, before any wait.
func TestSeedVM_RefusedImportFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusBadRequest)
	}))
	defer srv.Close()
	err := seedVMWithin(srv.Client(), srv.URL, twoSeriesSeed(), time.Minute, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("err = %v, want the import's HTTP 400", err)
	}
}
