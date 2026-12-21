package vmtest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeVM answers the import, force_flush and export calls seedWithinDeadline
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
// empty error label VictoriaMetrics does not store, in the shape obs's
// encodeSeries writes.
func twoSeriesSeed() []byte {
	var b strings.Builder
	for i := 3; i >= 1; i-- {
		ts := 1_700_000_000_000 - i*10_000
		fmt.Fprintf(&b, "rasputin_signin_door_requests_total{nodeId=%q,door=%q} %d %d\n", "cp-func", "home", i, ts)
		fmt.Fprintf(&b, "rasputin_identity_user_events_total{nodeId=%q,event=%q,error=%q} 1 %d\n", "cp-func", "login", "", ts)
	}
	return []byte(b.String())
}

var (
	doorSeries  = map[string]string{"__name__": "rasputin_signin_door_requests_total", "nodeId": "cp-func", "door": "home"}
	loginSeries = map[string]string{"__name__": "rasputin_identity_user_events_total", "nodeId": "cp-func", "event": "login"}
)

// The gate holds until every seeded series has every sample: an answer with
// one sample of one series (the TC-1052-23 flake) and an answer short of one
// sample are both refused; it asks VM to flush and matches every seeded name.
func TestSeed_WaitsForEverySampleOfEverySeries(t *testing.T) {
	f := &fakeVM{answers: []string{
		exportLine(loginSeries, 1),
		exportLine(loginSeries, 3) + exportLine(doorSeries, 2),
		exportLine(doorSeries, 3) + exportLine(loginSeries, 1) + exportLine(loginSeries, 2),
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	body := twoSeriesSeed()

	if err := seedWithinDeadline(srv.Client(), srv.URL, body, 5*time.Second, time.Millisecond); err != nil {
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
	want := `{__name__=~"rasputin_identity_user_events_total|rasputin_signin_door_requests_total"}`
	if got := f.exportArgs[0].Get("match[]"); got != want {
		t.Errorf("export match[] = %q, want %q", got, want)
	}
}

// A seed that never becomes whole fails at the deadline, naming what never
// happened and the series that is short.
func TestSeed_DeadlineNamesTheShortSeries(t *testing.T) {
	f := &fakeVM{answers: []string{exportLine(loginSeries, 3) + exportLine(doorSeries, 1)}}
	srv := httptest.NewServer(f)
	defer srv.Close()

	err := seedWithinDeadline(srv.Client(), srv.URL, twoSeriesSeed(), 20*time.Millisecond, time.Millisecond)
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
func TestSeed_RefusedImportFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusBadRequest)
	}))
	defer srv.Close()
	err := seedWithinDeadline(srv.Client(), srv.URL, twoSeriesSeed(), time.Minute, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("err = %v, want the import's HTTP 400", err)
	}
}

// A seed line is read back to the labels its Go-quoted writer put in, and a
// line the gate cannot count is refused before anything is sent.
func TestSampleLabels(t *testing.T) {
	got, err := sampleLabels(`rasputin_x{nodeId="cp-1",msg="a \"b\"\\c\n"} 1e9 1700000000000`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"__name__": "rasputin_x", "nodeId": "cp-1", "msg": "a \"b\"\\c\n"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("labels = %v, want %v", got, want)
	}
	for _, bad := range []string{
		`rasputin_x 1 2`,             // no label set
		`rasputin_x{a="1"`,           // unterminated
		`rasputin_x{a=1} 1 2`,        // unquoted value
		`rasputin_x{a="1"b="2"} 1 2`, // no separator
		`rasputin_x{a="1"} 1`,        // no timestamp
		`{a="1"} 1 2`,                // no name
	} {
		if _, err := sampleLabels(bad); err == nil {
			t.Errorf("sampleLabels(%q) accepted", bad)
		}
	}
	if _, err := seededSampleCounts([]byte("\n\n")); err == nil {
		t.Error("an empty seed was accepted")
	}
}
