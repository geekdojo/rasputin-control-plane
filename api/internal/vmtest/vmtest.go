// Package vmtest seeds VictoriaMetrics for the functional dashboard tests,
// and holds the panels' queries back until the whole seed is searchable
// (geekdojo/geekdojo-brain#1052, the TC-1052-23 flake). It is test support
// only: tests import it; nothing in a shipped binary does.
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
package vmtest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// seedWithin bounds only how long VictoriaMetrics may take to make an
// accepted import searchable; the outcome is decided by the export answer.
const seedWithin = 90 * time.Second

// Seed imports body into the VictoriaMetrics at base, and returns once every
// series in it is searchable with every one of its samples. body is
// Prometheus text, one `name{label="value",...} value timestamp` line per
// sample, label values quoted as Go quotes them (strconv.Quote, %q), which is
// how obs's encoders and the tests' own fmt lines write them.
func Seed(t testing.TB, base string, body []byte) {
	t.Helper()
	if err := seedWithinDeadline(&http.Client{Timeout: 10 * time.Second}, base, body, seedWithin, 500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
}

func seedWithinDeadline(c *http.Client, base string, body []byte, within, poll time.Duration) error {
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
// by seriesKey.
func seededSampleCounts(body []byte) (map[string]int, error) {
	out := map[string]int{}
	for _, line := range strings.Split(string(body), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		labels, err := sampleLabels(line)
		if err != nil {
			return nil, fmt.Errorf("seed line %q: %w", line, err)
		}
		out[seriesKey(labels)]++
	}
	if len(out) == 0 {
		return nil, errors.New("seed body holds no samples")
	}
	return out, nil
}

// sampleLabels reads one seed line, `name{k="v",...} value timestamp`, and
// returns its labels with the name as __name__. A label value is the inverse
// of strconv.Quote, the quoting every seed writer uses.
func sampleLabels(line string) (map[string]string, error) {
	brace := strings.IndexByte(line, '{')
	if brace <= 0 {
		return nil, errors.New("no label set")
	}
	labels := map[string]string{"__name__": line[:brace]}
	rest := line[brace+1:]
	for !strings.HasPrefix(rest, "}") {
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			return nil, errors.New("a label has no name or the label set is unterminated")
		}
		q, err := strconv.QuotedPrefix(rest[eq+1:])
		if err != nil {
			return nil, fmt.Errorf("label %s: value is not quoted", rest[:eq])
		}
		v, _ := strconv.Unquote(q) // QuotedPrefix returned a valid quoted string
		labels[rest[:eq]] = v
		rest = rest[eq+1+len(q):]
		if r, ok := strings.CutPrefix(rest, ","); ok {
			rest = r
		} else if !strings.HasPrefix(rest, "}") {
			return nil, errors.New("the label set is unterminated")
		}
	}
	if len(strings.Fields(rest[1:])) != 2 {
		return nil, errors.New("needs a value and a timestamp")
	}
	return labels, nil
}

// seriesKey renders labels canonically. A label with an empty value is no
// label at all to VictoriaMetrics, so it is left out, as VM leaves it out of
// the series it stores.
func seriesKey(labels map[string]string) string {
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
		got[seriesKey(row.Metric)] += len(row.Timestamps)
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
