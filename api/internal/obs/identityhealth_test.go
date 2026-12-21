package obs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// testIdentityStates stands in for identitystate.States, which obs does not
// import; cmd/rasputin-api wires the real list.
var testIdentityStates = []string{"ready", "starting", "database-down", "failed"}

const goodMetrics = `keycloak_user_events_total{event="login",error="",realm="rasputin"} 3
jvm_memory_used_bytes{area="heap",id="eden"} 100
agroal_active_count{datasource="default"} 1
`

// fakeIdentityReading answers st/err, counting calls.
type fakeIdentityReading struct {
	mu    sync.Mutex
	st    IdentityState
	err   error
	calls atomic.Int32
}

func (f *fakeIdentityReading) State(context.Context) (IdentityState, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st, f.err
}

func (f *fakeIdentityReading) set(st IdentityState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.st = st
}

// fakeMemory answers series/err, counting calls.
type fakeMemory struct {
	series []Series
	err    error
	calls  atomic.Int32
}

func (f *fakeMemory) Memory(context.Context) ([]Series, error) {
	f.calls.Add(1)
	return f.series, f.err
}

type identityRig struct {
	s       *IdentityHealthSink
	inner   *captureSink
	reading *fakeIdentityReading
	metrics *fakeMetrics
	memory  *fakeMemory
	w       *recordingWriter
	log     *logRecords
}

// newIdentityRig is a sink over fakes: ready, a good scrape, memory, a size
// of 4096 and no gauges; edit changes the deps before the sink is built.
func newIdentityRig(t *testing.T, edit func(*IdentityHealthDeps)) identityRig {
	t.Helper()
	g := identityRig{
		inner:   &captureSink{},
		reading: &fakeIdentityReading{st: IdentityState{Name: "ready", Ready: true}},
		metrics: &fakeMetrics{body: goodMetrics},
		memory: &fakeMemory{series: []Series{{Name: MetricIdentityMemoryBytes,
			Labels: []Label{{"process", "service"}, {"kind", "current"}}, Value: 5e8}}},
		w:   &recordingWriter{},
		log: &logRecords{},
	}
	d := IdentityHealthDeps{
		State: g.reading, States: testIdentityStates, Metrics: g.metrics, Memory: g.memory,
		DataBytes: func() (uint64, error) { return 4096, nil }, Writer: g.w, SelfNodeID: testSelf,
		Now: func() time.Time { return testNow }, Log: slog.New(g.log),
	}
	if edit != nil {
		edit(&d)
	}
	s, err := NewIdentityHealthSink(g.inner, d)
	if err != nil {
		t.Fatal(err)
	}
	g.s = s
	return g
}

func (g identityRig) trigger(t *testing.T) {
	t.Helper()
	if err := g.s.Write(context.Background(), &proto.MetricsEvt{NodeID: testSelf, Ts: testNow, Metrics: map[string]float64{"cpu_percent": 1}}); err != nil {
		t.Fatal(err)
	}
	g.s.Wait()
}

// last is the last WriteSeries call's series.
func (g identityRig) last(t *testing.T) []Series {
	t.Helper()
	g.w.mu.Lock()
	defer g.w.mu.Unlock()
	if len(g.w.calls) == 0 {
		t.Fatal("no WriteSeries call")
	}
	return g.w.calls[len(g.w.calls)-1]
}

func (g identityRig) writes() int {
	g.w.mu.Lock()
	defer g.w.mu.Unlock()
	return len(g.w.calls)
}

func named(series []Series, name string) []Series {
	var out []Series
	for _, s := range series {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

func (g identityRig) messages(level slog.Level) []slog.Record {
	var out []slog.Record
	for _, r := range g.log.atOrAbove(level) {
		if r.Level == level {
			out = append(out, r)
		}
	}
	return out
}

func (g identityRig) count(level slog.Level, msg string) int {
	n := 0
	for _, r := range g.messages(level) {
		if r.Message == msg {
			n++
		}
	}
	return n
}

// TC-1052-10: the decorator's single flight.
func TestIdentityHealthSink_TC_1052_10_SingleFlight(t *testing.T) {
	block := make(chan struct{})
	g := newIdentityRig(t, nil)
	g.metrics.block = block

	// (a) another node's sample is forwarded and starts no sample.
	if err := g.s.Write(context.Background(), &proto.MetricsEvt{NodeID: "worker-1", Metrics: map[string]float64{"x": 1}}); err != nil {
		t.Fatal(err)
	}
	g.s.Wait()
	if n := g.reading.calls.Load(); n != 0 || len(g.inner.all()) != 1 {
		t.Fatalf("a non-self event: %d samples, %d forwarded; want 0 and 1", n, len(g.inner.all()))
	}

	// (b) a self event is forwarded and starts one sample, which blocks.
	if err := g.s.Write(context.Background(), &proto.MetricsEvt{NodeID: testSelf, Metrics: map[string]float64{"x": 1}}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return g.reading.calls.Load() == 1 })

	// (c) a second self event returns at once and starts nothing.
	done := make(chan error, 1)
	go func() {
		done <- g.s.Write(context.Background(), &proto.MetricsEvt{NodeID: testSelf, Metrics: map[string]float64{"x": 1}})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Write blocked behind the running sample")
	}
	if g.count(slog.LevelDebug, "identity health sample still running; trigger skipped") != 1 {
		t.Error("no DEBUG trigger skipped record")
	}
	close(block)
	g.s.Wait()
	if n := g.reading.calls.Load(); n != 1 || g.writes() != 1 {
		t.Errorf("%d samples, %d writes; want 1 each", n, g.writes())
	}
	if len(g.inner.all()) != 3 {
		t.Errorf("%d events forwarded, want 3", len(g.inner.all()))
	}

	// (d) Write returns the inner sink's error unchanged.
	want := errors.New("inner down")
	g.inner.failNode = want
	if err := g.s.Write(context.Background(), &proto.MetricsEvt{NodeID: testSelf, Metrics: map[string]float64{"x": 1}}); err != want {
		t.Errorf("Write = %v, want the inner error", err)
	}
	g.s.Wait()
}

// TC-1052-11: one sample writes len(States) one-hot readiness series in one
// WriteSeries call, for the self node.
func TestIdentityHealthSink_TC_1052_11_OneHotReadiness(t *testing.T) {
	g := newIdentityRig(t, nil)
	g.reading.set(IdentityState{Name: "database-down"})
	g.trigger(t)
	if g.writes() != 1 || g.w.nodes[0] != testSelf {
		t.Fatalf("%d writes for %v, want 1 for %s", g.writes(), g.w.nodes, testSelf)
	}
	ready := named(g.last(t), MetricIdentityReady)
	if len(ready) != len(testIdentityStates) {
		t.Fatalf("%d readiness series, want %d", len(ready), len(testIdentityStates))
	}
	for i, s := range ready {
		want := 0.0
		if testIdentityStates[i] == "database-down" {
			want = 1
		}
		if len(s.Labels) != 1 || s.Labels[0] != (Label{"state", testIdentityStates[i]}) || s.Value != want {
			t.Errorf("series %d = %+v, want state=%s %v", i, s, testIdentityStates[i], want)
		}
	}
}

// TC-1052-12: a reading that fails writes nothing; a write that fails is one
// DEBUG and the next trigger samples.
func TestIdentityHealthSink_TC_1052_12_ReadingAndWriterFail(t *testing.T) {
	g := newIdentityRig(t, nil)
	g.reading.err = context.Canceled
	g.trigger(t)
	if g.writes() != 0 || g.count(slog.LevelDebug, "identity health sample skipped") != 1 {
		t.Errorf("a failed reading: %d writes, records %d", g.writes(), len(g.log.atOrAbove(slog.LevelDebug)))
	}

	g = newIdentityRig(t, nil)
	g.w.err = errors.New("vm not healthy")
	g.trigger(t)
	if g.count(slog.LevelDebug, "identity health sample not written") != 1 {
		t.Error("no DEBUG for a failed write")
	}
	if len(g.log.atOrAbove(slog.LevelInfo)) != 0 {
		t.Errorf("a failed write logged above DEBUG")
	}
	g.w.err = nil
	g.trigger(t)
	if g.writes() != 2 {
		t.Errorf("%d writes, want the next trigger to sample", g.writes())
	}
}

// TC-1052-13: a scrape that fails leaves only the Keycloak-sourced series
// out; WARN once while ready, INFO on recovery, DEBUG only while not ready.
func TestIdentityHealthSink_TC_1052_13_ScrapeFails(t *testing.T) {
	gauge := IdentityGauge{Name: MetricIdentityRulesIntact, Read: func() (float64, bool) { return 1, true }}
	g := newIdentityRig(t, func(d *IdentityHealthDeps) { d.Gauges = []IdentityGauge{gauge} })
	scraped := []string{MetricIdentityUserEvents, MetricIdentityPasswordChecks, MetricIdentityHeapBytes, MetricIdentityDBConnections}
	check := func(label string) {
		t.Helper()
		s := g.last(t)
		for _, n := range scraped {
			if len(named(s, n)) != 0 {
				t.Errorf("%s: %s written", label, n)
			}
		}
		for _, n := range []string{MetricIdentityReady, MetricIdentityMemoryBytes, MetricIdentityDataBytes, MetricIdentityRulesIntact} {
			if len(named(s, n)) == 0 {
				t.Errorf("%s: no %s", label, n)
			}
		}
	}
	g.metrics.set("", errTransport)
	g.trigger(t)
	check("transport error")
	g.metrics.set("", errors.New("obs: identity metrics: GET https://127.0.0.1:8544/metrics answered HTTP 503"))
	g.trigger(t)
	check("503")
	warns := g.messages(slog.LevelWarn)
	if len(warns) != 1 || attrsOf(warns[0])["event"] != "obs.identity_metrics_unreadable" || attrsOf(warns[0])["err"] == "" {
		t.Fatalf("WARN records = %d (%v), want one with event and err", len(warns), warns)
	}
	g.metrics.set(goodMetrics, nil)
	g.trigger(t)
	if g.count(slog.LevelInfo, "identity metrics readable again") != 1 || len(named(g.last(t), MetricIdentityUserEvents)) != 1 {
		t.Error("no INFO on recovery, or the recovered sample has no user events")
	}
	g.trigger(t)
	if g.count(slog.LevelInfo, "identity metrics readable again") != 1 {
		t.Error("INFO logged again without an outage")
	}

	// Not ready: DEBUG only, and no INFO when it reads again.
	n := newIdentityRig(t, nil)
	n.reading.set(IdentityState{Name: "starting"})
	n.metrics.set("", errTransport)
	n.trigger(t)
	n.trigger(t)
	n.metrics.set(goodMetrics, nil)
	n.trigger(t)
	if len(n.log.atOrAbove(slog.LevelInfo)) != 0 {
		t.Errorf("not ready: records above DEBUG: %v", n.log.atOrAbove(slog.LevelInfo))
	}
	if n.count(slog.LevelDebug, "identity metrics unreadable while sign-in is not ready; its series omitted") != 2 {
		t.Error("not ready: want one DEBUG per failed scrape")
	}
	for _, r := range append(g.log.atOrAbove(-8), n.log.atOrAbove(-8)...) {
		text := fmt.Sprint(r.Message, attrsOf(r))
		if strings.Contains(text, "keycloak_user_events_total") || strings.Contains(text, "?") {
			t.Errorf("a record carries a metric line or a query: %s", text)
		}
	}
}

// TC-1052-14 (obs half): a gauge reading false is omitted; one reading true
// is written with its value.
func TestIdentityHealthSink_TC_1052_14_Gauges(t *testing.T) {
	g := newIdentityRig(t, func(d *IdentityHealthDeps) {
		d.Gauges = []IdentityGauge{
			{Name: MetricIdentityRulesIntact, Read: func() (float64, bool) { return 0, false }},
			{Name: MetricBreakglassOutstanding, Read: func() (float64, bool) { return 1, true }},
			{Name: MetricIdentityMarkerCorrections, Read: func() (float64, bool) { return 7, true }},
		}
	})
	g.trigger(t)
	s := g.last(t)
	if len(named(s, MetricIdentityRulesIntact)) != 0 {
		t.Error("a gauge reading false was written")
	}
	if b := named(s, MetricBreakglassOutstanding); len(b) != 1 || b[0].Value != 1 || len(b[0].Labels) != 0 {
		t.Errorf("break-glass = %+v, want one unlabelled 1", b)
	}
	if m := named(s, MetricIdentityMarkerCorrections); len(m) != 1 || m[0].Value != 7 {
		t.Errorf("marker corrections = %+v, want 7", m)
	}
}

// TC-1052-15 (obs half): memory that errs is omitted at DEBUG; a missing
// data directory is DEBUG; any other size error is one WARN per outage with
// event and dir, then INFO.
func TestIdentityHealthSink_TC_1052_15_MemoryAndSize(t *testing.T) {
	g := newIdentityRig(t, nil)
	g.memory.err = errors.New("systemctl: exit status 1")
	g.trigger(t)
	if len(named(g.last(t), MetricIdentityMemoryBytes)) != 0 || g.count(slog.LevelDebug, "identity memory unreadable; memory series omitted") != 1 {
		t.Error("memory error: series written or no DEBUG")
	}
	g.memory.err = nil
	g.trigger(t)
	if m := named(g.last(t), MetricIdentityMemoryBytes); len(m) != 1 || m[0].Value != 5e8 {
		t.Errorf("memory = %+v, want the source's series", m)
	}

	var sizeErr atomic.Pointer[error]
	h := newIdentityRig(t, func(d *IdentityHealthDeps) {
		d.DataBytes = func() (uint64, error) {
			if p := sizeErr.Load(); p != nil {
				return 0, *p
			}
			return 8192, nil
		}
	})
	missing := error(&fs.PathError{Op: "lstat", Path: "/var/lib/rasputin/identity-db/data", Err: fs.ErrNotExist})
	sizeErr.Store(&missing)
	h.trigger(t)
	if len(named(h.last(t), MetricIdentityDataBytes)) != 0 || h.count(slog.LevelDebug, "identity size absent; size series omitted") != 1 ||
		len(h.log.atOrAbove(slog.LevelInfo)) != 0 {
		t.Error("a missing directory: series written, or not DEBUG only")
	}
	denied := error(&fs.PathError{Op: "open", Path: "/var/lib/rasputin/identity-db/data", Err: fs.ErrPermission})
	sizeErr.Store(&denied)
	h.trigger(t)
	h.trigger(t)
	warns := h.messages(slog.LevelWarn)
	if len(warns) != 1 || attrsOf(warns[0])["event"] != "obs.identity_size_unreadable" ||
		attrsOf(warns[0])["dir"] != "/var/lib/rasputin/identity-db/data" {
		t.Fatalf("WARN records %v, want one with event and dir", warns)
	}
	sizeErr.Store(nil)
	h.trigger(t)
	if h.count(slog.LevelInfo, "identity size readable again") != 1 {
		t.Error("no INFO when the size reads again")
	}
	if d := named(h.last(t), MetricIdentityDataBytes); len(d) != 1 || d[0].Value != 8192 {
		t.Errorf("size = %+v, want 8192", d)
	}
}

// TC-1052-17: the constructor refuses each missing collaborator by name.
func TestNewIdentityHealthSink_TC_1052_17_Refusals(t *testing.T) {
	good := func() (Sink, IdentityHealthDeps) {
		return &captureSink{}, IdentityHealthDeps{
			State: &fakeIdentityReading{}, States: testIdentityStates, Metrics: &fakeMetrics{}, Memory: &fakeMemory{},
			DataBytes: func() (uint64, error) { return 0, nil }, Writer: &recordingWriter{}, SelfNodeID: testSelf,
			Now: time.Now, Log: slog.New(slog.DiscardHandler),
		}
	}
	cases := map[string]func(*Sink, *IdentityHealthDeps){
		"inner sink": func(s *Sink, _ *IdentityHealthDeps) { *s = nil },
		"State":      func(_ *Sink, d *IdentityHealthDeps) { d.State = nil },
		"Metrics":    func(_ *Sink, d *IdentityHealthDeps) { d.Metrics = nil },
		"Memory":     func(_ *Sink, d *IdentityHealthDeps) { d.Memory = nil },
		"DataBytes":  func(_ *Sink, d *IdentityHealthDeps) { d.DataBytes = nil },
		"Writer":     func(_ *Sink, d *IdentityHealthDeps) { d.Writer = nil },
		"Now":        func(_ *Sink, d *IdentityHealthDeps) { d.Now = nil },
		"Log":        func(_ *Sink, d *IdentityHealthDeps) { d.Log = nil },
		"States":     func(_ *Sink, d *IdentityHealthDeps) { d.States = nil },
		"SelfNodeID": func(_ *Sink, d *IdentityHealthDeps) { d.SelfNodeID = "" },
	}
	for field, edit := range cases {
		t.Run(field, func(t *testing.T) {
			inner, d := good()
			edit(&inner, &d)
			if _, err := NewIdentityHealthSink(inner, d); err == nil || !strings.Contains(err.Error(), field) {
				t.Errorf("err = %v, want a refusal naming %s", err, field)
			}
		})
	}
	inner, d := good()
	d.Gauges = nil
	if _, err := NewIdentityHealthSink(inner, d); err != nil {
		t.Errorf("nil Gauges refused: %v", err)
	}
}
