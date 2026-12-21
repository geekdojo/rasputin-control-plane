package obs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The identity service's health metrics (geekdojo/geekdojo-brain#1052). Each
// is written for the control plane as rasputin_<name>{nodeId,<labels>}; the
// "Accounts and sign-in" dashboard plots them.
const (
	// MetricIdentityReady is one-hot by {state}: the state the api reads is
	// 1, every other state 0.
	MetricIdentityReady = "identity_ready"
	// MetricIdentityUserEvents is the sign-in service's user events by
	// {event,error}; error is "" for a success.
	MetricIdentityUserEvents = "identity_user_events_total"
	// MetricIdentityPasswordChecks is password checks by {outcome}.
	MetricIdentityPasswordChecks = "identity_password_checks_total"
	// MetricIdentityHeapBytes is the service's heap by {kind}: used,
	// committed and max.
	MetricIdentityHeapBytes = "identity_heap_bytes"
	// MetricIdentityDBConnections is the service's database connections by
	// {state}: active, idle and waiting.
	MetricIdentityDBConnections = "identity_db_connections"
	// MetricIdentityMemoryBytes is each unit's memory by {process,kind}:
	// process service or database, kind current or max.
	MetricIdentityMemoryBytes = "identity_memory_bytes"
	// MetricIdentityDataBytes is the size of the sign-in data on disk.
	MetricIdentityDataBytes = "identity_data_bytes"
	// MetricIdentityMarkerCorrections counts the sign-in markers corrected.
	MetricIdentityMarkerCorrections = "identity_marker_corrections_total"
	// MetricIdentityRulesIntact is 1 while the sign-in rules are intact.
	MetricIdentityRulesIntact = "identity_rules_intact"
	// MetricBreakglassOutstanding is 1 while a repair code is outstanding.
	MetricBreakglassOutstanding = "breakglass_outstanding"
	// MetricIdentityHistoryEvents counts the audit records this api process
	// wrote, by {class}: the fixed class names only
	// (geekdojo/geekdojo-brain#322).
	MetricIdentityHistoryEvents = "identity_history_events_total"
)

// IdentityState is one readiness reading: the state's name, and whether it
// lets identity work run.
type IdentityState struct {
	Name  string
	Ready bool
}

// IdentityReading is the identity service's readiness (the composition
// root's adapter over identitystate.Monitor). It errs only when ctx ended.
type IdentityReading interface {
	State(ctx context.Context) (IdentityState, error)
}

// IdentityMetricsSource is the identity service's /metrics body
// (*IdentityScraper). The caller closes it.
type IdentityMetricsSource interface {
	Fetch(ctx context.Context) (io.ReadCloser, error)
}

// IdentityMemory is both identity units' memory, as identity_memory_bytes
// series.
type IdentityMemory interface {
	Memory(ctx context.Context) ([]Series, error)
}

// IdentityGauge is one plain gauge a sample writes as Name, with Labels.
// Read's false leaves it out of the sample.
type IdentityGauge struct {
	Name   string
	Labels []Label
	Read   func() (float64, bool)
}

// IdentityHealthDeps are an IdentityHealthSink's collaborators.
// NewIdentityHealthSink refuses a nil one but Gauges, an empty States and an
// empty SelfNodeID.
type IdentityHealthDeps struct {
	State IdentityReading
	// States are identity_ready's {state} values, in the order written.
	States  []string
	Metrics IdentityMetricsSource
	Memory  IdentityMemory
	// DataBytes is the size of the sign-in data on disk.
	DataBytes func() (uint64, error)
	Gauges    []IdentityGauge
	Writer    SeriesWriter
	// SelfNodeID is the control plane's node id: its own agent sample
	// triggers an identity sample, which is labelled with it.
	SelfNodeID string
	Now        func() time.Time
	Log        *slog.Logger
}

// IdentityHealthSink is a Sink decorator that adds the identity service's
// health to the metrics VictoriaMetrics receives
// (geekdojo/geekdojo-brain#1052). Every event is forwarded to the inner sink
// unchanged; the control plane's own agent sample (timer-audit K13) also
// starts one identity sample, so there is no timer and no listener of its
// own, and while observability is off no sink is installed and nothing
// triggers a sample.
//
// A sample reads the service over loopback, so it runs in its own goroutine,
// as StoreHealthSink's does: at most one runs at a time, and a trigger that
// arrives while one runs is skipped (F-1052-05: the shape is copied, not
// extracted).
type IdentityHealthSink struct {
	inner Sink
	d     IdentityHealthDeps

	running atomic.Bool
	// wg tracks the running sample (Wait).
	wg sync.WaitGroup

	size *sizeReading

	mu sync.Mutex
	// metricsUnreadable is set while the scrape fails with the service
	// ready, so its WARN is logged once per outage.
	metricsUnreadable bool
}

// NewIdentityHealthSink wraps inner. It does no I/O.
func NewIdentityHealthSink(inner Sink, d IdentityHealthDeps) (*IdentityHealthSink, error) {
	missing := ""
	switch {
	case inner == nil:
		missing = "the inner sink is nil"
	case d.State == nil:
		missing = "State is nil"
	case len(d.States) == 0:
		missing = "States is empty"
	case d.Metrics == nil:
		missing = "Metrics is nil"
	case d.Memory == nil:
		missing = "Memory is nil"
	case d.DataBytes == nil:
		missing = "DataBytes is nil"
	case d.Writer == nil:
		missing = "Writer is nil"
	case d.SelfNodeID == "":
		missing = "SelfNodeID is empty"
	case d.Now == nil:
		missing = "Now is nil"
	case d.Log == nil:
		missing = "Log is nil"
	}
	if missing != "" {
		return nil, errors.New("obs: identity health: " + missing)
	}
	return &IdentityHealthSink{inner: inner, d: d, size: &sizeReading{
		read: d.DataBytes, log: d.Log, subject: "identity", series: "size", event: "obs.identity_size_unreadable",
	}}, nil
}

// Write forwards evt to the inner sink and returns its result. When evt is
// the control plane's own sample, it also starts an identity sample unless
// one is still running.
func (s *IdentityHealthSink) Write(ctx context.Context, evt *proto.MetricsEvt) error {
	err := s.inner.Write(ctx, evt)
	if evt != nil && evt.NodeID == s.d.SelfNodeID {
		if s.running.CompareAndSwap(false, true) {
			s.wg.Add(1)
			go s.sample(ctx)
		} else {
			s.d.Log.LogAttrs(ctx, slog.LevelDebug, "identity health sample still running; trigger skipped",
				slog.String("component", "obs"))
		}
	}
	return err
}

// Wait returns once no identity sample is running.
func (s *IdentityHealthSink) Wait() { s.wg.Wait() }

// sample reads the identity service's health once and writes it in one
// WriteSeries call.
func (s *IdentityHealthSink) sample(ctx context.Context) {
	defer s.wg.Done()
	defer s.running.Store(false)
	st, err := s.d.State.State(ctx)
	if err != nil {
		// Only a ctx that ended (shutdown) fails a reading; it says nothing
		// about the service.
		s.d.Log.LogAttrs(ctx, slog.LevelDebug, "identity health sample skipped",
			slog.String("component", "obs"), slog.String("err", err.Error()))
		return
	}
	now := s.d.Now()
	series := make([]Series, 0, len(s.d.States)+16)
	for _, name := range s.d.States {
		v := 0.0
		if name == st.Name {
			v = 1
		}
		series = append(series, Series{Name: MetricIdentityReady, Labels: []Label{{Name: "state", Value: name}}, Value: v})
	}
	series = append(series, s.scrape(ctx, st.Ready)...)
	if mem, err := s.d.Memory.Memory(ctx); err != nil {
		s.d.Log.LogAttrs(ctx, slog.LevelDebug, "identity memory unreadable; memory series omitted",
			slog.String("component", "obs"), slog.String("err", err.Error()))
	} else {
		series = append(series, mem...)
	}
	if n, ok := s.size.bytes(ctx); ok {
		series = append(series, Series{Name: MetricIdentityDataBytes, Value: float64(n)})
	}
	for _, g := range s.d.Gauges {
		if v, ok := g.Read(); ok {
			series = append(series, Series{Name: g.Name, Labels: g.Labels, Value: v})
		}
	}
	if err := s.d.Writer.WriteSeries(ctx, s.d.SelfNodeID, now, series); err != nil {
		// The VM sink records it for /api/obs/status, and metrics.Service
		// already logs a VM outage for every node's sample.
		s.d.Log.LogAttrs(ctx, slog.LevelDebug, "identity health sample not written",
			slog.String("component", "obs"), slog.String("err", err.Error()))
	}
}

// scrape reads the service's /metrics through the allowlist. A failure
// leaves those series out: while the service reads ready it is one WARN per
// outage and one INFO when it reads again; while it is not ready (every
// boot's start, a stopped database) it is DEBUG. No record carries a metric
// line or a label value.
func (s *IdentityHealthSink) scrape(ctx context.Context, ready bool) []Series {
	var (
		series  []Series
		dropped int
	)
	body, err := s.d.Metrics.Fetch(ctx)
	if err == nil {
		series, dropped, err = filterIdentityMetrics(body, identityMetricsLimit)
		_ = body.Close() // a read-only body; the read's own error is err
	}
	if dropped > 0 {
		s.d.Log.LogAttrs(ctx, slog.LevelDebug, "identity metrics samples dropped",
			slog.String("component", "obs"), slog.Int("dropped", dropped))
	}
	s.mu.Lock()
	was := s.metricsUnreadable
	if err != nil && ready {
		s.metricsUnreadable = true
	} else if err == nil {
		s.metricsUnreadable = false
	}
	s.mu.Unlock()
	switch {
	case err != nil && !ready:
		s.d.Log.LogAttrs(ctx, slog.LevelDebug, "identity metrics unreadable while sign-in is not ready; its series omitted",
			slog.String("component", "obs"), slog.String("err", err.Error()))
		return nil
	case err != nil:
		if !was {
			s.d.Log.LogAttrs(ctx, slog.LevelWarn, "identity metrics unreadable; its series omitted",
				slog.String("component", "obs"), slog.String("event", "obs.identity_metrics_unreadable"),
				slog.String("err", err.Error()))
		}
		return nil
	case was:
		s.d.Log.LogAttrs(ctx, slog.LevelInfo, "identity metrics readable again", slog.String("component", "obs"))
	}
	return series
}
