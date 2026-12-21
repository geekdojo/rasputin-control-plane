package main

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/metrics"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/sysunit"
)

// The identity service's health metrics (geekdojo/geekdojo-brain#1052): the
// adapters from the composition root's identity collaborators to
// obs.IdentityHealthDeps, and the fan-out step that installs the sink.

// identityHealthInputs is what the identity health sink reads, from main.
type identityHealthInputs struct {
	mode string
	// monitor and scraper are nil off keycloak.
	monitor *identitystate.Monitor
	scraper *obs.IdentityScraper
	// markers, converger and breakglass are nil when not built; each nil
	// one adds no gauge.
	markers    *markers.Writer
	converger  *converge.Converger
	breakglass *breakglassHolder
	// history is the audit record's per-class count (#322); nil adds no
	// gauge.
	history historyCounts
	dataDir string
	run     runFunc
}

// identityHealthFanout adds the identity service's health to the control
// plane's own sample. Off keycloak, with no monitor or scraper, no self node
// id or no VM sink it returns inner unchanged, with one INFO naming why. It
// is called only from the fan-out obsSinkSwitch installs, so with
// observability off nothing triggers a sample.
func identityHealthFanout(inner metrics.Sink, vm *obs.VMSink, in identityHealthInputs, selfNodeID string, logger *slog.Logger) metrics.Sink {
	reason := ""
	switch {
	case in.mode != identityModeKeycloak:
		reason = "not keycloak"
	case in.monitor == nil:
		reason = "no identity monitor"
	case in.scraper == nil:
		reason = "no metrics scraper"
	case selfNodeID == "":
		reason = "no self node id"
	case vm == nil:
		reason = "no metrics sink"
	}
	if reason != "" {
		logger.Info("identity health metrics off", "component", "obs", "reason", reason)
		return inner
	}
	states := make([]string, len(identitystate.States))
	for i, s := range identitystate.States {
		states[i] = string(s)
	}
	dir := identityDataDirFor(in.mode, in.dataDir)
	sink, err := obs.NewIdentityHealthSink(inner, obs.IdentityHealthDeps{
		State:      identityReading{m: in.monitor},
		States:     states,
		Metrics:    in.scraper,
		Memory:     identityMemory{run: in.run},
		DataBytes:  func() (uint64, error) { return storage.DirBytes(dir) },
		Gauges:     identityGauges(in),
		Writer:     vm,
		SelfNodeID: selfNodeID,
		Now:        time.Now,
		Log:        logger,
	})
	if err != nil {
		// Every collaborator was checked above; this is a wiring bug, and the
		// node metrics still flow.
		logger.Error("identity health metrics off", "component", "obs", "reason", "wiring", "err", err.Error())
		return inner
	}
	return sink
}

// identityStateReader is the monitor's one call the reading makes.
type identityStateReader interface {
	State(ctx context.Context) (identitystate.State, error)
}

// identityReading is obs.IdentityReading over the identity state monitor:
// ready is every state that does not block identity work.
type identityReading struct{ m identityStateReader }

func (r identityReading) State(ctx context.Context) (obs.IdentityState, error) {
	st, err := r.m.State(ctx)
	if err != nil {
		return obs.IdentityState{}, err
	}
	return obs.IdentityState{Name: string(st), Ready: !st.Blocks()}, nil
}

// identityMemory is obs.IdentityMemory over systemd: both identity units'
// current memory and limit, from one systemctl show. An absent value is
// left out.
type identityMemory struct{ run runFunc }

func (m identityMemory) Memory(ctx context.Context) ([]obs.Series, error) {
	mem, err := sysunit.ShowMemory(ctx, m.run, identityUnit, identityDBUnit)
	if err != nil {
		return nil, err
	}
	var out []obs.Series
	for i, process := range []string{"service", "database"} {
		add := func(kind string, v uint64, ok bool) {
			if ok {
				out = append(out, obs.Series{Name: obs.MetricIdentityMemoryBytes,
					Labels: []obs.Label{{Name: "process", Value: process}, {Name: "kind", Value: kind}}, Value: float64(v)})
			}
		}
		add("current", mem[i].Current, mem[i].HasCurrent)
		add("max", mem[i].Max, mem[i].HasMax)
	}
	return out, nil
}

// identityGauges are the plain gauges over the sources that were built.
func identityGauges(in identityHealthInputs) []obs.IdentityGauge {
	var g []obs.IdentityGauge
	if in.markers != nil {
		g = append(g, obs.IdentityGauge{Name: obs.MetricIdentityMarkerCorrections, Read: correctionsGauge(in.markers)})
	}
	if in.converger != nil {
		g = append(g, obs.IdentityGauge{Name: obs.MetricIdentityRulesIntact, Read: rulesIntactGauge(in.converger)})
	}
	if in.breakglass != nil {
		g = append(g, obs.IdentityGauge{Name: obs.MetricBreakglassOutstanding, Read: in.breakglass.read})
	}
	if in.history != nil {
		g = append(g, historyGauges(in.history)...)
	}
	return g
}

// correctionsGauge is the marker writer's corrections count.
func correctionsGauge(w interface{ Corrections() uint64 }) func() (float64, bool) {
	return func() (float64, bool) { return float64(w.Corrections()), true }
}

// rulesIntactGauge is 1 while the sign-in rules read intact and 0 for any
// other reading; before the first reading (Unknown) it is left out.
func rulesIntactGauge(c interface{ State() converge.Integrity }) func() (float64, bool) {
	return func() (float64, bool) {
		switch c.State() {
		case converge.Intact:
			return 1, true
		case converge.Unknown:
			return 0, false
		default:
			return 0, true
		}
	}
}

// outstander is the break-glass service's one call the gauge makes.
type outstander interface{ Outstanding() bool }

// breakglassHolder is the break-glass service, set once main has built it:
// the fan-out is built before break-glass, so the gauge reads through this
// late-bound holder.
type breakglassHolder struct{ svc atomic.Pointer[outstander] }

// set installs the service.
func (h *breakglassHolder) set(s outstander) { h.svc.Store(&s) }

// read is 1 while a repair code is outstanding and 0 otherwise; before the
// service is set it is left out.
func (h *breakglassHolder) read() (float64, bool) {
	p := h.svc.Load()
	if p == nil {
		return 0, false
	}
	if (*p).Outstanding() {
		return 1, true
	}
	return 0, true
}
