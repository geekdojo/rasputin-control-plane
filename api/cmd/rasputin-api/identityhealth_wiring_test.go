package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// countingMonitor is a real identity state monitor whose unit and health
// facts count the reads.
func countingMonitor(t *testing.T, units, health *atomic.Int32) *identitystate.Monitor {
	t.Helper()
	mon, err := identitystate.New(identitystate.Deps{
		Units: func(ctx context.Context) (identitystate.Units, error) {
			units.Add(1)
			return fixedUnits(ctx)
		},
		Exits:       func(context.Context) (identitystate.ExitDir, error) { return identitystate.ExitDir{}, nil },
		RemoveExit:  func(context.Context, string) error { return nil },
		Health:      countingHealth{n: health},
		Ledger:      openJobStore(t),
		ReadRecords: func(context.Context) {},
		StartHold:   func(context.Context) (identitystate.StartHold, error) { return identitystate.StartHold{}, nil },
		Marker:      func(context.Context) (string, error) { return "26.8.2", nil },
		Settings:    &memMarks{m: map[string]string{identitystate.VersionReadyKey: "26.8.2"}},
		JobRunning:  func(context.Context, string) (bool, error) { return false, nil },
		Blank:       identityFactAbsent, AppsPaused: identityFactAbsent, HistoryBehind: identityFactAbsent,
		Features:      func(context.Context, string) (bool, error) { return false, nil },
		RealmReplaced: func(context.Context, string) (bool, error) { return false, nil },
		Now:           time.Now, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return mon
}

type countingHealth struct{ n *atomic.Int32 }

func (c countingHealth) Health(context.Context) (idclient.HealthReport, error) {
	c.n.Add(1)
	return idclient.HealthReport{Status: "UP"}, nil
}

// TC-1052-09: identityHealthFanout returns inner with one INFO naming why
// for each missing input, and the decorator only when all are present;
// building it calls no collaborator. The decorator is installed only through
// mustWireObs's fan-out, whose gating TC-939-12 proves.
func TestIdentityHealthFanout_TC_1052_09(t *testing.T) {
	var units, health, scrapes, runs atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { scrapes.Add(1) }))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	scraper, err := obs.NewIdentityScraper(srv.Client(), u)
	if err != nil {
		t.Fatal(err)
	}
	mon := countingMonitor(t, &units, &health)
	run := func(context.Context, string, ...string) ([]byte, error) { runs.Add(1); return nil, nil }
	inner := &nopSink{}
	vm := testVMSink(t)
	full := identityHealthInputs{mode: identityModeKeycloak, monitor: mon, scraper: scraper,
		breakglass: &breakglassHolder{}, dataDir: t.TempDir(), run: run}

	for _, tc := range []struct {
		reason string
		edit   func(*identityHealthInputs, *string, **obs.VMSink)
	}{
		{"not keycloak", func(in *identityHealthInputs, _ *string, _ **obs.VMSink) { in.mode = identityModeMock }},
		{"no identity monitor", func(in *identityHealthInputs, _ *string, _ **obs.VMSink) { in.monitor = nil }},
		{"no metrics scraper", func(in *identityHealthInputs, _ *string, _ **obs.VMSink) { in.scraper = nil }},
		{"no self node id", func(_ *identityHealthInputs, self *string, _ **obs.VMSink) { *self = "" }},
		{"no metrics sink", func(_ *identityHealthInputs, _ *string, v **obs.VMSink) { *v = nil }},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			log, rec := logkittest.New()
			in, self, v := full, "cp-1", vm
			tc.edit(&in, &self, &v)
			if got := identityHealthFanout(inner, v, in, self, log); got != inner {
				t.Errorf("returned %T, want inner unchanged", got)
			}
			infos := rec.Matching(slog.LevelInfo, "identity health metrics off")
			if len(infos) != 1 || attrsOf(infos[0])["reason"] != tc.reason || len(rec.Records()) != 1 {
				t.Errorf("records:\n%s\nwant one INFO with reason %q", rec.Text(), tc.reason)
			}
		})
	}
	log, rec := logkittest.New()
	got := identityHealthFanout(inner, vm, full, "cp-1", log)
	if _, ok := got.(*obs.IdentityHealthSink); !ok || len(rec.Records()) != 0 {
		t.Fatalf("all present: %T, records:\n%s", got, rec.Text())
	}
	if n := units.Load() + health.Load() + scrapes.Load() + runs.Load(); n != 0 {
		t.Errorf("building made %d collaborator calls, want 0", n)
	}
}

// nopSink is a metrics.Sink that does nothing.
type nopSink struct{}

func (*nopSink) Write(context.Context, *proto.MetricsEvt) error { return nil }

type fakeIntegrity struct{ s converge.Integrity }

func (f fakeIntegrity) State() converge.Integrity { return f.s }

type fakeCorrections uint64

func (f fakeCorrections) Corrections() uint64 { return uint64(f) }

// TC-1052-14 (the adapters): converge Intact reads 1, Applying, Drifted and
// Failed read 0 and Unknown is omitted; the break-glass holder is omitted
// before it is set, reads 1 while a code is outstanding and 0 after an
// administrator signs in; marker corrections pass through; a nil source
// adds no gauge.
func TestIdentityHealthGauges_TC_1052_14(t *testing.T) {
	for st, want := range map[converge.Integrity][2]float64{
		converge.Intact: {1, 1}, converge.Applying: {0, 1}, converge.Drifted: {0, 1}, converge.Failed: {0, 1}, converge.Unknown: {0, 0},
	} {
		v, ok := rulesIntactGauge(fakeIntegrity{st})()
		if v != want[0] || ok != (want[1] == 1) {
			t.Errorf("integrity %d: (%v, %v), want (%v, %v)", st, v, ok, want[0], want[1] == 1)
		}
	}
	if v, ok := correctionsGauge(fakeCorrections(5))(); v != 5 || !ok {
		t.Errorf("corrections = (%v, %v), want (5, true)", v, ok)
	}

	h := &breakglassHolder{}
	if _, ok := h.read(); ok {
		t.Error("the holder reads before it is set")
	}
	bg, err := wireBreakglass(context.Background(), breakglassDeps{alerts: nopAlerts{}, jobs: nopJobs{}, audit: nopAudit{}, host: "ci.local",
		primaryIP: func() net.IP { return nil }, dataDir: t.TempDir(), log: slog.New(slog.DiscardHandler), run: nopRun, arch: "arm64"})
	if err != nil || bg.svc == nil {
		t.Fatalf("wireBreakglass: %v", err)
	}
	h.set(bg.svc)
	if v, ok := h.read(); v != 0 || !ok {
		t.Errorf("no code: (%v, %v), want (0, true)", v, ok)
	}
	if err := bg.svc.Issue(context.Background(), sha256.Sum256([]byte("code"))); err != nil {
		t.Fatal(err)
	}
	if v, ok := h.read(); v != 1 || !ok {
		t.Errorf("a code issued: (%v, %v), want (1, true)", v, ok)
	}
	bg.svc.AdminSignedIn(context.Background())
	if v, ok := h.read(); v != 0 || !ok {
		t.Errorf("after an admin's sign-in: (%v, %v), want (0, true)", v, ok)
	}

	if g := identityGauges(identityHealthInputs{}); len(g) != 0 {
		t.Errorf("no sources: %d gauges, want 0", len(g))
	}
	// The real types, as main passes them; a converger and marker writer are
	// only named here, never read.
	var names []string
	for _, g := range identityGauges(identityHealthInputs{markers: &markers.Writer{}, converger: &converge.Converger{}, breakglass: h}) {
		names = append(names, g.Name)
	}
	if want := []string{obs.MetricIdentityMarkerCorrections, obs.MetricIdentityRulesIntact, obs.MetricBreakglassOutstanding}; !reflect.DeepEqual(names, want) {
		t.Errorf("gauges = %v, want %v", names, want)
	}
}

// TC-1052-15 (the adapter): the memory adapter reads both identity units in
// one systemctl show and writes identity_memory_bytes by process and kind,
// leaving out absent values.
func TestIdentityMemory_TC_1052_15(t *testing.T) {
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte("MemoryCurrent=600\nMemoryMax=872415232\n\nMemoryCurrent=[not set]\nMemoryMax=100663296\n"), nil
	}
	got, err := identityMemory{run: run}.Memory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	l := func(p, k string) []obs.Label {
		return []obs.Label{{Name: "process", Value: p}, {Name: "kind", Value: k}}
	}
	want := []obs.Series{
		{Name: obs.MetricIdentityMemoryBytes, Labels: l("service", "current"), Value: 600},
		{Name: obs.MetricIdentityMemoryBytes, Labels: l("service", "max"), Value: 872415232},
		{Name: obs.MetricIdentityMemoryBytes, Labels: l("database", "max"), Value: 100663296},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("series = %+v, want %+v", got, want)
	}
	if len(calls) != 1 || calls[0] != "systemctl show --property=MemoryCurrent,MemoryMax "+identityUnit+" "+identityDBUnit {
		t.Errorf("calls = %q", calls)
	}
}

// TC-1052-18: in keycloak mode wireIdentity builds the scraper over the
// client's TLS config (the server requires the identity-CA client leaf) and
// the management URL, not the service's; reload makes the next Fetch open a
// new connection. Other modes build no scraper.
func TestWireIdentity_TC_1052_18_MetricsScraper(t *testing.T) {
	ca := ensureIdentityCA(t, t.TempDir(), tlscatest.Deps())
	service := newIdentityServer(t, ca)
	sp, err := ca.MintLeafToDisk(t.TempDir(), identityServerLeafSpec())
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(sp.CertPath, sp.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	var path atomic.Pointer[string]
	mgmt := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		path.Store(&p)
		_, _ = io.WriteString(w, "agroal_active_count 1\n")
	}))
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	mgmt.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	mgmt.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	mgmt.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	mgmt.StartTLS()
	t.Cleanup(mgmt.Close)

	dataDir := t.TempDir()
	w, err := wireIdentity(t.Context(), slog.New(slog.DiscardHandler), false, "keycloak", service.URL, mgmt.URL, ca, dataDir,
		(&scriptedRun{}).run, noRunIn, &atomic.Pointer[restoredFunc]{})
	if err != nil || w.metrics == nil {
		t.Fatalf("wireIdentity: metrics %v, %v", w.metrics, err)
	}
	s, err := wireIdentityLeaves(ca, dataDir, (&scriptedRun{}).run, w.reload)
	if err != nil {
		t.Fatal(err)
	}
	identitySweep(t, s, slog.New(slog.DiscardHandler))
	fetch := func() {
		t.Helper()
		body, err := w.metrics.Fetch(t.Context())
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		_, _ = io.Copy(io.Discard, body)
		_ = body.Close()
	}
	fetch()
	fetch()
	if conns.Load() != 1 || *path.Load() != "/metrics" {
		t.Fatalf("two fetches: %d connections, path %q; want 1 and /metrics", conns.Load(), *path.Load())
	}
	if service.n.Load() != 0 {
		t.Errorf("the service's own listener saw %d requests, want 0", service.n.Load())
	}
	if err := w.reload(t.Context(), tlsca.LeafPathsIn(identityDir(dataDir, identityAPIClientLeafName))); err != nil {
		t.Fatal(err)
	}
	fetch()
	if conns.Load() != 2 {
		t.Errorf("after the reload: %d connections, want a second StateNew", conns.Load())
	}

	for _, backend := range []string{"", "mock"} {
		o, err := wireIdentity(t.Context(), slog.New(slog.DiscardHandler), false, backend, service.URL, mgmt.URL, ca, t.TempDir(),
			(&scriptedRun{}).run, noRunIn, &atomic.Pointer[restoredFunc]{})
		if err != nil || o.metrics != nil {
			t.Errorf("backend %q: metrics %v, %v; want none", backend, o.metrics, err)
		}
	}
}

type fakeStateReader struct {
	st  identitystate.State
	err error
}

func (f fakeStateReader) State(context.Context) (identitystate.State, error) { return f.st, f.err }

// TC-1052-11 (the adapter): the reading names the monitor's state, and is
// ready exactly when the state does not block identity work.
func TestIdentityReading_TC_1052_11(t *testing.T) {
	for st, ready := range map[identitystate.State]bool{
		identitystate.Ready: true, identitystate.AppsPaused: true, identitystate.HistoryBehind: true,
		identitystate.DatabaseDown: false, identitystate.Starting: false,
	} {
		got, err := identityReading{m: fakeStateReader{st: st}}.State(context.Background())
		if err != nil || got != (obs.IdentityState{Name: string(st), Ready: ready}) {
			t.Errorf("%s: %+v, %v; want ready %v", st, got, err, ready)
		}
	}
	if _, err := (identityReading{m: fakeStateReader{err: context.Canceled}}).State(context.Background()); err != context.Canceled {
		t.Errorf("err = %v, want the monitor's", err)
	}
}
