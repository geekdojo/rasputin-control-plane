package identitytest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest/signin"
	"github.com/geekdojo/rasputin-control-plane/api/internal/looptls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The needle account's identifiers: no series label may carry either.
const (
	healthNeedleUser  = "tc1052needleuser"
	healthNeedleEmail = "tc1052needlemail@identitytest.invalid"
	healthSelf        = "cp-ts28"
)

// healthLabels is each written series' exact label set (the allowlist's
// rules, and the one-hot readiness).
var healthLabels = map[string]string{
	obs.MetricIdentityReady:          "state",
	obs.MetricIdentityUserEvents:     "event,error",
	obs.MetricIdentityPasswordChecks: "outcome",
	obs.MetricIdentityHeapBytes:      "kind",
	obs.MetricIdentityDBConnections:  "state",
	obs.MetricIdentityDataBytes:      "",
}

// monitorReading is obs.IdentityReading over the real monitor, as the
// composition root's adapter reads it.
type monitorReading struct{ m *identitystate.Monitor }

func (r monitorReading) State(ctx context.Context) (obs.IdentityState, error) {
	st, err := r.m.State(ctx)
	if err != nil {
		return obs.IdentityState{}, err
	}
	return obs.IdentityState{Name: string(st), Ready: !st.Blocks()}, nil
}

type noMemory struct{}

func (noMemory) Memory(context.Context) ([]obs.Series, error) { return nil, nil }

type nopMetricsSink struct{}

func (nopMetricsSink) Write(context.Context, *proto.MetricsEvt) error { return nil }

// vmStub is a healthy VictoriaMetrics at base: the VM sink reads only these
// two of the supervisor's methods.
type vmStub struct {
	obs.Supervisor
	base string
}

func (s vmStub) Healthy(context.Context) (bool, error) { return true, nil }
func (s vmStub) VMBaseURL() string                     { return s.base }

// teeWriter records each sample's series and sends it through the real VM
// sink, whose import body the import server keeps.
type teeWriter struct {
	vm     *obs.VMSink
	mu     sync.Mutex
	series [][]obs.Series
}

func (w *teeWriter) WriteSeries(ctx context.Context, nodeID string, ts time.Time, s []obs.Series) error {
	w.mu.Lock()
	w.series = append(w.series, s)
	w.mu.Unlock()
	return w.vm.WriteSeries(ctx, nodeID, ts, s)
}

func seriesValue(all []obs.Series, name string, labels ...string) (float64, bool) {
	for _, s := range all {
		if s.Name != name || len(s.Labels) != len(labels)/2 {
			continue
		}
		match := true
		for i, l := range s.Labels {
			if l.Name != labels[2*i] || l.Value != labels[2*i+1] {
				match = false
			}
		}
		if match {
			return s.Value, true
		}
	}
	return 0, false
}

// TestIdentityHealth_TS28 is CI TS-28 (geekdojo/geekdojo-brain#1052,
// testing.md): the identity service's metrics over the management port's
// mutual TLS, read through the real IdentityHealthSink, scraper and monitor
// on the pinned Keycloak and PostgreSQL, and the readiness series following a
// stop and a start of the database. It runs its own Env, whose database
// survives a stop.
func TestIdentityHealth_TS28(t *testing.T) {
	p := NewPackage(func() (Config, error) {
		c, err := ConfigFromEnv()
		c.pgRestartable = true
		return c, err
	})
	cfg, err := p.loadConfig()
	if err != nil {
		functest.SkipOrFail(t, SwitchEnv, "%v", err)
		return
	}
	if !p.preflight(t, cfg) {
		return
	}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	env, err := h.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Close(context.Background()); err != nil {
			t.Errorf("teardown: %v", err)
		}
	})
	ctx := waitCtx(t)
	leaf, err := env.CA().MintLeafToDisk(t.TempDir(), tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "rasputin-api"})
	if err != nil {
		t.Fatal(err)
	}
	mgmt, err := url.Parse(env.ManagementURL())
	if err != nil {
		t.Fatal(err)
	}

	// TC-1052-19: /metrics refuses a client with no certificate, and answers
	// the rasputin-api leaf through idclient.NewTransport in the text format.
	noCert := &http.Client{Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: env.Roots()}}}
	if resp, err := noCert.Get(mgmt.JoinPath("metrics").String()); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			t.Fatalf("TC-1052-19: a client with no certificate got HTTP %d from /metrics", resp.StatusCode)
		}
		t.Logf("TC-1052-19: no certificate: HTTP %d", resp.StatusCode)
	} else {
		t.Logf("TC-1052-19: no certificate: %v", err)
	}
	leafTLS, err := looptls.NewClientTLS(env.CA().CertPEM, leaf.CertPath, leaf.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	tr := idclient.NewTransport(leafTLS)
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mgmt.JoinPath("metrics").String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/plain;version=0.0.4")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("TC-1052-19: /metrics with the leaf: %v", err)
	}
	text, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") || !bytes.Contains(text, []byte("# TYPE ")) {
		t.Fatalf("TC-1052-19: /metrics with the leaf = %d %q, %d bytes; want 200 in the text format",
			resp.StatusCode, resp.Header.Get("Content-Type"), len(text))
	}
	t.Logf("TC-1052-19: with the leaf: HTTP 200 %s, %d bytes", resp.Header.Get("Content-Type"), len(text))

	scraper, err := obs.NewIdentityScraper(client, mgmt)
	if err != nil {
		t.Fatal(err)
	}
	active := identitystate.Unit{ActiveState: "active", SubState: "running", InvocationID: "0123456789abcdef0123456789abcdef"}
	mon := newStateMonitor(t, cfg, stateDeps{
		units: func(context.Context) (identitystate.Units, error) {
			return identitystate.Units{KC: active, DB: active}, nil
		},
		exits:  t.TempDir(),
		health: productionClient(t, env, leaf),
		ledger: openJobs(t),
	})

	var (
		bodyMu sync.Mutex
		bodies []string
	)
	imports := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodyMu.Lock()
		bodies = append(bodies, string(b))
		bodyMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(imports.Close)
	vm, err := obs.NewVMSink(obs.VMSinkConfig{Supervisor: vmStub{base: imports.URL}})
	if err != nil {
		t.Fatal(err)
	}
	tee := &teeWriter{vm: vm}
	states := make([]string, len(identitystate.States))
	for i, s := range identitystate.States {
		states[i] = string(s)
	}
	sink, err := obs.NewIdentityHealthSink(nopMetricsSink{}, obs.IdentityHealthDeps{
		State: monitorReading{m: mon}, States: states, Metrics: scraper, Memory: noMemory{},
		DataBytes: func() (uint64, error) { return 1 << 20, nil }, Writer: tee, SelfNodeID: healthSelf,
		Now: time.Now, Log: cfg.Logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	sample := func(label string) ([]obs.Series, string) {
		t.Helper()
		if err := sink.Write(ctx, &proto.MetricsEvt{NodeID: healthSelf, Ts: time.Now(), Metrics: map[string]float64{"cpu_percent": 1}}); err != nil {
			t.Fatal(err)
		}
		sink.Wait()
		tee.mu.Lock()
		n := len(tee.series)
		var s []obs.Series
		if n > 0 {
			s = tee.series[n-1]
		}
		tee.mu.Unlock()
		bodyMu.Lock()
		var body string
		if len(bodies) > 0 {
			body = bodies[len(bodies)-1]
		}
		bodyMu.Unlock()
		if n == 0 || body == "" {
			t.Fatalf("%s: the sample wrote nothing", label)
		}
		t.Logf("%s: the sample wrote:\n%s", label, body)
		return s, body
	}
	awaitState(t, ctx, cfg.Logger, mon, identitystate.Ready, func() string { return "" })

	// TC-1052-21: a needle account signs in once with its password and once
	// with a wrong one, before the first scrape.
	importBaseline(t, env)
	api, apiTLS := baselineAdmin(t, env)
	password, err := randomSecret(env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(password.Destroy)
	wrong, err := randomSecret(env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wrong.Destroy)
	userLoc, _ := api.must(http.StatusCreated, http.MethodPost, "/users", map[string]any{
		"username": healthNeedleUser, "enabled": true, "email": healthNeedleEmail, "emailVerified": true,
		"firstName": "Needle", "lastName": "User", "requiredActions": []string{},
		"credentials": []map[string]any{{"type": "password", "value": string(password.Reveal()), "temporary": false}},
	})
	consoleID, rep := api.clientRep(baselineConsole)
	_, viewer := api.must(http.StatusOK, http.MethodGet, "/clients/"+consoleID+"/roles/viewer", nil)
	var viewerRole map[string]any
	if err := json.Unmarshal(viewer, &viewerRole); err != nil {
		t.Fatal(err)
	}
	api.must(http.StatusNoContent, http.MethodPost, userLoc+"/role-mappings/clients/"+consoleID, []map[string]any{viewerRole})
	rep["redirectUris"] = []string{RedirectURI}
	api.must(http.StatusNoContent, http.MethodPut, "/clients/"+consoleID, rep)
	signTr := &http.Transport{TLSClientConfig: apiTLS}
	t.Cleanup(signTr.CloseIdleConnections)
	form, err := signin.New(signin.Config{
		Transport: signTr, Issuer: env.KeycloakURL() + "/realms/" + baselineRealm,
		ClientID: baselineConsole, RedirectURI: RedirectURI, Rand: env.h.cfg.Rand, Logger: env.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := form.PasswordCodeFlow(ctx, healthNeedleUser, password); err != nil {
		t.Fatalf("TC-1052-21: the needle's sign-in: %v (pages %v)", err, res.PageIDs)
	}
	var refused *signin.RefusedError
	if _, err := form.PasswordCodeFlow(ctx, healthNeedleUser, wrong); !errors.As(err, &refused) {
		t.Fatalf("TC-1052-21: the wrong password: %v, want a refusal", err)
	}

	got, body := sample("TC-1052-20/21")
	if v, ok := seriesValue(got, obs.MetricIdentityUserEvents, "event", "login", "error", ""); !ok || v < 1 {
		t.Errorf("TC-1052-21: user events login with no error = %v (%v), want >= 1", v, ok)
	}
	failed := 0.0
	for _, s := range got {
		if s.Name == obs.MetricIdentityUserEvents && len(s.Labels) == 2 && s.Labels[0].Value == "login" && s.Labels[1].Value != "" {
			failed += s.Value
		}
	}
	if failed < 1 {
		t.Errorf("TC-1052-21: no failed-login user event series >= 1")
	}
	for _, outcome := range []string{"valid", "invalid"} {
		if v, ok := seriesValue(got, obs.MetricIdentityPasswordChecks, "outcome", outcome); !ok || v < 1 {
			t.Errorf("TC-1052-21: password checks outcome=%s = %v (%v), want >= 1", outcome, v, ok)
		}
	}
	for _, s := range got {
		want, ok := healthLabels[s.Name]
		if !ok {
			t.Errorf("TC-1052-20: %s is not in the allowlist", s.Name)
			continue
		}
		var names []string
		for _, l := range s.Labels {
			names = append(names, l.Name)
			switch l.Name {
			case "realm", "idp", "client_id", "clientId":
				t.Errorf("TC-1052-21: %s carries %s", s.Name, l.Name)
			}
			if strings.Contains(l.Value, healthNeedleUser) || strings.Contains(l.Value, "tc1052needlemail") || strings.Contains(l.Value, "@") {
				t.Errorf("TC-1052-21: %s label %s carries an identifier", s.Name, l.Name)
			}
		}
		if strings.Join(names, ",") != want {
			t.Errorf("TC-1052-21: %s labels [%s], want [%s]", s.Name, strings.Join(names, ","), want)
		}
	}
	for _, needle := range []string{healthNeedleUser, "tc1052needlemail", "@"} {
		if n := strings.Count(body, needle); n != 0 {
			t.Errorf("TC-1052-21: the encoded body holds %q %d times, want 0", needle, n)
		}
	}

	// TC-1052-20: the curated set from the real service.
	if v, ok := seriesValue(got, obs.MetricIdentityReady, "state", "ready"); !ok || v != 1 {
		t.Errorf("TC-1052-20: identity_ready{state=ready} = %v (%v), want 1", v, ok)
	}
	for _, kind := range []string{"used", "max"} {
		if v, ok := seriesValue(got, obs.MetricIdentityHeapBytes, "kind", kind); !ok || v <= 0 {
			t.Errorf("TC-1052-20: identity_heap_bytes{kind=%s} = %v (%v), want > 0", kind, v, ok)
		}
	}
	conns := 0
	for _, s := range got {
		if s.Name == obs.MetricIdentityDBConnections {
			conns++
		}
	}
	if conns == 0 {
		t.Error("TC-1052-20: no identity_db_connections series")
	}

	// TC-1052-22: the readiness series follows a stop and a start of the
	// database; each wait ends on the monitor's state.
	if _, err := env.docker.run(ctx, env.docker.bin, "stop", env.pgID); err != nil {
		t.Fatalf("docker stop: %v", err)
	}
	awaitState(t, ctx, cfg.Logger, mon, identitystate.DatabaseDown, func() string { return "" })
	got, _ = sample("TC-1052-22 stopped")
	if v, ok := seriesValue(got, obs.MetricIdentityReady, "state", string(identitystate.DatabaseDown)); !ok || v != 1 {
		t.Errorf("TC-1052-22: database-down = %v (%v), want 1", v, ok)
	}
	if v, ok := seriesValue(got, obs.MetricIdentityReady, "state", "ready"); !ok || v != 0 {
		t.Errorf("TC-1052-22: ready while stopped = %v (%v), want 0", v, ok)
	}
	if _, err := env.docker.run(ctx, env.docker.bin, "start", env.pgID); err != nil {
		t.Fatalf("docker start: %v", err)
	}
	awaitState(t, ctx, cfg.Logger, mon, identitystate.Ready, func() string { return "" })
	got, _ = sample("TC-1052-22 started")
	if v, ok := seriesValue(got, obs.MetricIdentityReady, "state", "ready"); !ok || v != 1 {
		t.Errorf("TC-1052-22: ready after the start = %v (%v), want 1", v, ok)
	}
}
