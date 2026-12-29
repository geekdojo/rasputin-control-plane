package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
)

// fakeSupGrafana mirrors obs.fakeSupervisor — needed here because
// fakeSupervisor isn't exported and the proxy test lives in the api
// package.
type fakeSupGrafana struct {
	healthy          bool
	vmURL            string
	lokiURL          string
	grafanaURL       string
	grafanaTransport http.RoundTripper
}

func (f *fakeSupGrafana) Start(context.Context) error              { return nil }
func (f *fakeSupGrafana) Stop(context.Context) error               { return nil }
func (f *fakeSupGrafana) Healthy(context.Context) (bool, error)    { return f.healthy, nil }
func (f *fakeSupGrafana) StackReady(context.Context) (bool, error) { return f.healthy, nil }
func (f *fakeSupGrafana) VMBaseURL() string                        { return f.vmURL }
func (f *fakeSupGrafana) LokiBaseURL() string                      { return f.lokiURL }
func (f *fakeSupGrafana) GrafanaBaseURL() string                   { return f.grafanaURL }
func (f *fakeSupGrafana) GrafanaTransport() http.RoundTripper      { return f.grafanaTransport }

// TestObsProxy_ForwardsUserHeader confirms the proxy strips any
// client-supplied X-Webauth-* and replaces it with the signed-in person's
// subject. The stub upstream records the headers it received.
func TestObsProxy_ForwardsUserHeader(t *testing.T) {
	var lastUser atomic.Value // string
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastUser.Store(r.Header.Get("X-Webauth-User"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("grafana-pong"))
	}))
	defer stub.Close()

	sup := &fakeSupGrafana{healthy: true, vmURL: "http://x", grafanaURL: stub.URL}
	sink, _ := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	srv := &Server{obs: obs.NewStatus(sup, sink, nil)}

	req := httptest.NewRequest(http.MethodGet, "/observability/api/health", nil)
	// Spoof a different X-Webauth-User on the way in to prove the
	// proxy clears it.
	req.Header.Set("X-Webauth-User", "attacker")
	ctx := auth.WithPrincipal(req.Context(), auth.Principal{Sub: "sub-alice", Name: "alice", Roles: []string{"viewer"}})
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	srv.handleObservabilityProxy(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	if got := w.Body.String(); !strings.Contains(got, "grafana-pong") {
		t.Errorf("body lost upstream content: %s", got)
	}
	// TC-989-30 (F-989-05): Grafana is told the subject, never the name.
	got, _ := lastUser.Load().(string)
	if got != "sub-alice" {
		t.Errorf("X-Webauth-User = %q, want the subject sub-alice (proxy must overwrite client header)", got)
	}
}

// TestObsProxy_ForwardedHeaders holds what Grafana is told about the request
// itself: the path and query unchanged, the browser's own Host (Grafana
// compares it with Origin), and forwarded headers that name the peer the api
// sees, never the ones the client sent.
func TestObsProxy_ForwardedHeaders(t *testing.T) {
	got := make(chan *http.Request, 1)
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r
		w.WriteHeader(http.StatusNoContent)
	}))
	defer stub.Close()

	sup := &fakeSupGrafana{healthy: true, vmURL: "http://x", grafanaURL: stub.URL}
	sink, err := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{obs: obs.NewStatus(sup, sink, nil)}

	req := httptest.NewRequest(http.MethodGet, "https://home.local/observability/d/x?orgId=1", nil)
	req.RemoteAddr = "192.0.2.7:4711"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("X-Forwarded-Host", "elsewhere.example")
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Sub: "sub-alice", Roles: []string{"viewer"}}))
	w := httptest.NewRecorder()
	srv.handleObservabilityProxy(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204, got %d body=%s", w.Code, w.Body.String())
	}

	up := <-got
	if up.Host != "home.local" || up.URL.RequestURI() != "/observability/d/x?orgId=1" {
		t.Errorf("upstream saw %s %s, want home.local /observability/d/x?orgId=1", up.Host, up.URL.RequestURI())
	}
	for k, want := range map[string]string{
		"X-Forwarded-For":   "192.0.2.7",
		"X-Forwarded-Host":  "home.local",
		"X-Forwarded-Proto": "https",
	} {
		if v := up.Header.Values(k); len(v) != 1 || v[0] != want {
			t.Errorf("%s = %q, want only %q", k, v, want)
		}
	}
}

// TestObsProxy_IdentityHeadersAlwaysReachGrafana holds that the api's identity
// headers always reach Grafana, whatever the request's Connection header names.
func TestObsProxy_IdentityHeadersAlwaysReachGrafana(t *testing.T) {
	got := make(chan http.Header, 1)
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header
		w.WriteHeader(http.StatusNoContent)
	}))
	defer stub.Close()

	sup := &fakeSupGrafana{healthy: true, vmURL: "http://x", grafanaURL: stub.URL}
	sink, err := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{obs: obs.NewStatus(sup, sink, nil)}

	req := httptest.NewRequest(http.MethodGet, "/observability/", nil)
	req.Header.Set("Connection", "X-Webauth-User, X-Webauth-Role")
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Sub: "sub-alice", Roles: []string{"viewer"}}))
	w := httptest.NewRecorder()
	srv.handleObservabilityProxy(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204, got %d body=%s", w.Code, w.Body.String())
	}

	up := <-got
	for k, want := range map[string]string{"X-Webauth-User": "sub-alice", "X-Webauth-Role": "Viewer"} {
		if v := up.Values(k); len(v) != 1 || v[0] != want {
			t.Errorf("%s = %q, want only %q", k, v, want)
		}
	}
}

// TestObsProxy_ServiceUnavailableWhenGrafanaOff confirms the proxy
// returns 503 — not 502 — when Grafana isn't configured. That keeps
// the operator-facing error specific ("Grafana is disabled") vs.
// "upstream connection refused".
func TestObsProxy_ServiceUnavailableWhenGrafanaOff(t *testing.T) {
	sup := &fakeSupGrafana{healthy: true, vmURL: "http://x"} // no grafanaURL
	sink, _ := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	srv := &Server{obs: obs.NewStatus(sup, sink, nil)}

	req := httptest.NewRequest(http.MethodGet, "/observability/", nil)
	ctx := auth.WithPrincipal(req.Context(), auth.Principal{Sub: "sub-alice", Name: "alice", Roles: []string{"viewer"}})
	req = req.WithContext(ctx)
	w := httptest.NewRecorder()
	srv.handleObservabilityProxy(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("want 503, got %d body=%s", w.Code, w.Body.String())
	}
}

// TestObsProxy_ReachesGrafanaOverUnixSocket is the api half of
// geekdojo-brain#453: on a controlplane Grafana has no TCP listener, so the
// proxy's target URL carries a placeholder host and the SUPERVISOR'S
// transport is what actually reaches it. A proxy that ignored the transport
// would fail to resolve that host — this test would then fail rather than
// silently falling back to a port that no longer exists.
func TestObsProxy_ReachesGrafanaOverUnixSocket(t *testing.T) {
	// Short path: a unix socket path over ~104 bytes cannot bind, and
	// t.TempDir() is long on macOS.
	dir, err := os.MkdirTemp("/tmp", "obsprx")
	if err != nil {
		t.Fatalf("tempdir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "grafana.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}

	var lastUser atomic.Value // string
	stub := &httptest.Server{
		Listener: ln,
		Config: &http.Server{Handler: http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				lastUser.Store(r.Header.Get("X-Webauth-User"))
				_, _ = w.Write([]byte("grafana-over-socket"))
			})},
	}
	stub.Start()
	defer stub.Close()

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	sup := &fakeSupGrafana{
		healthy:          true,
		vmURL:            "http://x",
		grafanaURL:       "http://grafana.invalid", // placeholder host, never resolved
		grafanaTransport: tr,
	}
	sink, _ := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	srv := &Server{obs: obs.NewStatus(sup, sink, nil)}

	req := httptest.NewRequest(http.MethodGet, "/observability/api/search", nil)
	req.Header.Set("X-Webauth-User", "attacker")
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Sub: "sub-alice", Name: "alice", Roles: []string{"viewer"}}))
	w := httptest.NewRecorder()
	srv.handleObservabilityProxy(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200 over the socket, got %d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "grafana-over-socket") {
		t.Errorf("body = %q", w.Body.String())
	}
	// The strip still applies — the socket is who may call, the strip is
	// who they may claim to be.
	if got, _ := lastUser.Load().(string); got != "sub-alice" {
		t.Errorf("X-Webauth-User = %q, want the subject sub-alice", got)
	}
}

// TestObsProxy_StripsRasputinCookies confirms Grafana never receives the
// api's own cookies — the legacy session and pending names among them —
// while any other cookie (Grafana's own) still reaches it.
func TestObsProxy_StripsRasputinCookies(t *testing.T) {
	var got atomic.Value // []string
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Values("Cookie"))
		w.WriteHeader(http.StatusOK)
	}))
	defer stub.Close()

	sup := &fakeSupGrafana{healthy: true, vmURL: "http://x", grafanaURL: stub.URL}
	sink, _ := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	srv := &Server{obs: obs.NewStatus(sup, sink, nil)}

	req := httptest.NewRequest(http.MethodGet, "/observability/api/search", nil)
	req.Header.Set("Cookie", "rasputin-session=s3cret; grafana_session=g1; rasputin-pending=p3nding")
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Sub: "sub-alice", Name: "alice", Roles: []string{"viewer"}}))
	w := httptest.NewRecorder()
	srv.handleObservabilityProxy(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	cookies, _ := got.Load().([]string)
	joined := strings.Join(cookies, "; ")
	if strings.Contains(joined, "rasputin-") || strings.Contains(joined, "s3cret") {
		t.Errorf("Grafana received the api's cookies: %q", cookies)
	}
	if joined != "grafana_session=g1" {
		t.Errorf("Cookie at Grafana = %q, want grafana_session=g1", joined)
	}
}

// proxyRelay runs the proxy handler for a request carrying ctxPrincipal (none
// when nil) and the client headers in, in front of a stub upstream that
// records the headers it receives and counts its hits. The Server has a
// capturing logger and sequential correlation ids.
func proxyRelay(t *testing.T, ctxPrincipal *auth.Principal, in http.Header) (*httptest.ResponseRecorder, http.Header, int64, *logCapture) {
	t.Helper()
	var hits atomic.Int64
	var seen atomic.Value // http.Header
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		seen.Store(r.Header.Clone())
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(stub.Close)
	sup := &fakeSupGrafana{healthy: true, vmURL: "http://x", grafanaURL: stub.URL}
	sink, _ := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	logs := &logCapture{}
	srv := &Server{obs: obs.NewStatus(sup, sink, nil), log: slog.New(logs), newCorrelationID: sequentialIDs()}

	req := httptest.NewRequest(http.MethodGet, "/observability/api/user", nil)
	req.Pattern = "/observability/"
	for k, vs := range in {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if ctxPrincipal != nil {
		req = req.WithContext(auth.WithPrincipal(req.Context(), *ctxPrincipal))
	}
	w := httptest.NewRecorder()
	srv.handleObservabilityProxy(w, req)
	got, _ := seen.Load().(http.Header)
	return w, got, hits.Load(), logs
}

// webauthHeaders returns every header in h whose name starts with
// X-Webauth-, compared case-insensitively, keyed by its lower-cased name.
func webauthHeaders(h http.Header) map[string][]string {
	out := map[string][]string{}
	for k, v := range h {
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-webauth-") {
			out[lk] = append(out[lk], v...)
		}
	}
	return out
}

const proxyTestSub = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"

// spoofedWebauth is what a hostile client sends: another user, the Admin
// role, an email and a name, one of them in upper case.
func spoofedWebauth() http.Header {
	h := http.Header{}
	h["X-Webauth-User"] = []string{"attacker"}
	h["X-Webauth-Role"] = []string{"Admin"}
	h["X-WEBAUTH-EMAIL"] = []string{"a@b"}
	h["X-Webauth-Name"] = []string{"alice"}
	return h
}

// TC-1003-01: every client X-Webauth-* header is stripped, and Grafana
// receives exactly two: the subject and the mapped role.
// TC-1003-04: no name or email reaches Grafana, under any header.
func TestTC1003_01_04_ObsProxy_SendsOnlySubjectAndRole(t *testing.T) {
	p := auth.Principal{Sub: proxyTestSub, Name: "alice-distinct-name", Roles: []string{"viewer"}}
	w, got, hits, _ := proxyRelay(t, &p, spoofedWebauth())
	if w.Code != http.StatusOK || hits != 1 {
		t.Fatalf("want 200 and one upstream hit, got %d and %d (body=%s)", w.Code, hits, w.Body.String())
	}
	wa := webauthHeaders(got)
	if len(wa) != 2 {
		t.Fatalf("TC-1003-01 upstream X-Webauth-* headers = %v, want exactly User and Role", wa)
	}
	if v := wa["x-webauth-user"]; len(v) != 1 || v[0] != proxyTestSub {
		t.Errorf("TC-1003-01 X-Webauth-User = %q, want [%q]", v, proxyTestSub)
	}
	if v := wa["x-webauth-role"]; len(v) != 1 || v[0] != "Viewer" {
		t.Errorf("TC-1003-01 X-Webauth-Role = %q, want [\"Viewer\"]", v)
	}
	for k, vs := range got {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-webauth-") {
			rest := strings.TrimPrefix(lk, "x-webauth-")
			if strings.Contains(rest, "name") || strings.Contains(rest, "email") {
				t.Errorf("TC-1003-04 Grafana received header %q", k)
			}
		}
		for _, v := range vs {
			if strings.Contains(v, "alice-distinct-name") {
				t.Errorf("TC-1003-04 header %q carries the person's name: %q", k, v)
			}
		}
	}
}

// TC-1003-02: the proxy sends X-Webauth-Role: Viewer for every console role.
func TestTC1003_02_ObsProxy_EveryConsoleRoleIsViewer(t *testing.T) {
	for _, role := range []string{"admin", "operator", "viewer"} {
		p := auth.Principal{Sub: proxyTestSub, Name: "alice", Roles: []string{role}}
		w, got, _, _ := proxyRelay(t, &p, spoofedWebauth())
		if w.Code != http.StatusOK {
			t.Fatalf("TC-1003-02 %s: want 200, got %d", role, w.Code)
		}
		if v := webauthHeaders(got)["x-webauth-role"]; len(v) != 1 || v[0] != "Viewer" {
			t.Errorf("TC-1003-02 %s: X-Webauth-Role = %q, want [\"Viewer\"]", role, v)
		}
	}
}

// TC-1003-06: no principal, an empty subject, or no console role is refused
// 403 route_not_permitted with one WARN refusal record, and never reaches
// Grafana (ERR-CLOSED: no shared fallback identity).
func TestTC1003_06_ObsProxy_RefusesWithoutPrincipalOrRole(t *testing.T) {
	for _, c := range []struct {
		name   string
		p      *auth.Principal
		msg    string
		reason string
	}{
		{"no principal", nil, codeRouteNotPermittedMsg, "no_principal"},
		{"empty subject", &auth.Principal{Sub: "", Name: "alice-distinct-name", Roles: []string{"admin"}}, codeRouteNotPermittedMsg, "no_principal"},
		{"no role", &auth.Principal{Sub: proxyTestSub, Name: "alice-distinct-name", Roles: nil}, codeNoRoleMsg, "no_role"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, _, hits, logs := proxyRelay(t, c.p, spoofedWebauth())
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body=%s)", w.Code, w.Body.String())
			}
			var body codedError
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q: %v", w.Body.String(), err)
			}
			if body.Code != codeRouteNotPermitted || body.Error != c.msg || body.CorrelationID != "cid-1" {
				t.Errorf("body = %+v, want code %q, error %q, correlationId cid-1", body, codeRouteNotPermitted, c.msg)
			}
			if hits != 0 {
				t.Errorf("upstream hits = %d, want 0", hits)
			}
			logs.mu.Lock()
			recs := append([]slog.Record(nil), logs.recs...)
			logs.mu.Unlock()
			if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
				t.Fatalf("records = %d (%v), want exactly one WARN", len(recs), recs)
			}
			want := map[string]string{
				"correlation_id": "cid-1",
				"route":          "/observability/",
				"code":           codeRouteNotPermitted,
				"reason":         c.reason,
			}
			for k, v := range want {
				if got, ok := recAttr(recs[0], k); !ok || got != v {
					t.Errorf("record %s = %q (present %v), want %q", k, got, ok, v)
				}
			}
			var all strings.Builder
			all.WriteString(recs[0].Message)
			recs[0].Attrs(func(a slog.Attr) bool {
				all.WriteString(" " + a.Key + "=" + a.Value.String())
				return true
			})
			for _, leak := range []string{proxyTestSub, "alice-distinct-name"} {
				if strings.Contains(all.String(), leak) {
					t.Errorf("refusal record carries %q: %s", leak, all.String())
				}
			}
		})
	}
}
