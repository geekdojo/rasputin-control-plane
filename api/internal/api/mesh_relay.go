package api

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// The private network coordinator's sign-in and control paths on the
// console's address (geekdojo/geekdojo-brain#1039, Identity 8.5;
// signin-origin.md §16, C30, C31). Headscale's server_url is the port-less
// https://<cid>.local, so a device's control connection, its registration
// page and the sign-in's return reach :443, which is the api's. The relay
// answers exactly the paths Headscale serves for those, at the console's own
// name only (sites.go), by relaying them to Headscale on loopback over TLS
// verified by chain to the controlplane CA. Every other path, and every other
// name, is the console's or a door's as before.
//
// Nothing a client sends about itself is forwarded: Headscale builds every
// address from server_url, so no forwarded header is written and the
// client's are deleted. Cookies pass only where Headscale's sign-in uses them,
// and the api's own never do. Every relayed answer carries the script policy
// C31 names, replacing Headscale's, and no HSTS.

// meshRelayPolicy is C31's script policy: Headscale's pages run no script, so
// the policy allows none, and its forms post only to their own origin.
const meshRelayPolicy = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// sentenceCoordinatorUnavailable is the 502's message.
const sentenceCoordinatorUnavailable = "The private network's coordinator isn't answering. Try again in a moment."

// sentenceNotAnUpgrade is the 400's message for a control path asked for
// without the control protocol's upgrade.
const sentenceNotAnUpgrade = "This address only accepts a device's private network control connection."

// controlProtocol is the Upgrade a Tailscale client asks for on /ts2021.
const controlProtocol = "tailscale-control-protocol"

// MeshRoute is one relayed pattern and why it is open: a request on it
// carries no Rasputin session, so the route-registry test counts it as an
// open route (routes_auth_test.go).
type MeshRoute struct {
	Pattern, Reason string
}

// cookieRule says which cookie names pass on a route.
type cookieRule func(name string) bool

func noCookies(string) bool { return false }

func signinCookies(name string) bool {
	return strings.HasPrefix(name, "state_") || strings.HasPrefix(name, "nonce_")
}

// confirmCookie is the one cookie Headscale's confirm page reads and sets
// (hscontrol/oidc.go at v0.29.9).
func confirmCookie(name string) bool { return name == "headscale_register_confirm" }

func callbackCookies(name string) bool { return signinCookies(name) || confirmCookie(name) }

// meshRoute is a relayed pattern with its cookie rules: in, the request
// cookies Headscale reads there; out, the Set-Cookie lines it may set there.
type meshRoute struct {
	MeshRoute
	in, out cookieRule
	upgrade bool // the control connection: refused without the upgrade
}

// meshRoutes are the six paths, seven patterns. Set-Cookie per route follows
// Headscale v0.29.9's oidc.go: the registration page starts the sign-in and
// sets state_ and nonce_; the callback clears them and sets the confirm
// cookie; the confirm post clears that.
var meshRoutes = []meshRoute{
	{MeshRoute{"GET /key", "a device reads the coordinator's public key before its control connection; the key is public"}, noCookies, noCookies, false},
	{MeshRoute{"POST /ts2021", "a device's control connection, the upgrade to the coordinator's Noise protocol, which authenticates the device itself"}, noCookies, noCookies, true},
	{MeshRoute{"GET /register/{id}", "the page a device's sign-in starts at; the registration id in the path is the device's own"}, noCookies, signinCookies, false},
	{MeshRoute{"GET /oidc/callback", "the sign-in's return to the coordinator, checked against its state and nonce cookies"}, signinCookies, callbackCookies, false},
	{MeshRoute{"GET /register/confirm/{id}", "the coordinator's confirmation page after a sign-in, bound to its confirm cookie"}, confirmCookie, confirmCookie, false},
	{MeshRoute{"POST /register/confirm/{id}", "the confirmation's post, bound to its confirm cookie"}, confirmCookie, confirmCookie, false},
	{MeshRoute{"HEAD /machine/ping-response", "the coordinator's ping callback, built from server_url and authenticated by its unguessable ping id (F-1039-07)"}, noCookies, noCookies, false},
}

// MeshRoutes are the relayed patterns with their reasons.
func MeshRoutes() []MeshRoute {
	out := make([]MeshRoute, 0, len(meshRoutes))
	for _, r := range meshRoutes {
		out = append(out, r.MeshRoute)
	}
	return out
}

// MeshRelayConfig is the relay's collaborators, all from the composition
// root. NewMeshRelay refuses any of them nil.
type MeshRelayConfig struct {
	// Upstream is Headscale on loopback, https://127.0.0.1:<listen port>.
	Upstream *url.URL
	// Transport reaches Upstream over TLS verified by chain to the
	// controlplane CA, with each call's dial, handshake and response-header
	// wait bounded (main's meshRelayTransport).
	Transport http.RoundTripper
	Log       *slog.Logger
	// IDs mints a correlation id.
	IDs func() string
}

// MeshRelay serves the relayed patterns.
type MeshRelay struct {
	cfg   MeshRelayConfig
	mux   *http.ServeMux
	proxy *httputil.ReverseProxy
}

// meshRouteHandler marks a pattern the relay owns; the mux is used only to
// match, never to serve.
type meshRouteHandler struct{ rt *meshRoute }

func (meshRouteHandler) ServeHTTP(http.ResponseWriter, *http.Request) {}

// NewMeshRelay checks cfg and builds the relay.
func NewMeshRelay(cfg MeshRelayConfig) (*MeshRelay, error) {
	missing := ""
	switch {
	case cfg.Upstream == nil || cfg.Upstream.Host == "":
		missing = "Upstream"
	case cfg.Transport == nil:
		missing = "Transport"
	case cfg.Log == nil:
		missing = "Log"
	case cfg.IDs == nil:
		missing = "IDs"
	}
	if missing != "" {
		return nil, errors.New("api: MeshRelayConfig." + missing + " is missing")
	}
	m := &MeshRelay{cfg: cfg, mux: http.NewServeMux()}
	for i := range meshRoutes {
		m.mux.Handle(meshRoutes[i].Pattern, meshRouteHandler{&meshRoutes[i]})
	}
	m.proxy = &httputil.ReverseProxy{
		Rewrite:        m.rewrite,
		Transport:      cfg.Transport,
		ModifyResponse: m.modifyResponse,
		ErrorHandler:   m.failed,
		// Copy and upgrade errors after the answer started go through the
		// injected logger (F-1039-09).
		ErrorLog: slog.NewLogLogger(cfg.Log.Handler(), slog.LevelWarn),
	}
	return m, nil
}

// route is the relayed pattern r is on, or nil. A path that is not in its
// canonical form gets the mux's redirect, not a route, so the console answers
// it; a GET pattern does not take HEAD.
func (m *MeshRelay) route(r *http.Request) *meshRoute {
	h, pattern := m.mux.Handler(r)
	rh, ok := h.(meshRouteHandler)
	if !ok || pattern != rh.rt.Pattern || !strings.HasPrefix(pattern, r.Method+" ") {
		return nil
	}
	return rh.rt
}

// Match reports whether r is on a relayed pattern. The host is the
// dispatcher's to check (sites.go).
func (m *MeshRelay) Match(r *http.Request) bool { return m.route(r) != nil }

// meshStateKey carries the request's route to the proxy's hooks.
type meshStateKey struct{}

func routeOf(ctx context.Context) *meshRoute {
	rt, _ := ctx.Value(meshStateKey{}).(*meshRoute)
	return rt
}

// ServeHTTP relays r, or refuses a control path asked for without its
// upgrade. Nothing here bounds the request: an upgraded control connection
// lives as long as the device keeps it.
func (m *MeshRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt := m.route(r)
	if rt == nil {
		// Only the dispatcher calls this, after Match; refuse, never relay.
		setMeshRelayHeaders(w.Header())
		http.NotFound(w, r)
		return
	}
	if rt.upgrade && !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), controlProtocol) {
		m.answer(w, r, http.StatusBadRequest, codeNotAnUpgrade, sentenceNotAnUpgrade, rt.Pattern)
		return
	}
	serveRelay(m.proxy, w, r.WithContext(context.WithValue(r.Context(), meshStateKey{}, rt)))
}

// answer is the relay's own refusal: the coded body, the relay's headers and
// the refusal record, which names the route and never the path.
func (m *MeshRelay) answer(w http.ResponseWriter, r *http.Request, status int, code, msg, route string) {
	id := m.cfg.IDs()
	logRefusal(r.Context(), m.cfg.Log, id, route, code)
	setMeshRelayHeaders(w.Header())
	writeCodedBody(w, status, code, msg, id)
}

// rewrite is the outbound request: Headscale on loopback, the client's
// forwarded headers deleted and none written, and only the route's cookies.
func (m *MeshRelay) rewrite(pr *httputil.ProxyRequest) {
	pr.SetURL(m.cfg.Upstream)
	out := pr.Out.Header
	for k := range out {
		if k == "Forwarded" || strings.HasPrefix(k, "X-Forwarded-") {
			delete(out, k)
		}
	}
	out.Del("X-Real-Ip")
	out.Del("True-Client-Ip")
	rule := noCookies
	if rt := routeOf(pr.In.Context()); rt != nil {
		rule = rt.in
	}
	// The pairs are passed as they arrived: Cookies has already dropped any
	// name or value that is not a valid cookie's.
	var kept []string
	for _, c := range (&http.Request{Header: out}).Cookies() {
		if rule(c.Name) && !auth.IsOwnCookie(c.Name) {
			v := c.Value
			if c.Quoted {
				v = `"` + v + `"`
			}
			kept = append(kept, c.Name+"="+v)
		}
	}
	out.Del("Cookie")
	if len(kept) > 0 {
		out.Set("Cookie", strings.Join(kept, "; "))
	}
}

// modifyResponse sets the relay's headers and keeps only the route's
// Set-Cookie lines, byte for byte.
func (m *MeshRelay) modifyResponse(resp *http.Response) error {
	setMeshRelayHeaders(resp.Header)
	rule := noCookies
	if rt := routeOf(resp.Request.Context()); rt != nil {
		rule = rt.out
	}
	var kept []string
	for _, line := range resp.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err == nil && rule(c.Name) && !auth.IsOwnCookie(c.Name) {
			kept = append(kept, line)
		}
	}
	resp.Header.Del("Set-Cookie")
	for _, line := range kept {
		resp.Header.Add("Set-Cookie", line)
	}
	return nil
}

// setMeshRelayHeaders replaces the upstream's policy headers with C31's and
// deletes HSTS (the api sends none, C02) and Alt-Svc.
func setMeshRelayHeaders(h http.Header) {
	h.Set("Content-Security-Policy", meshRelayPolicy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Del("Strict-Transport-Security")
	h.Del("Alt-Svc")
}

// failed answers a request Headscale did not answer with the coded 502, and
// logs the transport error's class only: never its text, which can carry
// the URL.
func (m *MeshRelay) failed(w http.ResponseWriter, r *http.Request, err error) {
	route := siteRoute
	if rt := routeOf(r.Context()); rt != nil {
		route = rt.Pattern
	}
	id := m.cfg.IDs()
	m.cfg.Log.LogAttrs(r.Context(), slog.LevelWarn, "api: mesh relay failed",
		slog.String("correlation_id", id), slog.String("route", route), slog.String("error_class", meshErrorClass(err)))
	setMeshRelayHeaders(w.Header())
	writeCodedBody(w, http.StatusBadGateway, codeMeshCoordinatorUnavailable, sentenceCoordinatorUnavailable, id)
}

// meshErrorClass is a transport error's class. It is the door's errorClass
// (door/relay.go) less the breach checker's class, with any timeout first:
// the transport's handshake and response-header bounds are net.Error
// timeouts, not context deadlines (accepted gap F-1039-12: lifting the
// door's copy needs the door package).
func meshErrorClass(err error) string {
	var opErr *net.OpError
	var certErr *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &certErr):
		return "tls"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return "connect"
	case errors.As(err, &opErr) && opErr.Op == "remote error":
		return "tls"
	}
	return "transport"
}
