package api

import (
	"log"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// handleObservabilityProxy is the api's reverse proxy in front of
// Grafana. The route is registered as "/observability/" so every
// downstream path (including assets, API calls, WebSocket upgrades)
// goes through here.
//
// Flow per request:
//
//  1. The session gate (Server.gate, classed view) already validated the
//     cookie before this handler runs.
//  2. We read the authenticated principal from the request context. With no
//     principal, an empty subject or no obs.read the request is refused
//     403 route_not_permitted and never reaches Grafana: there is no shared
//     fallback identity (ERR-CLOSED).
//  3. The Director deletes every client-supplied X-Webauth-* header, then
//     sets exactly two: X-Webauth-User, the account's opaque subject, and
//     X-Webauth-Role, the Grafana organisation role authz.GrafanaOrgRole
//     maps the principal's operations to: Viewer for whoever holds obs.read
//     (geekdojo/geekdojo-brain#1003). Grafana's
//     auth proxy treats them as a trusted identity assertion, creates the
//     user on first sight and syncs its organisation role from the header.
//     No name or email is sent.
//  4. The Director also removes the api's own cookies (the session and
//     the pending ceremony, auth.StripCookies). Grafana authenticates by
//     the headers above and never needs them; Grafana's own cookies pass.
//
// Grafana's grafana.ini is rendered with `serve_from_sub_path = true`
// and `root_url = .../observability/`, so it generates links that work
// behind the proxy.
//
// When obs / Grafana is disabled, the proxy returns 503 instead of
// 502'ing on an unreachable upstream — keeps the operator-visible
// error specific.
func (s *Server) handleObservabilityProxy(w http.ResponseWriter, r *http.Request) {
	// Grafana's auth proxy is told who the person is by their subject, the
	// account's stable id, never their sign-in name (geekdojo/geekdojo-brain#989),
	// and what they may do by the role authz maps their operations to.
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok || p.Sub == "" {
		s.writeCodedError(w, r, http.StatusForbidden, codeRouteNotPermitted, codeRouteNotPermittedMsg,
			slog.String("reason", "no_principal"))
		return
	}
	role, ok := authz.GrafanaOrgRole(p.Capabilities())
	if !ok {
		s.writeCodedError(w, r, http.StatusForbidden, codeRouteNotPermitted, codeNoRoleMsg,
			slog.String("reason", "no_role"))
		return
	}
	// Gate on the operator's stored opt-in, not on an empty VMBaseURL —
	// that older check only worked because a disabled stack meant a nil
	// supervisor. The supervisor is always constructed since Slice 1.6.
	if !s.obs.GrafanaEnabled(r.Context()) {
		writeError(w, http.StatusServiceUnavailable,
			"observability proxy: dashboards unavailable — observability is turned off for this control plane")
		return
	}
	target, err := url.Parse(s.obs.GrafanaBaseURL(r.Context()))
	if err != nil {
		log.Printf("api/obs proxy: bad Grafana URL: %v", err)
		writeError(w, http.StatusInternalServerError, "observability proxy: misconfigured")
		return
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		// Grafana compares the browser's Origin with Host, so it keeps the
		// host the browser asked for.
		pr.Out.Host = pr.In.Host
		// ReverseProxy has already dropped the client's own X-Forwarded-*
		// headers; these name the peer the api sees.
		pr.SetXForwarded()
		out := pr.Out.Header
		// Strip every X-Webauth-* a client might have set so they
		// can't claim a different identity or role than the session's.
		for k := range out {
			if strings.HasPrefix(strings.ToLower(k), "x-webauth-") {
				out.Del(k)
			}
		}
		out.Set("X-Webauth-User", p.Sub)
		out.Set("X-Webauth-Role", role)
		auth.StripCookies(out)
		// Grafana behind serve_from_sub_path expects the original path.
		// The target has no path of its own, so SetURL leaves the
		// /observability prefix as it came.
	}}
	// On Linux Grafana has no TCP listener: it serves on a unix socket and
	// `target` carries a placeholder host (geekdojo-brain#453). The
	// transport is what actually reaches it, so a nil transport here would
	// send the request to a host that does not resolve.
	if tr := s.obs.GrafanaTransport(r.Context()); tr != nil {
		proxy.Transport = tr
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		log.Printf("api/obs proxy: upstream error: %v", err)
		writeError(w, http.StatusBadGateway, "observability upstream: "+err.Error())
	}
	serveRelay(proxy, w, r)
}
