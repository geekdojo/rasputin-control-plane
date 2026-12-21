package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The coordinator's relay on :443 (geekdojo/geekdojo-brain#1039). Every case
// runs through NewSites over real TLS, with the relay in front of a real TLS
// upstream whose leaf a test CA signs for 127.0.0.1, as Headscale's is.

// meshProbe is one request on a relayed pattern.
type meshProbe struct{ method, target string }

// meshProbes are the six paths' seven patterns, made concrete (TC-1039-01).
var meshProbes = []meshProbe{
	{http.MethodGet, "/key?v=130"},
	{http.MethodPost, "/ts2021"},
	{http.MethodGet, "/register/x"},
	{http.MethodGet, "/oidc/callback?code=c&state=s"},
	{http.MethodGet, "/register/confirm/x"},
	{http.MethodPost, "/register/confirm/x"},
	{http.MethodHead, "/machine/ping-response?id=p"},
}

// The upstream's cookies: three it must never pass, and Headscale's own.
const (
	ownSession   = "__Host-rasputin-session=sess; Path=/; Secure; HttpOnly; SameSite=Lax"
	ownOther     = "rasputin-z=1; Path=/"
	junkCookie   = "junk=1; Path=/"
	stateSet     = "state_abcdef=st; Path=/oidc/callback; Secure; HttpOnly; SameSite=Lax"
	nonceSet     = "nonce_abcdef=no; Path=/oidc/callback; Secure; HttpOnly; SameSite=Lax"
	stateDelete  = "state_abcdef=; Path=/oidc/callback; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
	nonceDelete  = "nonce_abcdef=; Path=/oidc/callback; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
	confirmSet   = "headscale_register_confirm=cf; Path=/register/confirm; Secure; HttpOnly; SameSite=Lax"
	confirmClear = "headscale_register_confirm=; Path=/register/confirm; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
)

// upstreamSetCookies is what the fake coordinator sets per route
// (TC-1039-09), beside the three it must never pass.
var upstreamSetCookies = map[string][]string{
	"GET /register/x":          {stateSet, nonceSet},
	"GET /oidc/callback":       {stateDelete, nonceDelete, confirmSet},
	"POST /register/confirm/x": {confirmClear},
}

// seen is one request the fake coordinator received.
type seen struct {
	method, path, rawPath, rawQuery string
	header                          http.Header
	cookies                         []string
}

// meshUpstream is the fake coordinator.
type meshUpstream struct {
	srv  *httptest.Server
	ca   *tlsca.CA
	mu   sync.Mutex
	reqs []seen
}

func (u *meshUpstream) record(r *http.Request) {
	var names []string
	for _, c := range r.Cookies() {
		names = append(names, c.Name)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.reqs = append(u.reqs, seen{r.Method, r.URL.Path, r.URL.RawPath, r.URL.RawQuery, r.Header.Clone(), names})
}

func (u *meshUpstream) seen() []seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seen(nil), u.reqs...)
}

// upstreamPolicy is the fake's own policy headers, which the relay replaces.
func upstreamPolicy(h http.Header) {
	h.Set("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Alt-Svc", `h3=":443"`)
}

// newMeshUpstream starts the fake coordinator with a leaf from a fresh test
// CA, valid for 127.0.0.1.
func newMeshUpstream(t *testing.T) *meshUpstream {
	t.Helper()
	dir := t.TempDir()
	u := &meshUpstream{ca: tlscatest.Controlplane(t, filepath.Join(dir, "trust"))}
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(u.serve))
	u.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leafFrom(t, u.ca, dir, true)}}
	u.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	u.srv.StartTLS()
	t.Cleanup(u.srv.Close)
	return u
}

// leafFrom is a server leaf from ca, with the 127.0.0.1 SAN or without it.
func leafFrom(t *testing.T, ca *tlsca.CA, dir string, loopback bool) tls.Certificate {
	t.Helper()
	spec := tlsca.LeafSpec{Usage: tlsca.UsageServer, CommonName: "headscale", DNSNames: []string{"headscale.invalid"}}
	if loopback {
		spec.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	p, err := ca.MintLeafToDisk(filepath.Join(dir, "leaf-"+strconv.FormatBool(loopback)), spec)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.LoadX509KeyPair(p.CertPath, p.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (u *meshUpstream) serve(w http.ResponseWriter, r *http.Request) {
	u.record(r)
	_, _ = io.Copy(io.Discard, r.Body)
	key := r.Method + " " + r.URL.Path
	if r.URL.Path == "/ts2021" {
		u.upgrade(w, r)
		return
	}
	h := w.Header()
	upstreamPolicy(h)
	for _, c := range append([]string{ownSession, ownOther, junkCookie}, upstreamSetCookies[key]...) {
		h.Add("Set-Cookie", c)
	}
	switch key {
	case "GET /register/x":
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><title>register</title><p>headscale nodes register</p>")
	case "GET /oidc/callback":
		http.Redirect(w, r, "/register/confirm/x", http.StatusFound)
	case "GET /register/confirm/x":
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusGone)
		_, _ = io.WriteString(w, "<!doctype html><title>gone</title>")
	default:
		_, _ = io.WriteString(w, "ok")
	}
}

// upgrade answers the control connection's upgrade with 101, the policy
// headers and the three cookies, then echoes until the client closes.
func (u *meshUpstream) upgrade(w http.ResponseWriter, r *http.Request) {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	h := http.Header{}
	upstreamPolicy(h)
	for _, c := range []string{ownSession, ownOther, junkCookie} {
		h.Add("Set-Cookie", c)
	}
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n")
	_ = h.Write(rw)
	_, _ = rw.WriteString("\r\n")
	_ = rw.Flush()
	_, _ = io.Copy(conn, rw)
}

// meshTransport is a relay transport to roots with every bound set to bound.
func meshTestTransport(roots *x509.CertPool, bound time.Duration) http.RoundTripper {
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: bound}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   bound,
		ResponseHeaderTimeout: bound,
	}
}

// meshRig is the sites rig with the relay in front of up.
type meshRig struct {
	*sitesRig
	up *meshUpstream
}

func newMeshRig(t *testing.T, up *meshUpstream, upstreamURL string, roots *x509.CertPool, bound, lifetime time.Duration) *meshRig {
	t.Helper()
	target, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatal(err)
	}
	r := &meshRig{up: up}
	r.sitesRig = newSitesRig(t, sitesOpts{lifetime: lifetime, mesh: func(log *slog.Logger) meshSite {
		m, err := NewMeshRelay(MeshRelayConfig{Upstream: target, Transport: meshTestTransport(roots, bound), Log: log,
			IDs: func() string { return "mesh-" + strconv.FormatInt(time.Now().UnixNano(), 36) }})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}})
	return r
}

// newMeshRigOK is the relay in front of a working fake coordinator.
func newMeshRigOK(t *testing.T) *meshRig {
	t.Helper()
	up := newMeshUpstream(t)
	roots := x509.NewCertPool()
	roots.AddCert(up.ca.Cert)
	return newMeshRig(t, up, up.srv.URL, roots, 5*time.Second, time.Minute)
}

// rawUpgrade sends POST /ts2021 with the upgrade at sni and host over a raw
// TLS connection and returns the response and the connection, open.
func (r *meshRig) rawUpgrade(t *testing.T, sni, host string, hdr http.Header) (*http.Response, *tls.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := tls.Dial("tcp", r.srv.Listener.Addr().String(), r.tlsConfig(sni))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req, _ := http.NewRequest(http.MethodPost, "https://"+host+"/ts2021", nil)
	req.Header.Set("Connection", "upgrade")
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	return resp, conn, br
}

// upgradeHeader is the control connection's request headers.
func upgradeHeader(upgrade, handshake string) http.Header {
	h := http.Header{}
	h.Set("Upgrade", upgrade)
	h.Set("X-Tailscale-Handshake", handshake)
	return h
}

// send sends one probe at the console's name, a raw upgrade for /ts2021.
func (r *meshRig) send(t *testing.T, p meshProbe, hdr http.Header) answer {
	t.Helper()
	if p.target == "/ts2021" {
		h := upgradeHeader("tailscale-control-protocol", "aGFuZHNoYWtl")
		for k, vs := range hdr {
			h[k] = vs
		}
		resp, conn, _ := r.rawUpgrade(t, sitesConsole, sitesConsole, h)
		_ = conn.Close()
		return answer{status: resp.StatusCode, header: resp.Header}
	}
	return r.do(sitesConsole, sitesConsole, p.method, p.target, hdr)
}

// TC-1039-01: the seven patterns reach the coordinator with method, path
// and query intact, and the console sees none.
func TestMeshRelay_TC1039_01_SixPathsRelayed(t *testing.T) {
	r := newMeshRigOK(t)
	for _, p := range meshProbes {
		a := r.send(t, p, nil)
		if a.status >= 500 {
			t.Errorf("%s %s: %d", p.method, p.target, a.status)
		}
	}
	got := r.up.seen()
	if len(got) != len(meshProbes) {
		t.Fatalf("the coordinator saw %d requests, want %d", len(got), len(meshProbes))
	}
	for i, p := range meshProbes {
		path, query, _ := strings.Cut(p.target, "?")
		if got[i].method != p.method || got[i].path != path || got[i].rawQuery != query {
			t.Errorf("request %d: %s %s?%s, want %s %s", i, got[i].method, got[i].path, got[i].rawQuery, p.method, p.target)
		}
	}
	if n := r.console.n.Load(); n != 0 {
		t.Errorf("the console saw %d requests", n)
	}
}

// TC-1039-02: nothing else of Headscale's is relayed; the console answers.
func TestMeshRelay_TC1039_02_NothingElse(t *testing.T) {
	r := newMeshRigOK(t)
	others := []meshProbe{
		{"GET", "/api/v1/x"}, {"GET", "/swagger"}, {"GET", "/swagger/v1/openapiv2.json"}, {"GET", "/apple"},
		{"GET", "/apple/ios"}, {"GET", "/windows"}, {"POST", "/verify"}, {"GET", "/health"}, {"GET", "/version"},
		{"GET", "/robots.txt"}, {"GET", "/derp"}, {"GET", "/derp/probe"}, {"GET", "/bootstrap-dns"}, {"GET", "/auth/x"},
		{"GET", "/machine/ping-response"}, {"POST", "/machine/ping-response"}, {"GET", "/favicon.ico"}, {"GET", "/"},
		{"GET", "/ts2021"}, {"POST", "/key"}, {"PUT", "/register/x"}, {"DELETE", "/oidc/callback"},
		// GET patterns do not take HEAD.
		{"HEAD", "/key"}, {"HEAD", "/register/x"},
	}
	for _, p := range others {
		if a := r.do(sitesConsole, sitesConsole, p.method, p.target, nil); p.method != "HEAD" && a.body != "console" {
			t.Errorf("%s %s: %d %q, want the console", p.method, p.target, a.status, a.body)
		}
	}
	if n := len(r.up.seen()); n != 0 {
		t.Errorf("the coordinator saw %d requests", n)
	}
	if n := r.console.n.Load(); n != int64(len(others)) {
		t.Errorf("the console saw %d requests, want %d", n, len(others))
	}
}

// TC-1039-03: only the console's own name, by SNI and Host both, reaches the
// relay. A cross-site pair still answers 421, as today.
func TestMeshRelay_TC1039_03_HostOnly(t *testing.T) {
	r := newMeshRigOK(t)
	for _, name := range []string{"127.0.0.1", "localhost", "rasputin.local", "ci", "sso-ci.local", "signin.ci.internal"} {
		sni := name
		if net.ParseIP(name) != nil {
			sni = "" // a client sends no server name for an address
		}
		for _, p := range meshProbes {
			r.do(sni, name, p.method, p.target, upgradeHeader("tailscale-control-protocol", "x"))
		}
	}
	for _, c := range [][2]string{{"", sitesConsole}, {sitesConsole, "other.local"}} {
		for _, p := range meshProbes {
			if a := r.do(c[0], c[1], p.method, p.target, upgradeHeader("tailscale-control-protocol", "x")); p.method != "HEAD" && a.body != "console" {
				t.Errorf("SNI %q Host %q %s %s: %d, want the console", c[0], c[1], p.method, p.target, a.status)
			}
		}
	}
	if n := len(r.up.seen()); n != 0 {
		t.Errorf("the coordinator saw %d requests", n)
	}
	want421(t, "SNI console, Host home door, on /key", r.do(sitesConsole, r.table.Home.Host, http.MethodGet, "/key", nil))
	if n := len(r.up.seen()); n != 0 {
		t.Errorf("the misdirected request reached the coordinator")
	}
}

// TC-1039-04: a path outside the canonical form never reaches the
// coordinator outside the seven patterns, read on its escaped path as
// Headscale's router reads it.
func TestMeshRelay_TC1039_04_NonCanonicalPaths(t *testing.T) {
	r := newMeshRigOK(t)
	for _, target := range []string{"/api/v1/../../key", "//key", "/register/x/../../api/v1/apikey", "/register/a%2F..%2F..%2Fapi%2Fv1%2Fapikey"} {
		r.do(sitesConsole, sitesConsole, http.MethodGet, target, nil)
	}
	m, err := NewMeshRelay(MeshRelayConfig{Upstream: &url.URL{Scheme: "https", Host: "127.0.0.1:1"}, Transport: http.DefaultTransport,
		Log: slog.New(slog.DiscardHandler), IDs: func() string { return "x" }})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.up.seen() {
		req := &http.Request{Method: s.method, URL: &url.URL{Path: s.path, RawPath: s.rawPath}, Host: sitesConsole}
		if !m.Match(req) {
			t.Errorf("the coordinator received %s %q (raw %q), outside the relayed patterns", s.method, s.path, s.rawPath)
		}
		if s.path == "/register/a/../../api/v1/apikey" && s.rawPath != "/register/a%2F..%2F..%2Fapi%2Fv1%2Fapikey" {
			t.Errorf("the encoded segment lost its encoding: %q", s.rawPath)
		}
	}
}

// TC-1039-05: the upgrade is relayed as bytes, in either case, and the
// stream outlives the request lifetime and every transport bound.
func TestMeshRelay_TC1039_05_UpgradeStream(t *testing.T) {
	up := newMeshUpstream(t)
	roots := x509.NewCertPool()
	roots.AddCert(up.ca.Cert)
	const bound, lifetime = 150 * time.Millisecond, 100 * time.Millisecond
	r := newMeshRig(t, up, up.srv.URL, roots, bound, lifetime)
	const handshake = "AQIDBAUGBwgJCgsMDQ4PEA=="
	for _, upgrade := range []string{"tailscale-control-protocol", "Tailscale-Control-Protocol"} {
		resp, conn, br := r.rawUpgrade(t, sitesConsole, sitesConsole, upgradeHeader(upgrade, handshake))
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("Upgrade %q: %d, want 101", upgrade, resp.StatusCode)
		}
		got := up.seen()
		if h := got[len(got)-1].header.Get("X-Tailscale-Handshake"); h != handshake {
			t.Errorf("the coordinator saw the handshake %q, want %q", h, handshake)
		}
		echo := func(when string) {
			t.Helper()
			out := bytes.Repeat([]byte{0xa5, 0x01, 0x7f}, 342)[:1024]
			if _, err := conn.Write(out); err != nil {
				t.Fatalf("%s: write: %v", when, err)
			}
			in := make([]byte, len(out))
			if _, err := io.ReadFull(br, in); err != nil || !bytes.Equal(in, out) {
				t.Fatalf("%s: the stream did not echo 1 KiB: %v", when, err)
			}
		}
		echo("at once")
		// The one elapsed-time wait: the property is that the stream outlives
		// both bounds, so the test must let them pass.
		time.Sleep(2 * bound)
		echo("after twice the request lifetime and twice the transport's bound")
		_ = conn.Close()
	}
}

// TC-1039-06: the control path without the upgrade is refused, coded and
// logged, and the coordinator is never contacted.
func TestMeshRelay_TC1039_06_NoUpgradeRefused(t *testing.T) {
	r := newMeshRigOK(t)
	for i, hdr := range []http.Header{nil, {"Upgrade": {"websocket"}}} {
		a := r.do(sitesConsole, sitesConsole, http.MethodPost, "/ts2021", hdr)
		c := a.coded()
		if a.status != http.StatusBadRequest || c.Code != codeNotAnUpgrade || !strings.HasSuffix(c.Error, ".") || c.CorrelationID == "" {
			t.Errorf("case %d: %d %s, want the coded 400", i, a.status, a.body)
		}
		recs := r.rec.Matching(slog.LevelWarn, "api: request refused")
		if len(recs) != i+1 {
			t.Fatalf("case %d: %d refusal records, want %d", i, len(recs), i+1)
		}
		for k, want := range map[string]string{"route": "POST /ts2021", "code": codeNotAnUpgrade, "correlation_id": c.CorrelationID} {
			if v, _ := logkittest.Attr(recs[i], k); v != want {
				t.Errorf("case %d: record %s = %q, want %q", i, k, v, want)
			}
		}
	}
	if n := len(r.up.seen()); n != 0 {
		t.Errorf("the coordinator saw %d requests", n)
	}
}

// forwardedHeaders are the headers a client could claim itself by.
var forwardedHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port",
	"X-Forwarded-Prefix", "X-Real-Ip", "True-Client-Ip"}

// TC-1039-07: no forwarded header reaches the coordinator, and the api
// writes none; the handshake and the upgrade pass.
func TestMeshRelay_TC1039_07_RequestHeaders(t *testing.T) {
	r := newMeshRigOK(t)
	hdr := http.Header{"X-Tailscale-Handshake": {"aGFuZHNoYWtl"}}
	for _, k := range forwardedHeaders {
		hdr.Set(k, "203.0.113.9")
	}
	for _, p := range meshProbes {
		r.send(t, p, hdr)
	}
	got := r.up.seen()
	if len(got) != len(meshProbes) {
		t.Fatalf("the coordinator saw %d requests", len(got))
	}
	for _, s := range got {
		for _, k := range forwardedHeaders {
			if v := s.header.Values(k); len(v) != 0 {
				t.Errorf("%s %s carried %s %q", s.method, s.path, k, v)
			}
		}
		if s.header.Get("X-Tailscale-Handshake") != "aGFuZHNoYWtl" {
			t.Errorf("%s %s lost X-Tailscale-Handshake", s.method, s.path)
		}
		if s.path == "/ts2021" && !strings.EqualFold(s.header.Get("Upgrade"), "tailscale-control-protocol") {
			t.Errorf("the upgrade lost its Upgrade header: %q", s.header.Get("Upgrade"))
		}
	}
}

// TC-1039-08: request cookies pass only where Headscale's sign-in reads them.
func TestMeshRelay_TC1039_08_RequestCookies(t *testing.T) {
	r := newMeshRigOK(t)
	hdr := http.Header{"Cookie": {"__Host-rasputin-session=a; rasputin-x=b; __Secure-rasputin-y=c; other=d; state_abcdef=e; nonce_abcdef=f; headscale_register_confirm=g"}}
	for _, p := range meshProbes {
		r.send(t, p, hdr)
	}
	want := map[string][]string{
		"GET /oidc/callback":          {"state_abcdef", "nonce_abcdef"},
		"GET /register/confirm/x":     {"headscale_register_confirm"},
		"POST /register/confirm/x":    {"headscale_register_confirm"},
		"GET /key":                    nil,
		"POST /ts2021":                nil,
		"GET /register/x":             nil,
		"HEAD /machine/ping-response": nil,
	}
	got := r.up.seen()
	if len(got) != len(want) {
		t.Fatalf("the coordinator saw %d requests", len(got))
	}
	for _, s := range got {
		if w := want[s.method+" "+s.path]; !slices.Equal(s.cookies, w) {
			t.Errorf("%s %s carried cookies %q, want %q", s.method, s.path, s.cookies, w)
		}
	}
}

// TC-1039-09: Set-Cookie lines pass per route, byte for byte, and the api's
// own and any other never do.
func TestMeshRelay_TC1039_09_ResponseCookies(t *testing.T) {
	r := newMeshRigOK(t)
	want := map[string][]string{
		"GET /register/x":             {stateSet, nonceSet},
		"GET /oidc/callback":          {stateDelete, nonceDelete, confirmSet},
		"POST /register/confirm/x":    {confirmClear},
		"GET /register/confirm/x":     nil,
		"GET /key":                    nil,
		"POST /ts2021":                nil,
		"HEAD /machine/ping-response": nil,
	}
	for _, p := range meshProbes {
		a := r.send(t, p, nil)
		path, _, _ := strings.Cut(p.target, "?")
		if got, w := a.header.Values("Set-Cookie"), want[p.method+" "+path]; !slices.Equal(got, w) {
			t.Errorf("%s %s set %q, want %q", p.method, p.target, got, w)
		}
	}
}

// relayHeadersOK fails unless h carries C31's headers exactly once and no
// HSTS or Alt-Svc.
func relayHeadersOK(t *testing.T, what string, h http.Header) {
	t.Helper()
	for k, want := range map[string]string{"Content-Security-Policy": meshRelayPolicy, "X-Frame-Options": "DENY",
		"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
		if v := h.Values(k); len(v) != 1 || v[0] != want {
			t.Errorf("%s: %s %q, want exactly %q", what, k, v, want)
		}
	}
	for _, k := range []string{"Strict-Transport-Security", "Alt-Svc"} {
		if v := h.Values(k); len(v) != 0 {
			t.Errorf("%s: %s %q relayed", what, k, v)
		}
	}
}

// TC-1039-10: every relayed answer (200 page, 302, 410 page, 101 and the
// ping's 200) carries exactly C31's policy and headers; the api's own 400
// and 502 carry nosniff and a policy.
func TestMeshRelay_TC1039_10_ResponseHeaders(t *testing.T) {
	r := newMeshRigOK(t)
	statuses := map[int]bool{}
	for _, p := range meshProbes {
		a := r.send(t, p, nil)
		statuses[a.status] = true
		relayHeadersOK(t, p.method+" "+p.target, a.header)
	}
	for _, s := range []int{200, 302, 410, 101} {
		if !statuses[s] {
			t.Errorf("no relayed answer was %d", s)
		}
	}
	own := r.do(sitesConsole, sitesConsole, http.MethodPost, "/ts2021", nil)
	relayHeadersOK(t, "the api's 400", own.header)

	down := newMeshRig(t, nil, "https://127.0.0.1:1", x509.NewCertPool(), time.Second, time.Minute)
	bad := down.do(sitesConsole, sitesConsole, http.MethodGet, "/key", nil)
	if bad.status != http.StatusBadGateway {
		t.Fatalf("a closed port answered %d", bad.status)
	}
	relayHeadersOK(t, "the api's 502", bad.header)
}

// TC-1039-11: an upstream that is down, untrusted or wedged answers the
// coded 502 and one WARN with its class, and nothing logged names the path,
// the query, a cookie or the handshake.
func TestMeshRelay_TC1039_11_FailsClosed(t *testing.T) {
	const bound = 300 * time.Millisecond
	dir := t.TempDir()
	right := tlscatest.Controlplane(t, filepath.Join(dir, "right"))
	other := tlscatest.Controlplane(t, filepath.Join(dir, "other"))
	roots := x509.NewCertPool()
	roots.AddCert(right.Cert)

	tlsServer := func(leaf tls.Certificate, h http.Handler) string {
		s := httptest.NewUnstartedServer(h)
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf}}
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	closed := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return "https://" + addr
	}()
	stall := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				t.Cleanup(func() { _ = c.Close() })
			}
		}()
		return "https://" + ln.Addr().String()
	}()
	release := make(chan struct{})
	wedged := tlsServer(leafFrom(t, right, dir, true), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	// After the server's own cleanup is registered, so it runs first: the
	// wedged handler returns before the server's Close waits on it.
	t.Cleanup(func() { close(release) })

	var std bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&std)
	t.Cleanup(func() { log.SetOutput(prev) })

	for _, c := range []struct {
		name, url, class string
		slow             bool
	}{
		{"closed port", closed, "connect", false},
		{"another CA", tlsServer(leafFrom(t, other, dir, true), ok), "tls", false},
		{"no 127.0.0.1 SAN", tlsServer(leafFrom(t, right, filepath.Join(dir, "nosan"), false), ok), "tls", false},
		{"TLS never completes", stall, "timeout", true},
		{"headers never written", wedged, "timeout", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newMeshRig(t, nil, c.url, roots, bound, time.Minute)
			hdr := http.Header{"Cookie": {"state_abcdef=COOKIEVALUE"}, "X-Tailscale-Handshake": {"HANDSHAKEVALUE"}}
			start := time.Now()
			a := r.do(sitesConsole, sitesConsole, http.MethodGet, "/oidc/callback?code=SECRETCODE&state=SECRETSTATE", hdr)
			took := time.Since(start)
			got := a.coded()
			if a.status != http.StatusBadGateway || got.Error != sentenceCoordinatorUnavailable || got.Code != codeMeshCoordinatorUnavailable || got.CorrelationID == "" {
				t.Fatalf("%d %s, want the coded 502", a.status, a.body)
			}
			if c.slow && took < bound {
				t.Errorf("answered after %v, before the %v bound passed", took, bound)
			}
			r.do(sitesConsole, sitesConsole, http.MethodGet, "/register/REGISTRATIONID", nil)
			recs := r.rec.Matching(slog.LevelWarn, "api: mesh relay failed")
			if len(recs) != 2 {
				t.Fatalf("%d failure records, want one per request:\n%s", len(recs), r.rec.Text())
			}
			for k, want := range map[string]string{"route": "GET /oidc/callback", "error_class": c.class, "correlation_id": got.CorrelationID} {
				if v, _ := logkittest.Attr(recs[0], k); v != want {
					t.Errorf("record %s = %q, want %q", k, v, want)
				}
			}
			text := r.rec.Text()
			for _, secret := range []string{"SECRETCODE", "SECRETSTATE", "COOKIEVALUE", "HANDSHAKEVALUE", "REGISTRATIONID", "/oidc/callback?"} {
				if strings.Contains(text, secret) || strings.Contains(std.String(), secret) {
					t.Errorf("a record carries %q:\n%s", secret, text)
				}
			}
		})
	}
	if std.Len() != 0 {
		t.Errorf("the standard log package was written: %s", std.String())
	}
}

// TC-1039-12: the constructors refuse incomplete wiring by name; ConsoleHost
// alone builds, and every path is the console's.
func TestMeshRelay_TC1039_12_Constructors(t *testing.T) {
	full := MeshRelayConfig{Upstream: &url.URL{Scheme: "https", Host: "127.0.0.1:18080"}, Transport: http.DefaultTransport,
		Log: slog.New(slog.DiscardHandler), IDs: func() string { return "x" }}
	for field, edit := range map[string]func(*MeshRelayConfig){
		"Upstream":  func(c *MeshRelayConfig) { c.Upstream = nil },
		"Transport": func(c *MeshRelayConfig) { c.Transport = nil },
		"Log":       func(c *MeshRelayConfig) { c.Log = nil },
		"IDs":       func(c *MeshRelayConfig) { c.IDs = nil },
	} {
		c := full
		edit(&c)
		if _, err := NewMeshRelay(c); err == nil || !strings.Contains(err.Error(), "MeshRelayConfig."+field) {
			t.Errorf("nil %s: %v", field, err)
		}
	}
	m, err := NewMeshRelay(full)
	if err != nil {
		t.Fatal(err)
	}
	base := SitesConfig{Console: http.NotFoundHandler(), Now: time.Now, IDs: func() string { return "x" }, Log: slog.New(slog.DiscardHandler), RequestLifetime: time.Minute}
	noHost := base
	noHost.Mesh = m
	if _, err := NewSites(noHost); err == nil || !strings.Contains(err.Error(), "ConsoleHost") {
		t.Errorf("Mesh without ConsoleHost: %v", err)
	}
	r := newSitesRig(t, sitesOpts{})
	hostOnly := base
	hostOnly.Console, hostOnly.ConsoleHost = r.console, sitesConsole
	h, err := NewSites(hostOnly)
	if err != nil {
		t.Fatalf("ConsoleHost alone: %v", err)
	}
	for _, p := range meshProbes {
		req := httptest.NewRequest(p.method, "https://"+sitesConsole+p.target, nil)
		req.TLS = &tls.ConnectionState{ServerName: sitesConsole}
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if n := r.console.n.Load(); n != int64(len(meshProbes)) {
		t.Errorf("the console saw %d of %d requests", n, len(meshProbes))
	}
}

// meshErrorClass classes a context's own errors too.
func TestMeshErrorClass(t *testing.T) {
	for err, want := range map[error]string{
		context.Canceled: "canceled", io.ErrUnexpectedEOF: "transport",
		&net.OpError{Op: "remote error", Err: io.EOF}: "tls",
	} {
		if got := meshErrorClass(err); got != want {
			t.Errorf("meshErrorClass(%v) = %q, want %q", err, got, want)
		}
	}
}
