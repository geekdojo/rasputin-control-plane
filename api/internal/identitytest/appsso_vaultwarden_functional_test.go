package identitytest

// AS-7 (TC-1027-36): the pinned Vaultwarden signs a person in through the
// app door, over the controlplane CA, with headless Chromium
// (geekdojo/geekdojo-brain#1027, Identity 7.3; app-sso.md §3.2 and §15).
//
// Vaultwarden runs from its digest-pinned image with the environment the
// tile's compose gives it (app-sso.md §3.2), on the host network bound to
// loopback. It trusts the Env's CA through SSL_CERT_FILE and SSL_CERT_DIR,
// the app's own knob, and reaches the door by name on port 443 through
// HTTPS_PROXY: a CONNECT proxy here maps each door name to its loopback
// server, as a cluster's DNS maps it to the controlplane, and records the
// names asked for. A TLS front with a leaf under the Env's CA stands at
// vaultwarden.ci.internal for the browser and answers the web vault's
// sso-connector page itself, so the page's script never spends the code.
// The test then redeems the code at Vaultwarden's token endpoint, which is
// where Vaultwarden exchanges it at the door and reads userinfo.
//
// It records what the capability row (T350) claims: the scopes the door is
// asked for, the response mode, PKCE S256 with the client's challenge, and
// that the return to the app is a GET (no cross-site POST).

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// vaultwardenHost is the app's name, a sibling of the app door's site.
const vaultwardenHost = "vaultwarden.ci.internal"

// vaultwardenCallback is the redirect URI Vaultwarden derives from DOMAIN.
const vaultwardenCallback = "https://" + vaultwardenHost + "/identity/connect/oidc-signin"

// connectProxy is a CONNECT-only forward proxy that reaches each door name
// on port 443 at its loopback server, and records the names asked for.
type connectProxy struct {
	addrs map[string]string
	mu    sync.Mutex
	hosts []string
}

func (p *connectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	to, ok := p.addrs[host]
	if r.Method != http.MethodConnect || err != nil || port != "443" || !ok {
		http.Error(w, "no such site", http.StatusForbidden)
		return
	}
	p.mu.Lock()
	p.hosts = append(p.hosts, host)
	p.mu.Unlock()
	up, err := net.DialTimeout("tcp", to, 10*time.Second)
	if err != nil {
		http.Error(w, "the site is not answering", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	down, buf, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	go func() {
		defer up.Close()
		defer down.Close()
		done := make(chan struct{})
		go func() { _, _ = io.Copy(up, buf); close(done) }()
		_, _ = io.Copy(down, up)
		<-done
	}()
}

func (p *connectProxy) asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.hosts)
}

// vaultwarden is the running app: its container, the front the browser and
// the test reach it at, and the proxy it reaches the door through.
type vaultwarden struct {
	front *httptest.Server
	proxy *connectProxy
	id    string
}

// startVaultwarden runs the pinned image for client clientID with secret
// sec, behind a TLS front the browser trusts. It must run before the
// browser starts; the container is removed with t.
func (r *rulesRig) startVaultwarden(t *testing.T, clientID string, sec secret.Value) *vaultwarden {
	t.Helper()
	e := r.env
	if e.br != nil {
		t.Fatal("the browser started before the Vaultwarden front was mapped")
	}
	if err := tileschema.ValidateImagePin(defaultVaultwardenImage); err != nil {
		t.Fatalf("the Vaultwarden pin: %v", err)
	}
	vw := &vaultwarden{proxy: &connectProxy{addrs: r.sites.addrs}}
	proxySrv := httptest.NewServer(vw.proxy)
	t.Cleanup(proxySrv.Close)

	port, err := proctest.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, e.ca.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	// The compose's environment (app-sso.md §3.2), with the secret only in
	// the env file, never in an argument.
	env := []byte(strings.Join([]string{
		"DOMAIN=https://" + vaultwardenHost,
		// The tile's compose gives /data a volume; this container's data is
		// thrown away with it, and 1.38.0 refuses to start on unmounted
		// storage unless told that is meant.
		"I_REALLY_WANT_VOLATILE_STORAGE=true",
		"ROCKET_ADDRESS=127.0.0.1", "ROCKET_PORT=" + strconv.Itoa(port),
		"SSO_ENABLED=true", "SSO_ONLY=true", "SIGNUPS_ALLOWED=false",
		"SSO_AUTHORITY=" + r.sites.Table.App.Issuer, "SSO_CLIENT_ID=" + clientID,
		"SSO_SCOPES=email profile offline_access", "SSO_SIGNUPS_MATCH_EMAIL=false",
		"SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION=true",
		"SSL_CERT_FILE=/etc/rasputin/ca.pem", "SSL_CERT_DIR=/etc/ssl/certs",
		"HTTPS_PROXY=" + proxySrv.URL, "https_proxy=" + proxySrv.URL,
		"SSO_CLIENT_SECRET=",
	}, "\n"))
	env = append(env, sec.Reveal()...)
	env = append(env, '\n')
	envFile := filepath.Join(dir, "vw.env")
	err = atrest.WriteSecretFile(envFile, env)
	clear(env)
	if err != nil {
		t.Fatal(err)
	}
	suffix, err := randomHex(e.h.cfg.Rand, 6)
	if err != nil {
		t.Fatal(err)
	}
	vw.id, err = e.docker.runDetached(t.Context(), "--name", "rasputin-identitytest-vw-"+suffix, "--network", "host",
		"-v", caPath+":/etc/rasputin/ca.pem:ro", "--env-file", envFile, defaultVaultwardenImage)
	if err != nil {
		t.Fatalf("start Vaultwarden: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if t.Failed() {
			vw.logs(ctx, t, e)
		}
		if err := e.docker.rm(ctx, vw.id); err != nil {
			t.Errorf("remove Vaultwarden: %v", err)
		}
	})
	upstream := "127.0.0.1:" + strconv.Itoa(port)
	if err := proctest.Await(t.Context(), nil, func(ctx context.Context) (bool, string, error) {
		out, err := e.docker.run(ctx, e.docker.bin, "inspect", "-f", "{{.State.Running}}", vw.id)
		if err == nil && strings.TrimSpace(string(out)) != "true" {
			return false, "not running", &proctest.Final{Err: errors.New("the Vaultwarden container stopped")}
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+upstream+"/alive", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false, err.Error(), nil
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK, resp.Status, nil
	}, func(last string) { e.log.Debug("Vaultwarden not ready yet", "last", last) }); err != nil {
		t.Fatalf("Vaultwarden never answered /alive: %v", err)
	}

	leaf, err := e.ca.MintLeafToDisk(filepath.Join(dir, "front"), tlsca.LeafSpec{Usage: tlsca.UsageServer,
		CommonName: vaultwardenHost, DNSNames: []string{vaultwardenHost}})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(leaf.CertPath, leaf.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := spkiHash(leaf.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	target := &url.URL{Scheme: "http", Host: upstream}
	rp := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		pr.Out.Host = pr.In.Host
		pr.Out.Header.Set("X-Forwarded-Proto", "https")
	}}
	vw.front = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/sso-connector.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, stubPage)
			return
		}
		rp.ServeHTTP(w, req)
	}))
	vw.front.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	vw.front.StartTLS()
	t.Cleanup(vw.front.Close)
	e.browserSPKI = append(e.browserSPKI, spki)
	e.browserRules += ",MAP " + vaultwardenHost + ":443 " + vw.front.Listener.Addr().String()
	return vw
}

// logs writes the tail of the container's log to t, for a failure.
func (vw *vaultwarden) logs(ctx context.Context, t *testing.T, e *Env) {
	out, err := e.docker.run(ctx, e.docker.bin, "logs", "--tail", "60", vw.id)
	if err != nil {
		t.Logf("Vaultwarden's log: %v", err)
		return
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		t.Logf("vaultwarden: %s", sc.Text())
	}
}

// client reaches the front by name, trusting only the Env's CA.
func (vw *vaultwarden) client(e *Env) *http.Client {
	addr := vw.front.Listener.Addr().String()
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootsOf(e.ca), ServerName: vaultwardenHost},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// tcVaultwarden is TC-1027-36. ac is the test's app client, which this
// rewrites with Vaultwarden's callback and restores; sec its secret.
func (r *rulesRig) tcVaultwarden(t *testing.T, p *Package, ac flows.AppClient, sec secret.Value) {
	withVW := ac
	withVW.RedirectURIs = append(slices.Clone(ac.RedirectURIs), vaultwardenCallback)
	if _, err := r.conv.EnsureAppClient(t.Context(), withVW); err != nil {
		t.Fatalf("EnsureAppClient with Vaultwarden's callback: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, err := r.conv.EnsureAppClient(ctx, ac); err != nil {
			t.Errorf("restore the app client: %v", err)
		}
	})
	a := r.account(t, "sso-vaultwarden", map[string][]string{"rasputin_app_role": {"user"}, "rasputin_email": {"vaultwarden@sso.invalid"}})
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: r.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.AddOfflineAccess(t.Context(), a.id); err != nil {
		t.Fatal(err)
	}

	vw := r.startVaultwarden(t, ac.ClientID, sec)
	bctx, _ := p.Browser(t)
	if bctx == nil {
		return
	}
	tb := newTab(t, bctx, "https://"+vaultwardenHost)

	// What the web vault sends: its own PKCE pair, which Vaultwarden
	// forwards to the door and checks again at its token endpoint.
	verifier, err := randomToken(r.env.h.cfg.Rand, 48)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"https://" + vaultwardenHost + "/sso-connector.html"},
		"response_type": {"code"}, "scope": {"api offline_access"}, "state": {"as7-state"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "response_mode": {"query"}, "domain_hint": {"rasputin"}}
	before := r.forwarded(ac.ClientID)
	m := tb.mark()
	if id := tb.navigate("https://" + vaultwardenHost + "/identity/connect/authorize?" + q.Encode()); id != "login-login" {
		t.Fatalf("Vaultwarden's sign-in opened %q (%q), want the app door's sign-in page", id, alertOf(tb))
	}
	r.settle(t)
	if got := r.tabSignIn(&keyTab{tab: tb}, a); got != "rasputin-stub" {
		t.Fatalf("signing in led to %q (%q), want Vaultwarden's sso-connector page", got, alertOf(tb))
	}
	landed, err := url.Parse(evalT[string](tb, `location.href`))
	if err != nil || landed.Host != vaultwardenHost || landed.Path != "/sso-connector.html" || landed.Query().Get("state") != "as7-state" {
		t.Fatalf("landed at %s, want the sso-connector page with the web vault's state", redactURL(landed.String()))
	}
	code := landed.Query().Get("code")
	reqs, _ := tb.since(m)

	t.Run("the door was asked by Vaultwarden over the CA channel", func(t *testing.T) {
		if got := r.forwarded(ac.ClientID); got <= before {
			t.Errorf("the door forwarded no authorization request for %s", ac.ClientID)
		}
		asked := vw.proxy.asked()
		if !slices.Contains(asked, r.sites.Table.App.Host) {
			t.Errorf("Vaultwarden's CONNECTs %v, want the app door %s", asked, r.sites.Table.App.Host)
		}
		for _, h := range asked {
			if h != r.sites.Table.App.Host {
				t.Errorf("Vaultwarden asked for %s, want only the app door", h)
			}
		}
	})

	t.Run("the scopes, the response mode and PKCE the door is asked for", func(t *testing.T) {
		var auth *url.URL
		for _, rq := range reqs {
			u, err := url.Parse(rq.url)
			if err == nil && u.Host == r.sites.Table.App.Host && strings.HasSuffix(u.Path, "/protocol/openid-connect/auth") {
				auth = u
				break
			}
		}
		if auth == nil {
			t.Fatal("the browser never opened the app door's authorization endpoint")
		}
		aq := auth.Query()
		scopes := strings.Fields(aq.Get("scope"))
		slices.Sort(scopes)
		if !slices.Equal(scopes, []string{"email", "offline_access", "openid", "profile"}) {
			t.Errorf("scopes %v, want openid email profile offline_access", scopes)
		}
		if aq.Has("response_mode") || aq.Get("response_type") != "code" {
			t.Errorf("response_type %q response_mode %q, want code and none (query)", aq.Get("response_type"), aq.Get("response_mode"))
		}
		if aq.Get("code_challenge_method") != "S256" || aq.Get("code_challenge") != challenge {
			t.Errorf("PKCE %q, want S256 with the web vault's challenge", aq.Get("code_challenge_method"))
		}
		if aq.Get("redirect_uri") != vaultwardenCallback || aq.Get("client_id") != ac.ClientID {
			t.Errorf("client %q redirect %q", aq.Get("client_id"), aq.Get("redirect_uri"))
		}
	})

	t.Run("the return to the app is a GET, with no cross-site POST", func(t *testing.T) {
		returned := false
		for _, rq := range reqs {
			u, err := url.Parse(rq.url)
			if err != nil || u.Host != vaultwardenHost {
				continue
			}
			if rq.method != http.MethodGet {
				t.Errorf("a %s to Vaultwarden at %s", rq.method, u.Path)
			}
			returned = returned || u.Path == "/identity/connect/oidc-signin"
		}
		if !returned {
			t.Error("the door never returned to Vaultwarden's callback")
		}
	})

	t.Run("Vaultwarden redeems the code at the door", func(t *testing.T) {
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"web"}, "code": {code},
			"code_verifier": {verifier}, "scope": {"api offline_access"},
			"redirect_uri":      {"https://" + vaultwardenHost + "/sso-connector.html"},
			"device_identifier": {"4b8b4f0e-9a51-4d3c-8f0e-1c2d3e4f5a6b"}, "device_name": {"chrome"}, "device_type": {"9"}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+vaultwardenHost+"/identity/connect/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Device-Type", "9")
		// Vaultwarden 1.38 requires a client version on every token request;
		// this is a supported web client's.
		req.Header.Set("Bitwarden-Client-Version", "2026.12.0")
		resp, err := vw.client(r.env).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		var tok struct {
			AccessToken string `json:"access_token"`
			Message     string `json:"message"`
		}
		_ = json.Unmarshal(body, &tok)
		if resp.StatusCode != http.StatusOK || tok.AccessToken == "" {
			// Vaultwarden's error answer is its message, which carries no token.
			t.Fatalf("Vaultwarden's token endpoint answered %d %q, want 200 with an access token", resp.StatusCode, tok.Message)
		}
	})
}
