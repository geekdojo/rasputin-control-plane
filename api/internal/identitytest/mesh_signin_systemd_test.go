package identitytest

// CI SO-8, SO-8c, SO-8d's sign-in leg, SO-16 and TS-24
// (geekdojo/geekdojo-brain#1035, TC-1035-20 to -28 and -33): a household
// device joins the private network by signing in at the home door. These
// are the helpers TestIdentitySystemd_MeshPortlessJoin's sign-in phases use.
//
// The api's Headscale reaches the home door's issuer at sso-ci.local through
// host-gateway. On an appliance the api listens on :443 on every address;
// CI's api keeps its loopback bind (Keycloak's back-channel logout posts to
// 127.0.0.1, and a wildcard :443 bind fails on some runners), so a test
// relay forwards the default bridge's gateway :443 to it, SNI intact.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest/signin"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const (
	// meshSignInUser is the user-role fixture that joins by signing in.
	meshSignInUser = "mesh-signin-user"
	// meshSignInNone is the fixture with no app access.
	meshSignInNone = "mesh-signin-none"
	// harnessListenHost is the harness coordinator's loopback address: its
	// STUN port is published on the same host, and the api's Headscale
	// already holds 127.0.0.1:3478.
	harnessListenHost = "127.0.0.9"
	// meshPausedAlert is the api's paused sign-in warning's id.
	meshPausedAlert = mesh.SignInPausedAlertID
)

// hsUser is one `headscale users list -o json` entry, in part.
type hsUser struct {
	ID          uint64 `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	ProviderID  string `json:"provider_id"`
}

// hsNode is one `headscale nodes list -o json` entry, in part.
type hsNode struct {
	Name      string `json:"name"`
	GivenName string `json:"given_name"`
	User      hsUser `json:"user"`
}

// signInJob is one mesh.signin_converge Job and its step's output.
type signInJob struct {
	ID, Status string
	Created    time.Time
	Output     struct {
		Secret    string `json:"secret"`
		Restarted bool   `json:"restarted"`
		Live      bool   `json:"live"`
		StartedAt string `json:"started_at"`
		Waiting   string `json:"waiting"`
	}
}

// bridgeForward relays the default bridge's gateway :443, which
// host-gateway names inside a container, to the api's loopback listener, for
// the test's lifetime.
func (p *portless) bridgeForward(apiAddr string) {
	t := p.t
	t.Helper()
	out, err := p.docker("network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}")
	gw, perr := netip.ParseAddr(strings.TrimSpace(out))
	if err != nil || perr != nil {
		t.Fatalf("the default bridge's gateway: %v %v: %s", err, perr, out)
	}
	r, err := newRelay(net.JoinHostPort(gw.String(), "443"), apiAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.close)
}

// users is the coordinator in container c's users.
func (p *portless) users(c string) []hsUser {
	p.t.Helper()
	var us []hsUser
	if err := json.Unmarshal([]byte(p.mustDocker("exec", c, "headscale", "users", "list", "-o", "json")), &us); err != nil {
		p.t.Fatalf("%s users list: %v", c, err)
	}
	return us
}

// nodes is the coordinator in container c's nodes.
func (p *portless) nodes(c string) []hsNode {
	p.t.Helper()
	var ns []hsNode
	if err := json.Unmarshal([]byte(p.mustDocker("exec", c, "headscale", "nodes", "list", "-o", "json")), &ns); err != nil {
		p.t.Fatalf("%s nodes list: %v", c, err)
	}
	return ns
}

// userNamed is the coordinator's user named name, if any.
func (p *portless) userNamed(c, name string) (hsUser, bool) {
	for _, u := range p.users(c) {
		if u.Name == name {
			return u, true
		}
	}
	return hsUser{}, false
}

// startJoin starts client c's tailscale up at login with no key and returns
// the AuthURL it prints.
func (p *portless) startJoin(ctx context.Context, s *consoleStack, c, login, hostname string) string {
	p.t.Helper()
	p.mustDocker("exec", "-d", c, "tailscale", "--socket="+tsSocket, "up", "--login-server="+login, "--hostname="+hostname)
	var authURL string
	p.await(ctx, s, c+" prints its AuthURL", func() (bool, string) {
		authURL = p.status(c).AuthURL
		return authURL != "", "no AuthURL yet"
	})
	return authURL
}

// appRole sets the account's app access, rasputin_app_role, to role.
func appRole(t *testing.T, admin *idclient.Session, id, role string) {
	t.Helper()
	userAttribute(t, admin, id, "rasputin_app_role", role)
}

// userAttribute sets the account's attribute name to values, keeping its
// other attributes.
func userAttribute(t *testing.T, admin *idclient.Session, id, name string, values ...string) {
	t.Helper()
	path := "/admin/realms/" + baselineRealm + "/users/" + id
	var rep map[string]any
	if _, err := admin.Admin(t.Context(), http.MethodGet, path, nil, &rep); err != nil {
		t.Fatalf("read %s: %v", id, err)
	}
	attrs, _ := rep["attributes"].(map[string]any)
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs[name] = values
	rep["attributes"] = attrs
	if _, err := admin.Admin(t.Context(), http.MethodPut, path, rep, nil); err != nil {
		t.Fatalf("set %s's %s to %v: %v", id, name, values, err)
	}
}

// meshSecret is rasputin-mesh's client secret, read the way the api reads it.
func meshSecret(t *testing.T, admin *idclient.Session) secret.Value {
	t.Helper()
	var clients []struct {
		ID string `json:"id"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm+"/clients?clientId="+baselineMesh, nil, &clients); err != nil || len(clients) != 1 {
		t.Fatalf("the mesh client: %d found, %v", len(clients), err)
	}
	var cred struct {
		Value string `json:"value"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm+"/clients/"+url.PathEscape(clients[0].ID)+"/client-secret", nil, &cred); err != nil || cred.Value == "" {
		t.Fatalf("the mesh client's secret: empty or %v", err)
	}
	return secret.New([]byte(cred.Value))
}

// signInJobs is every mesh.signin_converge Job created at or after since,
// oldest first, with its step's output when it has one.
func (p *portless) signInJobs(s *consoleStack, since time.Time) []signInJob {
	p.t.Helper()
	if p.db == nil {
		p.db = openRO(p.t, filepath.Join(s.dataDir, "rasputin.db"))
	}
	rows, err := p.db.QueryContext(p.ctx, `SELECT j.id, j.status, j.created_at, COALESCE(st.result, '')
		FROM jobs j LEFT JOIN job_steps st ON st.job_id = j.id AND st.name = 'converge'
		WHERE j.kind = ? AND j.created_at >= ? ORDER BY j.created_at, j.id`, mesh.SignInKind, since.UnixMilli())
	if err != nil {
		p.t.Fatalf("read the %s Jobs: %v", mesh.SignInKind, err)
	}
	defer func() { _ = rows.Close() }()
	var out []signInJob
	for rows.Next() {
		var j signInJob
		var created int64
		var result string
		if err := rows.Scan(&j.ID, &j.Status, &created, &result); err != nil {
			p.t.Fatal(err)
		}
		j.Created = time.UnixMilli(created)
		if result != "" {
			if err := json.Unmarshal([]byte(result), &j.Output); err != nil {
				p.t.Fatalf("Job %s's output %q: %v", j.ID, result, err)
			}
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		p.t.Fatal(err)
	}
	return out
}

// awaitLiveJob waits on the fact that a mesh.signin_converge Job created at
// or after since succeeded with restarted and live, and returns it.
func (p *portless) awaitLiveJob(ctx context.Context, s *consoleStack, since time.Time) signInJob {
	p.t.Helper()
	var got signInJob
	p.await(ctx, s, "a "+mesh.SignInKind+" Job succeeds with restarted:true, live:true", func() (bool, string) {
		jobs := p.signInJobs(s, since)
		for _, j := range jobs {
			if j.Status == "succeeded" && j.Output.Restarted && j.Output.Live {
				got = j
				return true, ""
			}
		}
		return false, fmt.Sprintf("%+v", jobs)
	})
	return got
}

// alertIDs is GET /api/alerts' ids, read with the console session c.
func alertIDs(t *testing.T, c consoleClient) []string {
	t.Helper()
	status, b := c.call(t, http.MethodGet, "api/alerts", "")
	if status != http.StatusOK {
		t.Fatalf("GET /api/alerts: %d %.200s", status, b)
	}
	var list []alert
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatalf("GET /api/alerts: %v: %.200s", err, b)
	}
	var ids []string
	for _, a := range list {
		ids = append(ids, a.ID)
	}
	return ids
}

// callbackStatus is the status a GET of /oidc/callback with no parameters
// answers at Headscale's own listener base: 400 while its sign-in provider
// is built, 404 while it is not (T362).
func (p *portless) callbackStatus(ctx context.Context, s *consoleStack, base string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/oidc/callback", nil)
	if err != nil {
		return 0, err
	}
	resp, err := p.meshClient(s).Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// meshClient trusts only the stack's controlplane CA, which issues both
// coordinators' leaves, and dials what each URL names.
func (p *portless) meshClient(s *consoleStack) *http.Client {
	c := s.clientAt("", nil)
	tr := c.Transport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second}).DialContext
	c.Transport = tr
	return c
}

// joinTransport dials each host in routes at its address, and every other
// name at the api's https listener, from the loopback source local.
func (s *consoleStack) joinTransport(local netip.Addr, routes map[string]string) http.RoundTripper {
	tr := s.clientFrom(local, nil).Transport.(*http.Transport).Clone()
	dialer := &net.Dialer{Timeout: 30 * time.Second, LocalAddr: &net.TCPAddr{IP: local.AsSlice()}}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if to, ok := routes[addr]; ok {
			return (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, network, to)
		}
		return dialer.DialContext(ctx, network, s.httpsAddr())
	}
	return tr
}

// harnessEnv is a harness Env for one more coordinator, torn down with the
// test.
func (s *consoleStack) harnessEnv(name string) *Env {
	t := s.t
	t.Helper()
	h, err := New(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{h: h, log: s.cfg.Logger, docker: docker{bin: s.cfg.DockerBin, run: s.cfg.Run}, root: filepath.Join(s.work, name)}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	if err := atrest.EnsureSecretDir(e.root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			if c := e.HeadscaleContainer(); c != "" {
				out, _ := s.cfg.Run(context.Background(), s.cfg.DockerBin, "logs", "--tail", "60", c)
				t.Logf("--- %s log (tail) ---\n%s", c, out)
			}
		}
		if err := e.Close(context.Background()); err != nil {
			t.Errorf("the %s teardown: %v", name, err)
		}
	})
	return e
}

// confirmButton is the button on Headscale's confirmation page.
const confirmButton = `form[method="POST"] button[type="submit"]`

// browserJoin is a person's join in the pinned Chrome: client c's AuthURL,
// the sign-in at the home door as name, Headscale's callback and its
// confirmation page. It returns the authorization request Chrome sent and
// the state_ and nonce_ cookies it held on the way.
func (p *portless) browserJoin(ctx context.Context, s *consoleStack, bctx context.Context, authURL, name string, pw secret.Value) (request, []*network.Cookie) {
	p.t.Helper()
	tb, auth, csrf := p.browserToConfirm(bctx, authURL, name, pw)
	tb.submit(chromedp.Click(chromedp.CSS(confirmButton)), "press Confirm registration")
	return auth, csrf
}

// browserToConfirm is browserJoin up to Headscale's confirmation page, which
// the returned tab shows with its button not pressed.
func (p *portless) browserToConfirm(bctx context.Context, authURL, name string, pw secret.Value) (*tab, request, []*network.Cookie) {
	t := p.t
	t.Helper()
	tb := newTab(t, bctx, "https://"+consoleCID+".local")
	m := tb.mark()
	if id := tb.navigate(authURL); id != "login-login" {
		t.Fatalf("%s led to %q, want the home door's sign-in page", authURL, id)
	}
	var auth request
	reqs, _ := tb.since(m)
	for _, r := range reqs {
		if u, err := url.Parse(r.url); err == nil && u.Host == "sso-"+consoleCID+".local" && strings.HasSuffix(u.Path, "/protocol/openid-connect/auth") {
			auth = r
		}
	}
	cctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	res, err := chromedp.Call(cctx, network.GetCookies, network.GetCookiesParams{URLs: []string{"https://" + consoleCID + ".local/oidc/callback"}})
	if err != nil {
		t.Fatal(err)
	}
	var csrf []*network.Cookie
	for _, c := range res.Cookies {
		if strings.HasPrefix(c.Name, "state_") || strings.HasPrefix(c.Name, "nonce_") {
			csrf = append(csrf, c)
		}
	}
	signIn(tb, name, pw)
	if path := evalT[string](tb, `location.pathname`); !strings.HasPrefix(path, "/register/confirm/") {
		t.Fatalf("the sign-in led to %s, want Headscale's confirmation page", path)
	}
	return tb, auth, csrf
}

// checkAuthRequest is TC-1035-23's authorization request: prompt=login,
// PKCE S256 and the scope Headscale is rendered with.
func checkAuthRequest(t *testing.T, auth request) {
	t.Helper()
	u, err := url.Parse(auth.url)
	if err != nil || auth.url == "" {
		t.Errorf("Chrome sent no authorization request to the home door (%v)", err)
		return
	}
	q := u.Query()
	for k, want := range map[string]string{"prompt": "login", "code_challenge_method": "S256", "scope": "openid profile email",
		"client_id": baselineMesh, "redirect_uri": "https://" + consoleCID + ".local/oidc/callback"} {
		if q.Get(k) != want {
			t.Errorf("the authorization request's %s is %q, want %q", k, q.Get(k), want)
		}
	}
}

// checkLaxCookies is TC-1035-23's cookie rule: the state_ and nonce_
// cookies are SameSite=Lax, one of each.
func checkLaxCookies(t *testing.T, cs []*network.Cookie) {
	t.Helper()
	var names []string
	for _, c := range cs {
		names = append(names, strings.SplitN(c.Name, "_", 2)[0])
		if c.SameSite != network.CookieSameSiteLax {
			t.Errorf("cookie %s is SameSite=%q, want Lax", c.Name, c.SameSite)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"nonce", "state"}) {
		t.Errorf("Chrome held %v on /oidc/callback, want one state_ and one nonce_ cookie", names)
	}
}

// harnessSignIn is the harness coordinator's SignInConfig: the production
// door, both mappings, the issuer required at start and allowed_groups
// [admin] (TC-1035-20, TC-1035-26).
func harnessSignIn(t *testing.T) *mesh.SignInConfig {
	t.Helper()
	table, err := doors.New(consoleCID)
	if err != nil {
		t.Fatal(err)
	}
	return &mesh.SignInConfig{Issuer: table.Home.Issuer, ClientID: baselineMesh,
		Hosts: []string{consoleCID + ".local", table.Home.Host}, AllowedGroups: []string{"admin"}, RequireIssuerAtStart: true}
}

// replayRefused is TC-1035-26's walk: client f's registration at the
// harness listener, the user-role fixture's sign-in at the home door, which
// the realm gate passes, and the callback replayed to the harness listener
// with the jar's state_ and nonce_ cookies. It returns the callback's status.
func (p *portless) replayRefused(ctx context.Context, s *consoleStack, harnessURL, authURL, name string, pw secret.Value) int {
	t := p.t
	t.Helper()
	hu, err := url.Parse(harnessURL)
	if err != nil {
		t.Fatal(err)
	}
	front := consoleCID + ".local:" + hu.Port()
	tr := s.joinTransport(netip.MustParseAddr("127.0.0.8"), map[string]string{front: hu.Host})
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: tr, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	reg, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	reg.Host = front
	resp, err := c.Get(reg.String())
	if err != nil {
		t.Fatalf("GET the harness's registration page: %v", err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if resp.StatusCode != http.StatusFound || err != nil {
		t.Fatalf("the harness's registration page answered %d (%v), want 302 to the home door", resp.StatusCode, err)
	}
	cb, err := signin.WalkToCallback(ctx, tr, jar, loc.String(), name, pw)
	if err != nil {
		t.Fatalf("the user-role fixture's sign-in for the harness: %v", err)
	}
	if cb.Path != "/oidc/callback" || cb.Query().Get("code") == "" {
		t.Fatalf("the home door returned to %s, want the harness's callback with a code", cb.Redacted())
	}
	cb.Host = front
	resp, err = c.Get(cb.String())
	if err != nil {
		t.Fatalf("replay the callback to the harness: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// refusedNoAccess is TC-1035-25's walk: the role-less fixture's sign-in for
// authURL's join, from its own source. It returns the walk's error.
func (p *portless) refusedNoAccess(ctx context.Context, s *consoleStack, authURL, name string, pw secret.Value) error {
	t := p.t
	t.Helper()
	tr := s.joinTransport(netip.MustParseAddr("127.0.0.7"), nil)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: tr, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatalf("GET %s: %v", authURL, err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if resp.StatusCode != http.StatusFound || err != nil {
		t.Fatalf("%s answered %d (%v), want 302 to the home door", authURL, resp.StatusCode, err)
	}
	_, err = signin.WalkToCallback(ctx, tr, jar, loc.String(), name, pw)
	return err
}

// checkNoAccess holds TC-1035-25's walk to the apps' no-access sentence.
func checkNoAccess(t *testing.T, err error) {
	t.Helper()
	var re *signin.RefusedError
	if !errors.As(err, &re) || re.Message != flows.SentenceNoAppAccess {
		t.Errorf("the role-less join's sign-in ended with %v, want the page saying %q", err, flows.SentenceNoAppAccess)
	}
}

// logLines is api.log's lines holding every one of subs.
func (s *consoleStack) logLines(subs ...string) []string {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Join(s.out, "api.log"))
	if err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		all := true
		for _, sub := range subs {
			all = all && strings.Contains(l, sub)
		}
		if all {
			out = append(out, l)
		}
	}
	return out
}

// openRO opens rasputin.db at path read-only, closed with the test.
func openRO(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
