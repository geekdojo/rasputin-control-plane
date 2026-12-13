package identitytest

// "Your account" at the app door (geekdojo/geekdojo-brain#319, PR 4) on the
// console stack: the real rasputin-api built from this tree, serving the UI
// export, against the pinned identity service under the runner's systemd,
// with the pinned Chrome reaching the app door, signin.ci.internal, and the
// console, ci.local, at the api's listener. A role-less fixture account:
//
//   - TC-319-52 (AC5, UI-1's "Your account" leg): /account's script-src, as
//     served, holds no 'unsafe-inline', 'unsafe-eval' or 'self'; its only
//     host source is https://signin.ci.internal/_next/, beside
//     'wasm-unsafe-eval'; every inline script of the page it serves is
//     listed by its sha256. Loaded in Chrome with a securitypolicyviolation
//     listener, signed out and then signed in (the signed-in sections render
//     only once the page's scripts have run), it reports no violation.
//   - TC-319-53 (APP SIGN-IN passkey): the nudge's ADD A PASSKEY on /account
//     asks for the password, then registers a passkey with Chrome's virtual
//     authenticator at RP ID signin.ci.internal, and returns to /account.
//     /api/me/credentials lists it with where "app" and no usedAt; a later
//     one-tap passkey sign-in at the app door sets usedAt; the console's
//     Profile, at ci.local, shows it as APP SIGN-IN.
//   - TC-319-54 (C18 at the app door): a removal confirmed through /account's
//     routes answers a fresh sign-in; not followed, nothing is removed;
//     followed, the app door asks for the password again (prompt=login), and
//     only after that sign-in, which returns to /account, is the passkey gone.
//
// The account's own sign-ins post from their own loopback sources, so the
// door's one-credential-post-per-source bound never holds one back; the
// browser posts one password at each door. Every wait is on a fact, bounded
// only by the test's deadline. It skips without the stack's prerequisites,
// and fails under RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest/signin"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/profile"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const yourAccountFixture = "your-account-fixture"

func TestIdentitySystemd_YourAccount_TC319_52_54(t *testing.T) {
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{})
	if s == nil {
		return
	}
	table, err := doors.New(consoleCID)
	if err != nil {
		t.Fatal(err)
	}
	id, pw := s.account(t, admin, yourAccountFixture, "")
	defer pw.Destroy()
	t.Cleanup(func() {
		if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+id, nil, nil); err != nil {
			t.Errorf("delete the fixture: %v", err)
		}
	})
	s.awaitFiles(ctx, "the api minted the app door's leaf", filepath.Join(s.dataDir, "tls", doors.AppName, "leaf.pem"))

	y := &yourAccount{s: s, ctx: ctx, door: table.App, origin: "https://" + table.App.Host, name: yourAccountFixture, pw: pw}
	// The account session, from a sign-in at the app door with the Go client.
	jar, pages, err := signin.ConsoleSignIn(ctx, signin.Console{Origin: y.origin, Transport: s.clientFrom(netip.MustParseAddr("127.0.0.6"), nil).Transport,
		Logger: s.cfg.Logger, Landing: auth.AccountPath}, y.name, pw)
	if err != nil {
		t.Fatalf("the account sign-in (pages %v): %v", pages, err)
	}
	y.jar = jar
	u, _ := url.Parse(y.origin + "/")
	for _, ck := range jar.Cookies(u) {
		if ck.Name == auth.AccountCookieName {
			y.cookie = ck.Value
		}
	}
	if y.cookie == "" {
		t.Fatal("the account sign-in left no account session")
	}
	// A console session for the same person, for the console's Profile.
	y.console = s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.7"), y.name, pw)
	y.openTab(t)

	t.Run("TC-319-52 AC5 UI-1 Your account under its script policy", y.tc52)
	t.Run("TC-319-53 an APP SIGN-IN passkey from Your account", y.tc53)
	t.Run("TC-319-54 C18 a removal from Your account waits for its fresh sign-in", y.tc54)
}

// yourAccount is the run's fixture, its sessions and its browser tab.
type yourAccount struct {
	s      *consoleStack
	ctx    context.Context
	door   doors.Door
	origin string
	name   string
	pw     secret.Value
	// jar holds the Go client's account session at the app door, and
	// cookie is that session's value.
	jar    *cookiejar.Jar
	cookie string
	// console is the same person's console session.
	console string
	// tab is the one browser tab, with a platform virtual authenticator;
	// each case makes itself the tab's test on entry.
	tab    *tab
	authID webauthn.AuthenticatorID
	// violations are the tab's securitypolicyviolation reports.
	vmu        sync.Mutex
	violations []string
	// passkey is TC-319-53's passkey, which TC-319-54 removes.
	passkey string
}

// openTab starts a browser holding the app door's and the console's names,
// and opens the tab: the violation listener and the conditional request's
// hold (conditionalWaitsJS) run before any page script, and the tab holds a
// platform virtual authenticator and no cookie.
func (y *yourAccount) openTab(t *testing.T) {
	t.Helper()
	tb := newTab(t, y.s.appBrowser(y.ctx, y.door), y.origin)
	tb.step(chromedp.ExposeFunc("rasputinCSPViolation", func(_ context.Context, v string) (bool, error) {
		y.vmu.Lock()
		defer y.vmu.Unlock()
		y.violations = append(y.violations, v)
		return true, nil
	}), "expose the violation spy")
	ctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	for _, js := range []string{violationSpy, conditionalWaitsJS} {
		if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: js}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{EnableUI: new(false)}); err != nil {
		t.Fatal(err)
	}
	y.authID = addAuthenticator(t, tb, webauthn.AuthenticatorTransportInternal)
	y.tab = tb
}

// appBrowser is the console stack's browser (browser) with the app door's
// name mapped to the api's listener too and its leaf trusted by SPKI.
func (s *consoleStack) appBrowser(ctx context.Context, app doors.Door) context.Context {
	t := s.t
	h, err := New(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{h: h, log: s.cfg.Logger, root: filepath.Join(s.work, "browser-app")}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	if err := atrest.EnsureSecretDir(e.root); err != nil {
		t.Fatal(err)
	}
	e.frontLeaf.CertPath = filepath.Join(s.dataDir, "tls", "api", "leaf.pem")
	for _, leaf := range []string{doors.HomeName, doors.AppName} {
		spki, err := spkiHash(filepath.Join(s.dataDir, "tls", leaf, "leaf.pem"))
		if err != nil {
			t.Fatal(err)
		}
		e.browserSPKI = append(e.browserSPKI, spki)
	}
	var rules []string
	for _, host := range []string{consoleCID + ".local", "sso-" + consoleCID + ".local", app.Host} {
		rules = append(rules, "MAP "+host+":443 127.0.0.1:"+s.port)
	}
	e.browserRules = strings.Join(rules, ",")
	t.Cleanup(func() {
		if err := e.Close(context.Background()); err != nil {
			t.Errorf("the browser's teardown: %v", err)
		}
	})
	bctx, _, err := e.Browser(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return bctx
}

// setCookie puts the session cookie name=value in the tab for origin.
func setCookie(t *testing.T, tb *tab, origin, name, value string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	if _, err := chromedp.Call(ctx, network.SetCookies, network.SetCookiesParams{Cookies: []*network.CookieParam{{
		Name: name, Value: value, URL: origin + "/", Path: "/", Secure: true, HTTPOnly: true, SameSite: network.CookieSameSiteLax,
	}}}); err != nil {
		t.Fatalf("Network.setCookies: %v", err)
	}
}

// accountClient is a client of the app door's account mux holding the Go
// client's account session, posting from the loopback source from.
func (y *yourAccount) accountClient(from netip.Addr) consoleClient {
	return consoleClient{c: y.s.clientFrom(from, y.jar), base: y.origin + "/"}
}

// passkeys are the account's passkeys in /api/me/credentials at the app door.
func (y *yourAccount) passkeys(t *testing.T) []profile.Credential {
	t.Helper()
	status, b := y.accountClient(netip.Addr{}).call(t, http.MethodGet, "api/me/credentials", "")
	var all []profile.Credential
	if status != http.StatusOK || json.Unmarshal(b, &all) != nil {
		t.Fatalf("/api/me/credentials = %d %s, want 200", status, b)
	}
	var out []profile.Credential
	for _, c := range all {
		if c.Kind == profile.KindPasskey {
			out = append(out, c)
		}
	}
	return out
}

// awaitPasskey waits on the fact done holds for the account's one passkey
// (the identity service's event store answering), and returns it.
func (y *yourAccount) awaitPasskey(t *testing.T, fact string, done func(profile.Credential) bool) profile.Credential {
	t.Helper()
	var pk profile.Credential
	err := proctest.Await(y.ctx, nil, func(context.Context) (bool, string, error) {
		if err := y.s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		ps := y.passkeys(t)
		if len(ps) != 1 {
			return false, "", &proctest.Final{Err: fmt.Errorf("%d passkeys listed, want 1: %+v", len(ps), ps)}
		}
		pk = ps[0]
		return done(pk), fmt.Sprintf("where %q, usedAt %v", pk.Where, pk.UsedAt), nil
	}, func(last string) { y.s.cfg.Logger.Info("your account: waiting", "fact", fact, "last", last) })
	if err != nil {
		t.Fatal(errNamed(fact, err))
	}
	return pk
}

// TC-319-52: /account's policy as served, then the page in Chrome, signed
// out and signed in, with no violation.
func (y *yourAccount) tc52(t *testing.T) {
	tb := y.tab
	tb.t = t
	req, err := http.NewRequestWithContext(y.ctx, http.MethodGet, y.origin+auth.AccountPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := y.s.client(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /account = %d (%v), want 200", resp.StatusCode, err)
	}
	policies := resp.Header.Values("Content-Security-Policy")
	if len(policies) != 1 {
		t.Fatalf("/account carries %d policies, want one: %q", len(policies), policies)
	}
	src := scriptSrc(policies[0])
	t.Logf("TC-319-52: /account's script-src: %s", strings.Join(src, " "))
	var hosts []string
	listed := map[string]bool{}
	for _, s := range src {
		switch {
		case s == "'unsafe-inline'" || s == "'unsafe-eval'" || s == "'self'":
			t.Errorf("script-src holds %s", s)
		case strings.HasPrefix(s, "'sha256-"):
			listed[strings.Trim(s, "'")] = true
		case !strings.HasPrefix(s, "'"):
			hosts = append(hosts, s)
		}
	}
	if want := y.origin + "/_next/"; len(hosts) != 1 || hosts[0] != want {
		t.Errorf("script-src's host sources are %q, want only %s", hosts, want)
	}
	if !slices.Contains(src, "'wasm-unsafe-eval'") {
		t.Error("script-src has no 'wasm-unsafe-eval'")
	}
	inline, err := inlineScripts(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(inline) == 0 {
		t.Fatal("the page served holds no inline script, so the hash check proves nothing")
	}
	for _, h := range inline {
		if !listed[h] {
			t.Errorf("the inline script %s is not listed in script-src", h)
		}
	}
	t.Logf("TC-319-52: %d inline scripts in the page served, every one listed", len(inline))

	m := tb.mark()
	tb.navigate(y.origin + auth.AccountPath)
	tb.step(chromedp.WaitVisible(chromedp.CSS(`a[href="/api/auth/signin"]`)), "wait for SIGN IN, signed out")
	setCookie(t, tb, y.origin, auth.AccountCookieName, y.cookie)
	tb.navigate(y.origin + auth.AccountPath)
	tb.step(chromedp.WaitVisible(chromedp.CSS(`#sign-in-methods`)), "wait for SIGN-IN METHODS, signed in")
	_, errs := tb.since(m)
	for _, e := range errs {
		if strings.Contains(e, "Content Security Policy") || strings.Contains(e, "Refused to") {
			t.Errorf("the console shows %s", e)
		}
	}
	y.vmu.Lock()
	defer y.vmu.Unlock()
	t.Logf("TC-319-52: %d policy violations reported", len(y.violations))
	if len(y.violations) != 0 {
		t.Errorf("policy violations: %q", y.violations)
	}
}

// scriptSrc is the script-src directive's sources in policy.
func scriptSrc(policy string) []string {
	for d := range strings.SplitSeq(policy, ";") {
		f := strings.Fields(d)
		if len(f) > 0 && f[0] == "script-src" {
			return f[1:]
		}
	}
	return nil
}

// inlineScripts is the CSP hash ("sha256-<base64>") of each inline script
// (a <script> with no src) in page, read as a browser reads it.
func inlineScripts(page []byte) ([]string, error) {
	z := html.NewTokenizer(bytes.NewReader(page))
	var out []string
	in := false
	var text []byte
	for {
		switch z.Next() {
		case html.ErrorToken:
			if err := z.Err(); !errors.Is(err, io.EOF) {
				return nil, err
			}
			return out, nil
		case html.StartTagToken:
			name, more := z.TagName()
			if atom.Lookup(name) != atom.Script {
				continue
			}
			in, text = true, text[:0]
			for more {
				var k []byte
				k, _, more = z.TagAttr()
				if strings.EqualFold(string(k), "src") {
					in = false
				}
			}
		case html.TextToken:
			if in {
				text = append(text, z.Text()...)
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); in && atom.Lookup(name) == atom.Script {
				sum := sha256.Sum256(text)
				out = append(out, "sha256-"+base64.StdEncoding.EncodeToString(sum[:]))
				in = false
			}
		}
	}
}

// TC-319-53: ADD A PASSKEY from the nudge, where it works and when it was
// used, and the console's Profile.
func (y *yourAccount) tc53(t *testing.T) {
	tb := y.tab
	tb.t = t
	if got := tb.submit(chromedp.Click(chromedp.CSS(`[data-nudge] button`)), "press the nudge's ADD A PASSKEY"); got != "login-login" {
		t.Fatalf("the nudge's fresh sign-in opened %q", got)
	}
	if got := signIn(tb, y.name, y.pw); got != "login-webauthn-register" {
		t.Fatalf("the page right after the password is %q, want login-webauthn-register", got)
	}
	tb.step(chromedp.SetValue(chromedp.ID("rasputin-passkey-name"), "TC-319-53 phone"), "type the NAME")
	tb.submit(chromedp.Click(chromedp.ID("rasputin-passkey-this-device")), "register the passkey")
	if at := evalT[string](tb, `location.host + location.pathname + location.search`); at != y.door.Host+auth.AccountPath {
		t.Fatalf("the registration returned to %s, want %s%s", at, y.door.Host, auth.AccountPath)
	}
	tb.step(chromedp.WaitVisible(chromedp.CSS(`#sign-in-methods`)), "wait for SIGN-IN METHODS after the registration")
	ctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	auths, err := chromedp.Call(ctx, webauthn.GetCredentials, webauthn.GetCredentialsParams{AuthenticatorID: y.authID})
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	if len(auths.Credentials) != 1 || auths.Credentials[0].RpID != y.door.Host {
		t.Fatalf("the authenticator holds %+v, want one passkey at RP ID %s", auths.Credentials, y.door.Host)
	}

	pk := y.awaitPasskey(t, "the passkey's registration event read", func(c profile.Credential) bool { return c.Where == "home" || c.Where == "app" })
	if pk.Where != "app" || pk.UsedAt != nil {
		t.Errorf("the new passkey: where %q, usedAt %v; want app and never used", pk.Where, pk.UsedAt)
	}
	y.passkey = pk.ID

	// A later one-tap passkey sign-in at the app door.
	ctx, cancel = context.WithTimeout(tb.ctx, stepTimeout)
	_, err = chromedp.Call(ctx, network.DeleteCookies, network.DeleteCookiesParams{Name: auth.AccountCookieName, URL: y.origin + "/"})
	cancel()
	if err != nil {
		t.Fatalf("Network.deleteCookies: %v", err)
	}
	tb.navigate(y.origin + auth.AccountPath)
	tb.step(chromedp.WaitVisible(chromedp.CSS(`a[href="/api/auth/signin"]`)), "wait for SIGN IN, signed out")
	if got := tb.submit(chromedp.Click(chromedp.CSS(`a[href="/api/auth/signin"]`)), "press SIGN IN"); got != "login-login" {
		t.Fatalf("SIGN IN opened %q", got)
	}
	pressPasskeyToAccount(t, tb)
	if pk := y.awaitPasskey(t, "the passkey sign-in read", func(c profile.Credential) bool { return c.UsedAt != nil }); pk.Where != "app" {
		t.Errorf("after the sign-in the passkey reads where %q, want app", pk.Where)
	}

	// The console's Profile lists it as APP SIGN-IN.
	console := "https://" + consoleCID + ".local"
	setCookie(t, tb, console, auth.SessionCookieName, y.console)
	tb.navigate(console + auth.ConsoleProfilePath)
	row := fmt.Sprintf(`[data-credential=%q]`, y.passkey)
	tb.step(chromedp.WaitVisible(chromedp.CSS(row)), "wait for the passkey's row on the console's Profile")
	text := evalT[string](tb, `document.querySelector(`+fmt.Sprintf("%q", row)+`).textContent`)
	if !strings.Contains(text, "APP SIGN-IN") || strings.Contains(text, "HOME SIGN-IN") {
		t.Errorf("the console's Profile shows the passkey as %q, want APP SIGN-IN", text)
	}
}

// pressPasskeyToAccount presses SIGN IN WITH A PASSKEY on the app door's
// sign-in page, as pressPasskeyTo does, and waits for "Your account", which
// carries no page id: its YOUR ACCOUNT section, shown only signed in. It
// fails unless the page submitted exactly one passkey sign-in.
func pressPasskeyToAccount(t *testing.T, tb *tab) {
	t.Helper()
	m := tb.mark()
	ctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	starts, err := chromedp.Run(ctx, chromedp.Evaluate[bool](startsConditionalJS, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("whether the page starts a conditional request: %v", err)
	}
	var steps []chromedp.Action[chromedp.Void]
	if starts {
		steps = append(steps, chromedp.WaitReady(chromedp.CSS(`html[data-rasputin-conditional]`)))
	}
	steps = append(steps,
		chromedp.Evaluate[chromedp.Void](`(() => { const b = document.getElementById('authenticateWebAuthnButton'); if (b) b.click(); })()`),
		chromedp.WaitVisible(chromedp.CSS(`#your-account`)),
	)
	_, err = chromedp.Run(ctx, chromedp.Steps(steps...))
	reqs, errs := tb.since(m)
	var sent []string
	posts := 0
	for _, r := range reqs {
		sent = append(sent, fmt.Sprintf("%s %s %d %s", r.method, redactURL(r.url), r.status, r.failed))
		if r.method == http.MethodPost && strings.Contains(r.url, "/login-actions/authenticate") {
			posts++
		}
	}
	if err != nil {
		t.Fatalf("the passkey sign-in did not reach Your account (the page starts a conditional request: %t): %v; the requests since: %q; the console since: %q", starts, err, sent, errs)
	}
	if posts != 1 {
		t.Fatalf("the passkey sign-in posted to login-actions/authenticate %d times, want once; the requests since: %q", posts, sent)
	}
}

// TC-319-54: the removal's two calls, as /account makes them, its fresh
// sign-in not followed and then followed.
func (y *yourAccount) tc54(t *testing.T) {
	if y.passkey == "" {
		t.Fatal("TC-319-53 registered no passkey")
	}
	from := netip.MustParseAddr("127.0.0.8")
	c := y.accountClient(from)
	path := "api/me/credentials/" + url.PathEscape(y.passkey)
	status, b := c.call(t, http.MethodDelete, path, "{}")
	var confirm struct {
		Code       string `json:"code"`
		StateToken string `json:"stateToken"`
	}
	if status != http.StatusConflict || json.Unmarshal(b, &confirm) != nil || confirm.Code != "confirm_needed" || confirm.StateToken == "" {
		t.Fatalf("the first DELETE = %d %s, want 409 confirm_needed with a token", status, b)
	}
	tok, _ := json.Marshal(map[string]string{"stateToken": confirm.StateToken})
	status, b = c.call(t, http.MethodDelete, path, string(tok))
	var fresh struct {
		Next string `json:"next"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &fresh) != nil || !strings.HasPrefix(fresh.Next, "/api/auth/signin?") {
		t.Fatalf("the confirmed DELETE = %d %s, want 200 with next", status, b)
	}

	// Not followed: the passkey is still listed.
	if ps := y.passkeys(t); len(ps) != 1 || ps[0].ID != y.passkey {
		t.Fatalf("before the fresh sign-in the passkeys are %+v, want %s still listed", ps, y.passkey)
	}

	// Followed: the door asks for the password again, and the removal runs
	// at that sign-in's callback, which returns to /account.
	g := &goClient{t: t, jar: y.jar, c: y.s.clientFrom(from, y.jar)}
	first := g.send(http.MethodGet, y.origin+fresh.Next, nil, nil)
	if first.loc == nil {
		t.Fatalf("next answered %d with no redirect", first.status)
	}
	if q := first.loc.Query(); q.Get("prompt") != "login" || q.Get("client_id") != "rasputin-account" || first.loc.Host != y.door.Host {
		t.Errorf("next sent the browser to %s with client_id %q and prompt %q, want %s, rasputin-account and login",
			first.loc.Host, q.Get("client_id"), q.Get("prompt"), y.door.Host)
	}
	a := g.follow(first.at.ResolveReference(first.loc).String())
	if a.pageID() != "login-login" {
		t.Fatalf("the removal's fresh sign-in reached %q (%d), want the password asked for again", a.pageID(), a.status)
	}
	if ps := y.passkeys(t); len(ps) != 1 {
		t.Fatalf("the passkey was removed before the password was given again: %+v", ps)
	}
	a = g.submit(a, "kc-form-login", map[string]string{"username": y.name, "password": string(y.pw.Reveal())})
	if a.at == nil || a.at.Host != y.door.Host || a.at.Path != auth.AccountPath || a.at.RawQuery != "" {
		t.Fatalf("the fresh sign-in ended at %v (%d), want %s%s with no sentence", a.at, a.status, y.door.Host, auth.AccountPath)
	}
	err := proctest.Await(y.ctx, nil, func(context.Context) (bool, string, error) {
		if err := y.s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		ps := y.passkeys(t)
		return len(ps) == 0, fmt.Sprintf("%d passkeys listed", len(ps)), nil
	}, func(last string) { y.s.cfg.Logger.Info("your account: waiting for the removal", "last", last) })
	if err != nil {
		t.Fatal(errNamed("the passkey removed after the fresh sign-in", err))
	}
}
