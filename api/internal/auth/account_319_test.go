package auth

// "Your account" at the app door (geekdojo/geekdojo-brain#319, PR 3): the
// rasputin-account sign-in, its account sessions, the per-door routing of a
// fresh sign-in, the back channel per client and me at the app door.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const (
	rigApp        = "signin.ci.internal"
	accountClient = "rasputin-account"
)

// accountRig is the sign-in rig with the account sign-in installed beside
// the console's, over the same fakes and issuer, and the account routes'
// mux.
type accountRig struct {
	*signinRig
	acct *SignIn
	ah   http.Handler
}

// accountDeps is the account instance's whole dependency list over r's
// fakes.
func (r *signinRig) accountDeps(t *testing.T) SignInDeps {
	t.Helper()
	v, err := idtoken.New(context.Background(), r.app.Issuer, accountClient, r.is.keyClient(), r.f.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return SignInDeps{
		Door: r.app, Host: rigApp, ClientID: accountClient, Realm: "rasputin",
		Exchanger: r.ex, Verifier: v, Ender: r.ender, Ready: fakeReady{}, Sessions: r.f.accounts,
		Cookies: AccountCookies(), Landing: AccountLanding(),
		Setup: r.setup, CodesSetup: r.codes, RequireMFA: r.require,
		Actions: map[string]Action{"test-action": r.action}, Clock: r.clock, Now: r.f.clock.Now, Rand: rand.Reader, Log: r.si.d.Log,
	}
}

func newAccountRig(t *testing.T) *accountRig {
	t.Helper()
	r := newSigninRig(t)
	acct, err := NewSignIn(r.accountDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.f.svc.SetAccountSignIn(acct); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	r.f.svc.RegisterAccountRoutes(mux)
	return &accountRig{signinRig: r, acct: acct, ah: mux}
}

// accountCookie mints an account session for p straight through the store.
func accountCookie(t *testing.T, f *authFixture, p Principal) *http.Cookie {
	t.Helper()
	if p.Session.SID == "" {
		p.Session.SID = "sid-" + p.Sub
	}
	v, err := f.accounts.Create(f.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Destroy)
	return &http.Cookie{Name: AccountCookieName, Value: string(v.Reveal())}
}

// beginAccount starts an account sign-in at the app door.
func (a *accountRig) beginAccount(t *testing.T) begun {
	t.Helper()
	w := serve(a.ah, rigApp, "/api/auth/signin")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("signin: %d %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	b := begun{q: loc.Query(), loc: loc, pending: cookieOf(w, AccountCookies().Pending)}
	if b.pending == nil {
		t.Fatal("the account sign-in set no account pending cookie")
	}
	return b
}

// accountClaims are a valid ID token's claims for b at the app door.
func (a *accountRig) accountClaims(b begun, sub string) map[string]any {
	c := a.idClaims(b)
	c["iss"], c["aud"], c["azp"], c["sub"] = a.app.Issuer, accountClient, accountClient, sub
	return c
}

// accountCallback is the app door's return for b, signed in as sub, with
// extra on the query.
func (a *accountRig) accountCallback(t *testing.T, b begun, sub string, extra url.Values) *httptest.ResponseRecorder {
	t.Helper()
	a.ex.set(a.is.sign(t, a.accountClaims(b, sub)), nil)
	q := url.Values{"state": {b.q.Get("state")}, "code": {"code-319"}, "iss": {a.app.Issuer}, "session_state": {"ss-1"}}
	for k, vs := range extra {
		q[k] = vs
	}
	return serve(a.ah, rigApp, "/api/auth/callback?"+q.Encode(), b.pending)
}

// meOn is GET /api/auth/me's status and body on h at host.
func meOn(t *testing.T, h http.Handler, host string, c *http.Cookie) (int, map[string]any) {
	t.Helper()
	var cookies []*http.Cookie
	if c != nil {
		cookies = append(cookies, c)
	}
	w := serve(h, host, "/api/auth/me", cookies...)
	var m map[string]any
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, m
}

// TC-319-37: the account instance by data: its redirect URI and cookies,
// a start on any other host refused, the console-only collaborators refused
// for it and required for the console's, and every required collaborator
// required.
func TestAccountSignIn_TC319_37_ByData(t *testing.T) {
	a := newAccountRig(t)
	b := a.beginAccount(t)
	if got := b.q.Get("redirect_uri"); got != "https://signin.ci.internal/api/auth/callback" {
		t.Errorf("redirect_uri %q", got)
	}
	if b.q.Get("client_id") != accountClient || b.loc.Host != a.app.Host {
		t.Errorf("authorization at %s for %s, want the app door for %s", b.loc.Host, b.q.Get("client_id"), accountClient)
	}
	if b.pending.Name != "__Host-rasputin-account-pending" {
		t.Errorf("pending cookie %q", b.pending.Name)
	}
	w := a.accountCallback(t, b, rigSub, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account" {
		t.Errorf("callback %d %s, want 303 /account", w.Code, w.Header().Get("Location"))
	}
	if cookieOf(w, "__Host-rasputin-account") == nil || cookieOf(w, SessionCookieName) != nil {
		t.Error("the account sign-in did not set exactly the account session cookie")
	}

	t.Run("another host", func(t *testing.T) {
		for _, host := range []string{rigConsole, "sso-ci.local", "immich.ci.internal"} {
			w := serve(a.ah, host, "/api/auth/signin")
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account?signin=wrong-host" ||
				cookieOf(w, AccountCookies().Pending) != nil {
				t.Errorf("%s: %d %s, want 303 /account?signin=wrong-host and no pending cookie", host, w.Code, w.Header().Get("Location"))
			}
		}
	})

	t.Run("console callback is the console's alone", func(t *testing.T) {
		d := a.accountDeps(t)
		d.Console = a.si.d.Console
		if _, err := NewSignIn(d); err == nil {
			t.Error("an account instance with a console callback was built")
		}
		c := a.si.d
		c.Console = nil
		if _, err := NewSignIn(c); err == nil {
			t.Error("a console instance without its console callback was built")
		}
	})

	t.Run("every collaborator required", func(t *testing.T) {
		for name, mut := range map[string]func(*SignInDeps){
			"Setup":      func(d *SignInDeps) { d.Setup = nil },
			"CodesSetup": func(d *SignInDeps) { d.CodesSetup = nil },
			"RequireMFA": func(d *SignInDeps) { d.RequireMFA = nil },
			"Actions":    func(d *SignInDeps) { d.Actions = nil },
			"Verifier":   func(d *SignInDeps) { d.Verifier = nil },
			"Exchanger":  func(d *SignInDeps) { d.Exchanger = nil },
			"Ender":      func(d *SignInDeps) { d.Ender = nil },
			"Ready":      func(d *SignInDeps) { d.Ready = nil },
			"Sessions":   func(d *SignInDeps) { d.Sessions = nil },
			"Cookies":    func(d *SignInDeps) { d.Cookies = Cookies{} },
			"Landing":    func(d *SignInDeps) { d.Landing = Landing{} },
			"Host":       func(d *SignInDeps) { d.Host = "" },
		} {
			d := a.accountDeps(t)
			mut(&d)
			if _, err := NewSignIn(d); err == nil {
				t.Errorf("an account instance without %s was built", name)
			}
		}
	})

	t.Run("SetAccountSignIn takes only an account instance", func(t *testing.T) {
		if err := a.f.svc.SetAccountSignIn(a.si); !errors.Is(err, ErrNotAccountSignIn) {
			t.Errorf("the console instance installed as the account's: %v", err)
		}
		if err := a.f.svc.SetAccountSignIn(nil); !errors.Is(err, ErrNotAccountSignIn) {
			t.Errorf("nil installed: %v", err)
		}
	})
}

// TC-319-38: the first-ever sign-in during first run at the app door
// claims nothing and gives nothing: its session is an account session with
// no roles and exactly the self task's operations.
func TestAccountCallback_TC319_38_NoConsolePowers(t *testing.T) {
	a := newAccountRig(t)
	a.first.set(true, nil)
	w := a.accountCallback(t, a.beginAccount(t), rigSub, nil)
	c := cookieOf(w, AccountCookieName)
	if w.Code != http.StatusSeeOther || c == nil {
		t.Fatalf("callback %d %s", w.Code, w.Header().Get("Location"))
	}
	if n := a.f.countRows(t, "first_admin"); n != 0 {
		t.Errorf("%d first-run rows, want 0", n)
	}
	if a.claimer.calls != 0 || len(a.giver.gave()) != 0 || len(a.observer.seen()) != 0 {
		t.Errorf("claimer %d, gave %v, observer %v: want none", a.claimer.calls, a.giver.gave(), a.observer.seen())
	}
	if a.f.countRows(t, "console_sessions") != 0 || a.f.countRows(t, "account_sessions") != 1 {
		t.Error("the app door minted something other than one account session")
	}
	p, ok, err := a.f.accounts.Resolve(a.f.ctx, secretOf(c))
	if err != nil || !ok || p.Session.Kind != SessionAccount || p.Roles != nil {
		t.Fatalf("resolved %+v %v %v, want Kind account and Roles nil", p, ok, err)
	}
	code, me := meOn(t, a.ah, rigApp, c)
	if code != http.StatusOK || !sameOps(me["operations"], selfCaps) || me["session"] != "account" {
		t.Errorf("me %d %v, want the self operations and session account", code, me)
	}
}

// TC-319-39: the account session store: mint and resolve, seven days,
// the ends and the count, the cookie's hash only; SetRolesBySub through
// WatchedSessions rewrites console rows alone; a prior release's database
// opens, gains account_sessions and keeps its console rows.
func TestAccountSessions_TC319_39(t *testing.T) {
	f := newAuthFixture(t)
	p := Principal{Sub: "sub-a", Name: "a", Roles: []string{"admin"}, Session: SessionRef{SID: "sid-1"}}
	v, err := f.accounts.Create(f.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := f.accounts.Resolve(f.ctx, v)
	if err != nil || !ok || got.Sub != "sub-a" || got.Session.SID != "sid-1" || got.Session.Kind != SessionAccount || got.Roles != nil {
		t.Fatalf("Resolve = %+v %v %v", got, ok, err)
	}
	var hash string
	if err := f.store.db.QueryRowContext(f.ctx, `SELECT token_hash FROM account_sessions`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash != hashOf(string(v.Reveal())) || hash == string(v.Reveal()) {
		t.Error("the row holds something other than the cookie's hash")
	}
	f.clock.Add(sessionLifetime - time.Second)
	if _, ok, _ := f.accounts.Resolve(f.ctx, v); !ok {
		t.Error("the session ended before seven days")
	}
	f.clock.Add(time.Second)
	if _, ok, _ := f.accounts.Resolve(f.ctx, v); ok {
		t.Error("the session outlived seven days")
	}

	mint := func(sub, sid string) secret.Value {
		v, err := f.accounts.Create(f.ctx, Principal{Sub: sub, Session: SessionRef{SID: sid}})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	live := func(v secret.Value) bool { _, ok, _ := f.accounts.Resolve(f.ctx, v); return ok }
	b1, b2, b3, other := mint("sub-b", "s1"), mint("sub-b", "s2"), mint("sub-b", "s3"), mint("sub-c", "s1")
	if n, err := f.accounts.CountBySub(f.ctx, "sub-b"); err != nil || n != 3 {
		t.Errorf("CountBySub = %d %v, want 3", n, err)
	}
	if _, err := f.accounts.EndBySID(f.ctx, "s1"); err != nil || live(b1) || live(other) || !live(b2) {
		t.Errorf("EndBySID ended the wrong sessions (%v)", err)
	}
	if n, err := f.accounts.EndBySubExcept(f.ctx, "sub-b", "s3"); err != nil || n != 1 || live(b2) || !live(b3) {
		t.Errorf("EndBySubExcept = %d %v", n, err)
	}
	if n, err := f.accounts.EndBySub(f.ctx, "sub-b"); err != nil || n != 1 || live(b3) {
		t.Errorf("EndBySub = %d %v", n, err)
	}

	t.Run("SetRolesBySub rewrites console rows only", func(t *testing.T) {
		w, err := NewWatchedSessions(f.sessions, f.accounts, NewMeEvents())
		if err != nil {
			t.Fatal(err)
		}
		cc := consoleCookie(t, f, Principal{Sub: "sub-d", Roles: []string{"viewer"}})
		ac := accountCookie(t, f, Principal{Sub: "sub-d"})
		if n, err := w.SetRolesBySub(f.ctx, "sub-d", []string{"admin"}); err != nil || n != 1 {
			t.Errorf("SetRolesBySub = %d %v, want the one console row", n, err)
		}
		if p, _, _ := f.sessions.Resolve(f.ctx, secretOf(cc)); !slices.Equal(p.Roles, []string{"admin"}) {
			t.Errorf("console roles %v", p.Roles)
		}
		if p, ok, _ := f.accounts.Resolve(f.ctx, secretOf(ac)); !ok || p.Roles != nil {
			t.Errorf("the account row gained roles %v", p.Roles)
		}
	})

	t.Run("a prior release's database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "auth.db")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(schema + consoleSessionsSchema); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO console_sessions (token_hash, sub, sid, name, roles, created_at, last_active_at)
            VALUES ('h', 'sub-old', 'sid-old', 'old', '["admin"]', 1, 1)`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		st, err := OpenStore(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		var n int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM console_sessions WHERE sub = 'sub-old'`).Scan(&n); err != nil || n != 1 {
			t.Errorf("console rows after the upgrade: %d %v", n, err)
		}
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM account_sessions`).Scan(&n); err != nil || n != 0 {
			t.Errorf("account_sessions after the upgrade: %d %v", n, err)
		}
	})
}

// TC-319-42: a fresh sign-in starts at the instance of the session's kind:
// an account session's at the account instance, with its pending cookie,
// landing on "Your account" for every outcome; a console session's at the
// console's, as before.
func TestPerDoorRouting_TC319_42(t *testing.T) {
	prepare := func(t *testing.T, a *accountRig, kind SessionKind, host string, requireMFA bool) (string, *http.Cookie) {
		t.Helper()
		req := httptestRequest(host, "/api/me/sign-in-methods")
		req = req.WithContext(WithPrincipal(req.Context(), Principal{Sub: rigSub, Name: "alice", Session: SessionRef{SID: rigSID, Kind: kind}}))
		w := recorder()
		next, err := a.f.svc.PrepareMethod(w, req, MethodPasskey, requireMFA)
		if err != nil || next != "/api/auth/signin?action=add_passkey" {
			t.Fatalf("PrepareMethod = %q %v", next, err)
		}
		pendingName := ConsoleCookies().Pending
		if kind == SessionAccount {
			pendingName = AccountCookies().Pending
		}
		c := cookieOf(w, pendingName)
		if c == nil {
			t.Fatalf("no %s cookie", pendingName)
		}
		return next, c
	}
	start := func(t *testing.T, a *accountRig, requireMFA bool) begun {
		t.Helper()
		next, pending := prepare(t, a, SessionAccount, rigApp, requireMFA)
		w := serve(a.ah, rigApp, next, pending, accountCookie(t, a.f, Principal{Sub: rigSub, Name: "alice", Session: SessionRef{SID: rigSID}}))
		loc, err := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusSeeOther || err != nil {
			t.Fatalf("start %d %v", w.Code, err)
		}
		q := loc.Query()
		if q.Get("client_id") != accountClient || loc.Host != a.app.Host || !strings.HasPrefix(loc.String(), a.app.Issuer) ||
			q.Get("redirect_uri") != "https://"+rigApp+"/api/auth/callback" {
			t.Fatalf("the account's fresh sign-in starts at %s", loc)
		}
		return begun{q: q, loc: loc, pending: cookieOf(w, AccountCookies().Pending)}
	}
	for _, c := range []struct {
		name   string
		status string
		loc    string
	}{
		{"success", "success", "/account"},
		{"cancelled", "cancelled", "/account?signin=method-cancelled"},
		{"error", "error", "/account?signin=action-failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAccountRig(t)
			w := a.accountCallback(t, start(t, a, false), rigSub, url.Values{"kc_action_status": {c.status}})
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != c.loc {
				t.Errorf("%d %s, want %s", w.Code, w.Header().Get("Location"), c.loc)
			}
		})
	}
	t.Run("sign-in failure and expiry", func(t *testing.T) {
		a := newAccountRig(t)
		b := start(t, a, false)
		a.ex.set("", unreachable())
		q := url.Values{"state": {b.q.Get("state")}, "code": {"c"}, "iss": {a.app.Issuer}}
		if w := serve(a.ah, rigApp, "/api/auth/callback?"+q.Encode(), b.pending); !strings.HasPrefix(w.Header().Get("Location"), "/account?signin=") {
			t.Errorf("a failed exchange lands on %s", w.Header().Get("Location"))
		}
		b = start(t, a, false)
		a.f.clock.Add(signinPendingLifetime + time.Second)
		q.Set("state", b.q.Get("state"))
		if w := serve(a.ah, rigApp, "/api/auth/callback?"+q.Encode(), b.pending); w.Header().Get("Location") != "/account?signin=expired" {
			t.Errorf("an expired record lands on %s", w.Header().Get("Location"))
		}
	})
	t.Run("require-mfa", func(t *testing.T) {
		a := newAccountRig(t)
		a.accountCallback(t, start(t, a, true), rigSub, url.Values{"kc_action_status": {"success"}})
		if len(a.require.ps) != 1 || a.require.ps[0].Session.Kind != SessionAccount {
			t.Errorf("RequireMFA.Enable got %+v, want one account principal", a.require.ps)
		}
	})
	t.Run("a console session still starts the console's", func(t *testing.T) {
		a := newAccountRig(t)
		next, pending := prepare(t, a, SessionConsole, rigConsole, false)
		w := recorder()
		a.si.StartAction(w, methodRequest(rigSub, next, pending), "add_passkey")
		loc, _ := url.Parse(w.Header().Get("Location"))
		if loc == nil || loc.Query().Get("client_id") != "rasputin-console" || loc.Host != a.door.Host {
			t.Errorf("the console's fresh sign-in starts at %v", loc)
		}
	})
}

// TC-319-43: the doors' issued set answers by client: the account
// instance's kc_action for rasputin-account alone, the console's for
// rasputin-console alone, and delete_credential never.
func TestIssuedSet_TC319_43(t *testing.T) {
	a := newAccountRig(t)
	set, err := NewIssuedSet(a.si, a.acct)
	if err != nil {
		t.Fatal(err)
	}
	stateOf := func(si *SignIn, kind SessionKind, host string) string {
		t.Helper()
		req := httptestRequest(host, "/api/me/sign-in-methods")
		req = req.WithContext(WithPrincipal(req.Context(), Principal{Sub: rigSub, Session: SessionRef{SID: rigSID, Kind: kind}}))
		w := recorder()
		next, err := si.PrepareMethod(w, req, MethodPasskey, false)
		if err != nil {
			t.Fatal(err)
		}
		start := recorder()
		sreq := httptestRequest(host, next)
		sreq.AddCookie(cookieOf(w, si.d.Cookies.Pending))
		sreq = sreq.WithContext(WithPrincipal(sreq.Context(), Principal{Sub: rigSub, Session: SessionRef{SID: rigSID, Kind: kind}}))
		si.StartAction(start, sreq, "add_passkey")
		loc, _ := url.Parse(start.Header().Get("Location"))
		return loc.Query().Get("state")
	}
	console, account := stateOf(a.si, SessionConsole, rigConsole), stateOf(a.acct, SessionAccount, rigApp)
	for _, c := range []struct {
		client, action, state string
		want                  bool
	}{
		{"rasputin-console", flows.ActionPasskeyRegister, account, false},
		{accountClient, flows.ActionPasskeyRegister, console, false},
		{accountClient, "delete_credential", account, false},
		{"rasputin-console", "delete_credential", console, false},
		{"rasputin-mesh", flows.ActionPasskeyRegister, account, false},
		{accountClient, flows.ActionPasskeyRegister, account, true},
		{"rasputin-console", flows.ActionPasskeyRegister, console, true},
	} {
		got, err := set.Issued(t.Context(), policy.ActionRequest{Client: c.client, Action: c.action, State: c.state})
		if err != nil || got != c.want {
			t.Errorf("%s %s: %v %v, want %v", c.client, c.action, got, err, c.want)
		}
	}
	if _, err := NewIssuedSet(); err == nil {
		t.Error("an empty set was built")
	}
	if _, err := NewIssuedSet(a.si, a.si); err == nil {
		t.Error("a set with one client twice was built")
	}
	if _, err := NewIssuedSet(a.si, nil); err == nil {
		t.Error("a set with a nil instance was built")
	}
}

// TC-319-44: the back channel per client: an app-door logout token for
// rasputin-account ends that sid's account sessions and no console
// session; a wrong issuer or audience for the path's client is 400 with
// one WARN; an unknown client is 404.
func TestBackchannel_TC319_44_PerClient(t *testing.T) {
	claims := func(a *accountRig) map[string]any {
		c := a.logoutClaims(rigSID)
		c["iss"], c["aud"] = a.app.Issuer, accountClient
		return c
	}
	t.Run("valid", func(t *testing.T) {
		a := newAccountRig(t)
		gone := accountCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
		kept := accountCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: "sid-other"}})
		console := consoleCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
		if w := a.postLogout(accountClient, a.is.sign(t, claims(a))); w.Code != http.StatusOK {
			t.Fatalf("answer %d %s", w.Code, w.Body.String())
		}
		if c, _ := meOn(t, a.ah, rigApp, gone); c != http.StatusUnauthorized {
			t.Error("the sid's account session survived")
		}
		if c, _ := meOn(t, a.ah, rigApp, kept); c != http.StatusOK {
			t.Error("another sid's account session ended")
		}
		if get(a.h, "/api/auth/me", console).Code != http.StatusOK {
			t.Error("a console session ended")
		}
	})
	for name, edit := range map[string]func(*accountRig, map[string]any){
		"home issuer":      func(a *accountRig, c map[string]any) { c["iss"] = a.door.Issuer },
		"console audience": func(_ *accountRig, c map[string]any) { c["aud"] = "rasputin-console" },
	} {
		t.Run(name, func(t *testing.T) {
			a := newAccountRig(t)
			accountCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
			c := claims(a)
			edit(a, c)
			w := a.postLogout(accountClient, a.is.sign(t, c))
			if w.Code != http.StatusBadRequest || a.f.countRows(t, "account_sessions") != 1 {
				t.Errorf("answer %d, want 400 with the row kept", w.Code)
			}
			if n := len(a.events("backchannel.refused")); n != 1 {
				t.Errorf("%d refused records, want 1", n)
			}
		})
	}
	t.Run("the console's path refuses an account token", func(t *testing.T) {
		a := newAccountRig(t)
		consoleCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
		if w := a.postLogout("rasputin-console", a.is.sign(t, claims(a))); w.Code != http.StatusBadRequest ||
			a.f.countRows(t, "console_sessions") != 1 {
			t.Errorf("answer %d, want 400 with the console row kept", w.Code)
		}
	})
	t.Run("unknown client", func(t *testing.T) {
		a := newAccountRig(t)
		if w := a.postLogout("rasputin-mesh", a.is.sign(t, claims(a))); w.Code != http.StatusNotFound {
			t.Errorf("answer %d, want 404", w.Code)
		}
	})
}

// TC-319-46 (auth part): over WatchedSessions with both real stores, every
// end the api runs itself ends the person's account and console sessions,
// keeps only keepSid's session in whichever store holds it, and signals
// the person's watchers once; both resets end both kinds; a role change
// for an account that no longer exists ends its account sessions; the
// browsers count is both kinds together.
func TestWatchedSessions_TC319_46_BothStores(t *testing.T) {
	f := newAuthFixture(t)
	hub := NewMeEvents()
	w, err := NewWatchedSessions(f.sessions, f.accounts, hub)
	if err != nil {
		t.Fatal(err)
	}
	rows := func() (int, int) { return f.countRows(t, "console_sessions"), f.countRows(t, "account_sessions") }
	open := func(sub string) {
		consoleCookie(t, f, Principal{Sub: sub, Session: SessionRef{SID: "c-" + sub}})
		accountCookie(t, f, Principal{Sub: sub, Session: SessionRef{SID: "a-" + sub}})
	}

	open("p1")
	if n, err := w.CountBySub(f.ctx, "p1"); err != nil || n != 2 {
		t.Errorf("CountBySub = %d %v, want console and account together", n, err)
	}
	ch, stop := hub.Watch("p1")
	defer stop()
	if n, err := w.EndBySub(f.ctx, "p1"); err != nil || n != 2 || pending(ch) != 1 {
		t.Errorf("EndBySub = %d %v, signals %d; want 2 and one signal", n, err, pending(ch))
	}
	<-ch
	if c, a := rows(); c != 0 || a != 0 {
		t.Errorf("rows left: console %d account %d", c, a)
	}

	for _, keep := range []string{"c-p2", "a-p2"} {
		open("p2")
		if n, err := w.EndBySubExcept(f.ctx, "p2", keep); err != nil || n != 1 {
			t.Errorf("keep %s: EndBySubExcept = %d %v, want 1", keep, n, err)
		}
		var left string
		for _, table := range []string{"console_sessions", "account_sessions"} {
			var sid string
			if err := f.store.db.QueryRow(`SELECT sid FROM ` + table + ` WHERE sub = 'p2'`).Scan(&sid); err == nil {
				left += sid
			}
		}
		if left != keep {
			t.Errorf("keep %s: left %q", keep, left)
		}
		if _, err := w.EndBySub(f.ctx, "p2"); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("the resets", func(t *testing.T) {
		for _, app := range []bool{false, true} {
			late := &lateEnder{}
			r := newResetRig(t, app, late)
			if late.w, err = NewWatchedSessions(r.f.sessions, r.f.accounts, NewMeEvents()); err != nil {
				t.Fatal(err)
			}
			consoleCookie(t, r.f, Principal{Sub: rigSub})
			accountCookie(t, r.f, Principal{Sub: rigSub})
			r.ex.token = r.is.sign(t, r.access(nil))
			if out, _ := r.rd.Finish(t.Context(), r.query()); out != ResetOutcomeDone {
				t.Errorf("app %v: %s", app, out)
			}
			if c, a := r.f.countRows(t, "console_sessions"), r.f.countRows(t, "account_sessions"); c != 0 || a != 0 {
				t.Errorf("app %v: console %d account %d left", app, c, a)
			}
		}
	})

	t.Run("a role change for a deleted account", func(t *testing.T) {
		open("gone")
		log, _ := logkittest.New()
		sink, err := NewRoleChangeSink(w, fakeRoles{}, log)
		if err != nil {
			t.Fatal(err)
		}
		sink.AdminEvent(f.ctx, events.AdminEvent{ID: "1", ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "users/gone/role-mappings/clients/c-1"})
		if n, err := w.CountBySub(f.ctx, "gone"); err != nil || n != 0 {
			t.Errorf("%d sessions left (%v)", n, err)
		}
	})
}

// TC-319-47: me at each door: session console or account; at the app door
// the account's roles are named as read, display only
// (geekdojo/geekdojo-brain#1290, TC-1290-33: an administrator's roleNames
// are Administrator, operations stay the self task's and roles empty, and
// there is no role key); an account holding no role has roleNames [];
// while the identity is not ready roleNames is [] and appAccess absent,
// and the reader is not called.
func TestMe_TC319_47_AccountRole(t *testing.T) {
	a := newAccountRig(t)
	reader, ready := &countingAccess{level: AppAccessAdmin, roles: []string{"admin"}}, &switchReady{}
	if err := a.f.svc.SetAccess(reader, reader, ready, a.si.d.Log); err != nil {
		t.Fatal(err)
	}
	names := func(me map[string]any) string { b, _ := json.Marshal(me["roleNames"]); return string(b) }
	cc := consoleCookie(t, a.f, Principal{Sub: rigSub, Name: "alice", Roles: []string{"operator"}})
	if _, me := meOn(t, a.h, rigConsole, cc); me["session"] != "console" || names(me) != `[{"id":"operator","name":"Operator"}]` {
		t.Errorf("console me %v", me)
	}
	if reader.roleCalls.Load() != 0 {
		t.Error("a console me read the roles")
	}
	ac := accountCookie(t, a.f, Principal{Sub: rigSub, Name: "alice"})
	_, me := meOn(t, a.ah, rigApp, ac)
	roles, isList := me["roles"].([]any)
	_, hasRole := me["role"]
	if me["session"] != "account" || names(me) != `[{"id":"admin","name":"Administrator"}]` || !sameOps(me["operations"], selfCaps) ||
		!isList || len(roles) != 0 || hasRole || me["appAccess"] != AppAccessAdmin {
		t.Errorf("TC-1290-33 account me %v", me)
	}
	reader.roles = []string{}
	if _, me := meOn(t, a.ah, rigApp, ac); names(me) != `[]` {
		t.Errorf("TC-1290-33 account holding no role: roleNames %s", names(me))
	}
	ready.down.Store(true)
	before, beforeRoles := reader.calls.Load(), reader.roleCalls.Load()
	_, me = meOn(t, a.ah, rigApp, ac)
	if names(me) != `[]` || me["appAccess"] != nil {
		t.Errorf("while not ready: %v", me)
	}
	if reader.calls.Load() != before || reader.roleCalls.Load() != beforeRoles {
		t.Error("the reader was called while the identity is not ready")
	}
	if err := a.f.svc.SetAccess(reader, nil, ready, a.si.d.Log); err == nil {
		t.Error("SetAccess accepted a nil role reader")
	}
}

// The account routes answer 401 without an account session, never read a
// console cookie, and status at the app door carries neither firstRun nor
// signInNameUp (TC-319-40's auth leg).
func TestAccountRoutes_TC319_40_Sessions(t *testing.T) {
	a := newAccountRig(t)
	cc := consoleCookie(t, a.f, Principal{Sub: rigSub, Name: "alice", Roles: []string{"admin"}})
	consoleAsAccount := &http.Cookie{Name: AccountCookieName, Value: cc.Value}
	for _, c := range []*http.Cookie{nil, cc, consoleAsAccount} {
		if code, _ := meOn(t, a.ah, rigApp, c); code != http.StatusUnauthorized {
			t.Errorf("me with %v: %d, want 401", c, code)
		}
	}
	ac := accountCookie(t, a.f, Principal{Sub: rigSub, Name: "alice"})
	if get(a.h, "/api/auth/me", &http.Cookie{Name: SessionCookieName, Value: ac.Value}).Code != http.StatusUnauthorized {
		t.Error("the console resolved an account cookie")
	}
	w := serve(a.ah, rigApp, "/api/auth/status", ac)
	var st map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != http.StatusOK {
		t.Fatalf("status %d %s", w.Code, w.Body.String())
	}
	for _, k := range []string{"firstRun", "signInNameUp"} {
		if _, ok := st[k]; ok {
			t.Errorf("app door status carries %s", k)
		}
	}
	if user, _ := st["user"].(map[string]any); user["sub"] != rigSub {
		t.Errorf("status user %v", st["user"])
	}
	req := httptest.NewRequest(http.MethodPost, "https://"+rigApp+"/api/auth/logout", nil)
	req.Host = rigApp
	req.AddCookie(ac)
	lw := httptest.NewRecorder()
	a.ah.ServeHTTP(lw, req)
	if code, _ := meOn(t, a.ah, rigApp, ac); code != http.StatusUnauthorized {
		t.Errorf("the account session survived its sign-out (%d)", lw.Code)
	}
}

// lateEnder is a reset's session ender bound after the rig's fixture
// exists: the WatchedSessions over that fixture's two stores.
type lateEnder struct{ w *WatchedSessions }

func (l *lateEnder) EndBySub(ctx context.Context, sub string) (int64, error) {
	return l.w.EndBySub(ctx, sub)
}

// RequireAccountSession (TC-319-40, TC-319-41): 403 for an Origin other
// than the app door's, 400 for the account cookie sent twice, 401 without
// a live account session or with a console cookie, and the account
// principal for a live one; with no account sign-in installed, only a
// request carrying no Origin passes the origin check.
func TestRequireAccountSession_TC319_40(t *testing.T) {
	var got Principal
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = PrincipalFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	bare := newSigninRig(t)
	bc := accountCookie(t, bare.f, Principal{Sub: rigSub})
	h := bare.f.svc.RequireAccountSession(inner)
	req := httptestRequest(rigApp, "/api/me")
	req.Header.Set("Origin", "https://"+rigApp)
	req.AddCookie(bc)
	w := recorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("an Origin with no account sign-in: %d, want 403", w.Code)
	}

	a := newAccountRig(t)
	h = a.f.svc.RequireAccountSession(inner)
	ac := accountCookie(t, a.f, Principal{Sub: rigSub, Name: "alice"})
	cc := consoleCookie(t, a.f, Principal{Sub: rigSub, Roles: []string{"admin"}})
	for _, c := range []struct {
		name    string
		origin  string
		cookies []*http.Cookie
		want    int
	}{
		{"own origin", "https://" + rigApp, []*http.Cookie{ac}, http.StatusNoContent},
		{"no origin", "", []*http.Cookie{ac}, http.StatusNoContent},
		{"an app's origin", "https://immich.ci.internal", []*http.Cookie{ac}, http.StatusForbidden},
		{"the console's origin", "https://" + rigConsole, []*http.Cookie{ac}, http.StatusForbidden},
		{"twice", "", []*http.Cookie{ac, ac}, http.StatusBadRequest},
		{"none", "", nil, http.StatusUnauthorized},
		{"a console cookie", "", []*http.Cookie{cc}, http.StatusUnauthorized},
	} {
		got = Principal{}
		req := httptestRequest(rigApp, "/api/me")
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		for _, ck := range c.cookies {
			req.AddCookie(ck)
		}
		w := recorder()
		h.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
		if c.want == http.StatusNoContent && (got.Sub != rigSub || got.Session.Kind != SessionAccount || got.Roles != nil) {
			t.Errorf("%s: principal %+v", c.name, got)
		}
	}
}
