package api

import (
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
)

const accountHost = "signin.ci.internal"

// accountMuxOn installs the account sign-in on f, as main wires it over
// unused identity fakes, and returns the account mux.
func accountMuxOn(t *testing.T, f *apiFixture) http.Handler {
	t.Helper()
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	clock := &switchClock{}
	clock.synced.Store(true)
	si, err := auth.NewSignIn(auth.SignInDeps{Door: table.App, Host: accountHost, ClientID: "rasputin-account", Realm: "rasputin",
		Exchanger: unusedExchange{}, Verifier: unusedTokens{}, Ender: unusedEnder{}, Ready: readyNow{}, Sessions: f.accounts,
		Cookies: auth.AccountCookies(), Landing: auth.AccountLanding(),
		Setup: &fakeSetup{}, CodesSetup: &fakeCodes{}, RequireMFA: unusedRequire{},
		Actions: map[string]auth.Action{"unused": nil}, Clock: clock, Now: time.Now, Rand: rand.Reader, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.authSvc.SetAccountSignIn(si); err != nil {
		t.Fatal(err)
	}
	h, err := f.srv.AccountHandler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// accountSession mints an account session for sub.
func (f *apiFixture) accountSession(t *testing.T, sub string) *http.Cookie {
	t.Helper()
	v, err := f.accounts.Create(f.ctx, auth.Principal{Sub: sub, Name: "n-" + sub, Session: auth.SessionRef{SID: "sid-" + sub}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Destroy)
	return &http.Cookie{Name: auth.AccountCookieName, Value: string(v.Reveal())}
}

// accountDo sends method path to h at the app door with origin (none when
// "") and cookie (none when nil).
func accountDo(h http.Handler, method, path, origin string, cookie *http.Cookie, header http.Header) *httptest.ResponseRecorder {
	var body *strings.Reader
	if method != http.MethodGet {
		body = strings.NewReader(`{}`)
	}
	var req *http.Request
	if body != nil {
		req = httptest.NewRequest(method, "https://"+accountHost+path, body)
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, "https://"+accountHost+path, nil)
	}
	req.Host = accountHost
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// splitPattern is a mux pattern's method and its path with each wildcard
// filled.
func splitPattern(p string) (string, string) {
	method, path, _ := strings.Cut(p, " ")
	return method, strings.NewReplacer("{id}", "cred-1", "{file...}", "static/a.js", "{$}", "").Replace(path)
}

// TC-319-40: the account mux serves its list and nothing else: each self
// route answers with an account session and 401 without one or with a
// console cookie; /api/jobs, /api/accounts/jobs and /api/nodes are not
// served; / sends the browser to /account; the door's account routes are
// exactly this list.
func TestAccountRoutes_TC319_40(t *testing.T) {
	f := newAPIFixture(t)
	if _, err := f.srv.AccountHandler(); err == nil {
		t.Fatal("the account mux was built with no account sign-in installed")
	}
	h := accountMuxOn(t, f)
	acct := f.accountSession(t, "sub-acct-319")
	console := f.authenticate(t)
	consoleAsAccount := &http.Cookie{Name: auth.AccountCookieName, Value: console.Value}
	self := 0
	for _, rt := range accountRoutes {
		if rt.kind != accountSelf {
			continue
		}
		self++
		method, path := splitPattern(rt.pattern)
		for _, c := range []*http.Cookie{nil, console, consoleAsAccount} {
			if w := accountDo(h, method, path, "", c, nil); w.Code != http.StatusUnauthorized {
				t.Errorf("%s with %v: %d, want 401", rt.pattern, c, w.Code)
			}
		}
		if w := accountDo(h, method, path, "", acct, nil); w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden ||
			w.Code == http.StatusNotFound || w.Code == http.StatusMethodNotAllowed {
			t.Errorf("%s with an account session: %d %s", rt.pattern, w.Code, w.Body.String())
		}
	}
	if self == 0 {
		t.Fatal("no self route")
	}
	for _, p := range []string{"/api/jobs", "/api/accounts/jobs", "/api/nodes", "/api/accounts", "/profile"} {
		if w := accountDo(h, http.MethodGet, p, "", acct, nil); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", p, w.Code)
		}
	}
	if w := accountDo(h, http.MethodPost, "/api/accounts/jobs", "", acct, nil); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/accounts/jobs: %d", w.Code)
	}
	if w := accountDo(h, http.MethodGet, "/", "", nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != auth.AccountPath {
		t.Errorf("GET /: %d %s, want 303 /account", w.Code, w.Header().Get("Location"))
	}

	var table, list []string
	for _, rt := range door.Routes(door.App) {
		if rt.Kind == policy.RouteAccount {
			for _, m := range rt.Methods {
				table = append(table, m+" "+rt.Pattern)
			}
		}
	}
	for _, rt := range accountRoutes {
		list = append(list, rt.pattern)
	}
	slices.Sort(table)
	slices.Sort(list)
	if !slices.Equal(table, list) {
		t.Errorf("the door's account routes\n%v\nare not accountRoutes\n%v", table, list)
	}
	for _, rt := range door.Routes(door.Home) {
		if rt.Kind == policy.RouteAccount {
			t.Errorf("the home door serves the account route %s", rt.Pattern)
		}
	}
}

// TC-319-41: the account mux refuses every other origin, an app's and the
// console's, on POST, PATCH, DELETE and the /ws/me upgrade; the console
// mux refuses the app door's origin.
func TestAccountRoutes_TC319_41_CrossOrigin(t *testing.T) {
	f := newAPIFixture(t)
	h := accountMuxOn(t, f)
	acct := f.accountSession(t, "sub-acct-319")
	upgrade := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"},
		"Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
	for _, origin := range []string{"https://immich.ci.internal", "https://ci.local"} {
		for _, c := range []struct {
			method, path string
			header       http.Header
		}{
			{http.MethodPost, "/api/me/sign-in-methods", nil},
			{http.MethodPatch, "/api/me", nil},
			{http.MethodDelete, "/api/me/credentials/cred-1", nil},
			{http.MethodPost, "/api/auth/logout", nil},
			{http.MethodGet, "/ws/me", upgrade},
		} {
			if w := accountDo(h, c.method, c.path, origin, acct, c.header); w.Code != http.StatusForbidden {
				t.Errorf("%s %s from %s: %d, want 403", c.method, c.path, origin, w.Code)
			}
		}
	}
	if w := accountDo(h, http.MethodPost, "/api/me/sign-in-methods", "https://"+accountHost, acct, nil); w.Code == http.StatusForbidden {
		t.Errorf("the app door's own origin was refused: %s", w.Body.String())
	}
	console := f.authenticate(t)
	req := httptest.NewRequest(http.MethodPost, "/api/me/sign-in-methods", strings.NewReader(`{"method":"passkey"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://"+accountHost)
	req.AddCookie(console)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("the console mux answered the app door's origin %d, want 403", w.Code)
	}
}
