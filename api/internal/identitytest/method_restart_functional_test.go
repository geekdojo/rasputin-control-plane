package identitytest

// A sign-in that adds a sign-in method and so completes a designation, with
// the grant ending the account's identity sessions before the console
// exchanges the return's code, against the real identity service
// (F-994-33, bench F-321-58): inside TestConsole_AgainstPinnedKeycloak, on
// the accounts rig, whose grant is the drain's (the observer as a sink of
// the sign-in history drain), as main wires it. On the bench the grant
// wins that race on its own; here the console's exchange is held until the
// grant has ended the sessions, so the order is the bench's every run.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// endGate holds the console's next code exchange, once armed with an
// account, until the grant's EndAll for that account has returned.
type endGate struct {
	mu  sync.Mutex
	sub string
	// exchange is the channel the next exchange waits on, taken by it;
	// ended is the same channel, closed by the account's EndAll.
	exchange, ended chan struct{}
	// opened is whether a held exchange went on because the sessions ended.
	opened atomic.Bool
}

func (g *endGate) arm(sub string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ch := make(chan struct{})
	g.sub, g.exchange, g.ended = sub, ch, ch
}

// wait holds the first exchange after arm until the armed account's
// sessions have ended. Every other exchange goes straight on.
func (g *endGate) wait(ctx context.Context) {
	g.mu.Lock()
	ch := g.exchange
	g.exchange = nil
	g.mu.Unlock()
	if ch == nil {
		return
	}
	// The bound ends a test that went wrong; it decides nothing else.
	select {
	case <-ch:
		g.opened.Store(true)
	case <-ctx.Done():
	case <-time.After(2 * time.Minute):
	}
}

// endedAll records that sub's online sessions were ended.
func (g *endGate) endedAll(sub string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended != nil && sub == g.sub {
		close(g.ended)
		g.ended = nil
	}
}

// gateEnder is the grant's session ender, telling the gate of each EndAll
// that succeeded.
type gateEnder struct {
	inner accounts.Sessions
	gate  *endGate
}

func (e gateEnder) EndAll(ctx context.Context, sub string) error {
	if err := e.inner.EndAll(ctx, sub); err != nil {
		return err
	}
	e.gate.endedAll(sub)
	return nil
}

func (e gateEnder) EndOffline(ctx context.Context, sub string) (int, error) {
	return e.inner.EndOffline(ctx, sub)
}

// sessionSet reports whether g was sent a console session cookie.
func sessionSet(g *goClient) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.ContainsFunc(g.sets, func(s string) bool {
		return strings.HasPrefix(s, auth.SessionCookieName+"=") && !strings.HasPrefix(s, auth.SessionCookieName+"=;")
	})
}

// methodRestart: an account designated administrator holding recovery
// codes alone adds an authenticator app from its console session. Storing
// it completes the designation, the drain's grant ends the account's
// identity sessions, and only then is the return's code exchanged. The
// person lands on a fresh sign-in at the home door, not the failure
// sentence, with no console session, and signing in there with the
// password and an authenticator code (chosen if the service offers the
// recovery code first) mints a session holding admin.
func (r *accountsRig) methodRestart(t *testing.T) {
	const name = "acct-restart"
	id, pw := r.user(t, name)
	r.enrol(t, id, name, pw, false)
	r.runner.Wait()
	if err := r.designations.Designate(t.Context(), accounts.Designation{Sub: id, ConsoleRole: string(authz.Admin),
		Reason: accounts.ReasonPrivileged}); err != nil {
		t.Fatal(err)
	}
	p, cookie := r.self(t, id, name, "sid-acct-restart")
	t.Cleanup(cookie.Destroy)
	req := httptest.NewRequest(http.MethodPost, "https://"+ConsoleHost+"/api/me/sign-in-methods", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	w := httptest.NewRecorder()
	next, err := r.authSvc.PrepareMethod(w, req, auth.MethodAuthenticatorApp)
	if err != nil {
		t.Fatal(err)
	}
	g := r.fresh(t)
	u, _ := url.Parse("https://" + ConsoleHost)
	jar := []*http.Cookie{{Name: auth.SessionCookieName, Value: string(cookie.Reveal()), Path: "/", Secure: true}}
	for _, c := range w.Result().Cookies() {
		if c.Value != "" {
			jar = append(jar, &http.Cookie{Name: c.Name, Value: c.Value, Path: "/", Secure: true})
		}
	}
	g.jar.SetCookies(u, jar)

	r.endGate.arm(id)
	a := g.follow("https://" + ConsoleHost + next)
	if a.pageID() != "login-login" {
		t.Fatalf("the method's fresh sign-in reached %q (%d) %q", a.pageID(), a.status, errorText(a))
	}
	r.settle(t)
	a = g.submit(a, "kc-form-login", map[string]string{"username": name, "password": string(pw.Reveal())})
	if a.pageID() != "login-login-config-totp" {
		t.Fatalf("the page right after the password is %q, want the authenticator-app setup", a.pageID())
	}
	otpSecret := totpSecretOf(t, a)
	r.settle(t)
	a = g.submit(a, "kc-totp-settings-form", map[string]string{"totp": r.otpCode(t, otpSecret), "userLabel": "Restart phone"})
	if !r.endGate.opened.Load() {
		t.Fatal("the console's exchange was not held until the grant ended the account's sessions")
	}
	if a.pageID() != "login-login" || a.at == nil || a.at.Host != r.sites.Table.Home.Host {
		t.Fatalf("after the grant ended the session the return landed on %q at %v (%d) %q, want a fresh sign-in at the home door",
			a.pageID(), a.at, a.status, errorText(a))
	}
	if a.at.Query().Get("kc_action") != "" {
		t.Errorf("the fresh sign-in carries kc_action %q", a.at.Query().Get("kc_action"))
	}
	if sessionSet(g) {
		t.Error("the lost return set a console session cookie")
	}
	restarts := 0
	for _, rec := range r.apiRec.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "signin.restarted" {
			restarts++
		}
	}
	if restarts != 1 {
		t.Errorf("%d signin.restarted records, want 1", restarts)
	}
	r.runner.Wait()
	if !slices.Contains(r.consoleRoles(t, id), string(authz.Admin)) {
		t.Fatalf("the grant did not give admin: %v", r.consoleRoles(t, id))
	}

	r.settle(t)
	a = g.submit(a, "kc-form-login", map[string]string{"username": name, "password": string(pw.Reveal())})
	if !isSecondStep(a.pageID()) {
		t.Fatalf("signing in again reached %q, want a second step", a.pageID())
	}
	// The account holds recovery codes and the new app; the service may
	// offer either first (F-994-34), so take the app's page either way.
	a = otpInstead(t, r.settle, g, a)
	r.settle(t)
	a = g.submit(a, "kc-otp-login-form", map[string]string{"otp": r.otpCode(t, otpSecret)})
	if a.pageID() != consoleLoginPage || a.at == nil || a.at.Host != ConsoleHost || a.at.Path != "/login" || a.at.RawQuery != "" {
		t.Fatalf("signing in again ended on %q at %v (%d) %q, want the console's launcher", a.pageID(), a.at, a.status, errorText(a))
	}
	if !sessionSet(g) {
		t.Error("signing in again set no console session cookie")
	}
	status, m := me(t, g.c)
	if roles, _ := m["roles"].([]any); status != http.StatusOK || !slices.Contains(roles, any(string(authz.Admin))) {
		t.Errorf("/api/auth/me after signing in again: %d %v, want admin", status, m)
	}
	r.settle(t)
}
