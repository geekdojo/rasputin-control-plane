package identitytest

// A sign-in that adds a sign-in method and so completes a designation,
// against the real identity service (F-994-33, bench F-321-58; revised by
// geekdojo/geekdojo-brain#1167, TC-1167-46): inside
// TestConsole_AgainstPinnedKeycloak, on the accounts rig, whose grant is the
// drain's (the observer as a sink of the sign-in history drain), as main
// wires it. The grant no longer ends the account's identity sessions, so the
// return completes in its own session, and the exchange gate that held the
// console's exchange until the grant had ended them is gone.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// methodRestart (revised by TC-1167-46): an account designated
// administrator holding recovery codes alone adds an authenticator app from
// its console session. Storing it completes the designation, and the
// drain's grant gives admin and ends no identity session
// (geekdojo/geekdojo-brain#1167), so the return's code is exchanged in the
// same session: the person lands on Profile with no restart and no
// second sign-in, and its identity session is still listed. F-994-33's
// restart stays in the code for a session something else ends; the grant
// no longer does.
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
	next, err := r.authSvc.PrepareMethod(w, req, auth.MethodAuthenticatorApp, false)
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
	if a.at == nil || a.at.Host != ConsoleHost || a.at.Path != auth.ConsoleProfilePath || a.at.RawQuery != "" {
		t.Fatalf("the return landed on %q at %v (%d) %q, want the console's Profile", a.pageID(), a.at, a.status, errorText(a))
	}
	for _, rec := range r.apiRec.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "signin.restarted" {
			t.Error("the return was restarted")
		}
	}
	r.runner.Wait()
	r.settle(t)
	if !slices.Contains(r.consoleRoles(t, id), string(authz.Admin)) {
		t.Fatalf("the grant did not give admin: %v", r.consoleRoles(t, id))
	}
	if n := r.sessionCount(t, id); n == 0 {
		t.Error("the grant ended the account's identity sessions")
	}
	// The open console's session now carries admin, refreshed, not ended.
	pp, ok, err := r.sessions.Resolve(t.Context(), cookie)
	if err != nil || !ok || !slices.Contains(pp.Roles, string(authz.Admin)) {
		t.Errorf("the open console after the grant: %v %v %v, want it resolving with admin", pp.Roles, ok, err)
	}
}
