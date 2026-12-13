package identitytest

// Profile's CI functional cases (geekdojo/geekdojo-brain#319, PR 1) against
// the pinned identity service: TC-319-22 and TC-319-23 on the sign-in
// methods' rig, TC-319-24 on the accounts rig. TC-319-25 is on the console
// stack (profile_systemd_test.go).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/profile"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// profileDoorOf is the door table's client-to-door lookup, as the
// composition root's doorOf.
func profileDoorOf(r *doorRig) profile.DoorOf {
	table := r.sites.Table
	return func(client string) (flows.Door, bool) {
		switch {
		case slices.Contains(table.Home.Clients, client):
			return flows.DoorHome, true
		case slices.Contains(table.App.Clients, client):
			return flows.DoorApp, true
		}
		return "", false
	}
}

// profileReader is Profile's reader over the rig's real collaborators: the
// accounts, the identity service's event history, the door table and the
// console sessions.
func (r *methodsRig) profileReader(t *testing.T) *profile.Reader {
	t.Helper()
	history, err := events.NewHistory(r.consoleRig.session, baselineRealm)
	if err != nil {
		t.Fatal(err)
	}
	log, _ := logkittest.New()
	rd, err := profile.New(profile.Deps{Accounts: r.users, Credentials: r.users, History: history, DoorOf: profileDoorOf(r.doorRig),
		Sessions: r.sessions, Clock: r.clock, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return rd
}

// peopleCount is the realm's account count.
func (r *methodsRig) peopleCount(t *testing.T) int {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/count", nil)
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("the account count %q: %v", out, err)
	}
	return n
}

// passkeyOf is the account's one passkey in Profile's list, failing unless
// there is exactly one.
func passkeyOf(t *testing.T, creds []profile.Credential) profile.Credential {
	t.Helper()
	var out []profile.Credential
	for _, c := range creds {
		if c.Kind == profile.KindPasskey {
			out = append(out, c)
		}
	}
	if len(out) != 1 {
		t.Fatalf("Profile lists %d passkeys, want 1: %+v", len(out), creds)
	}
	return out[0]
}

// signedOut ends tb's console session in the browser: the console's
// session cookie is deleted, so the next sign-in at the console starts
// afresh in the tab whose authenticator holds the passkey, as the
// stored-passkey sign-ins of the door and rules rigs do. The identity
// service's own session does not answer it: the door sends every sign-in
// with prompt=login.
func signedOut(t *testing.T, tb *tab) {
	t.Helper()
	ctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	if _, err := chromedp.Call(ctx, network.DeleteCookies, network.DeleteCookiesParams{Name: auth.SessionCookieName, URL: "https://" + ConsoleHost + "/"}); err != nil {
		t.Fatalf("Network.deleteCookies: %v", err)
	}
}

// profilePasskey is TC-319-22's account, which TC-319-23 goes on with.
type profilePasskey struct {
	r    *methodsRig
	id   string
	name string
	pw   secret.Value
	// tab and auth are the browser and the authenticator TC-319-22
	// registers the passkey in; TC-319-23 signs in with it there. The tab
	// is the caller's test's, so it outlives each case; each case makes
	// itself the tab's test on entry.
	tab  *tab
	auth webauthn.AuthenticatorID
	// registered is set once TC-319-22's passkey is on the authenticator.
	registered bool
}

// profilePasskey opens TC-319-22's and TC-319-23's one tab, with a
// platform virtual authenticator and no cookie, for the life of t.
func (r *methodsRig) profilePasskey(t *testing.T) *profilePasskey {
	t.Helper()
	tb := newTab(t, r.browser, "https://"+ConsoleHost)
	tb.beforeSubmit = r.settle
	ctx, cancel := context.WithTimeout(tb.ctx, stepTimeout)
	defer cancel()
	if _, err := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{EnableUI: new(false)}); err != nil {
		t.Fatal(err)
	}
	return &profilePasskey{r: r, tab: tb, auth: addAuthenticator(t, tb, webauthn.AuthenticatorTransportInternal)}
}

// TC-319-22 (AC1; K-EVENTS-CREDENTIAL-ID): a password-only account, in a
// browser holding no credential, adds a passkey through Profile's launcher
// (PrepareMethod passkey) with Chromium's virtual authenticator. The
// realm's account count is unchanged; Profile's credential list holds the
// passkey with where "home", read from the registration's UPDATE_CREDENTIAL
// event by its public_key_credential_id matched to the stored
// credentialData's credentialId; after a one-tap passkey sign-in at the
// console the passkey's usedAt is set, and newer than before it, read from
// that LOGIN event's public_key_credential_id. (The registration's own
// LOGIN, which ends the sign-in the passkey was added in, carries the new
// passkey's id too, so usedAt may already be set before the one-tap.)
func (c *profilePasskey) tc22(t *testing.T) {
	r := c.r
	c.name = "tc319-22"
	before := r.peopleCount(t)
	c.id, c.pw = r.user(t, c.name)
	l := r.mustPrepare(t, c.id, c.name, auth.MethodPasskey)
	tb, a := c.tab, c.auth
	tb.t = t
	setLaunchCookies(t, tb, l)
	if page, search := r.registerInTab(t, tb, l, c.name, c.pw, "rasputin-passkey-this-device"); page != consoleLoginPage || search != "" {
		t.Fatalf("the return landed on %q %q, want the launcher with no sentence", page, search)
	}
	if n := r.peopleCount(t); n != before+1 {
		t.Errorf("the account count went from %d to %d, want only the account the case made", before, n)
	}
	if held := credentials(t, tb, a); len(held) != 1 {
		t.Fatalf("the authenticator holds %d credentials, want 1", len(held))
	}
	c.registered = true
	r.settle(t)
	rd := r.profileReader(t)
	p := auth.Principal{Sub: c.id, Name: c.name}
	creds, err := rd.Credentials(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	pk := passkeyOf(t, creds)
	if pk.Where != "home" {
		t.Errorf("K-EVENTS-CREDENTIAL-ID: the new passkey: where %q, want home", pk.Where)
	}
	usedBefore := pk.UsedAt

	signedOut(t, tb)
	if id := openForPasskey(t, tb, a, consoleSignin()); id != "login-login" {
		t.Fatalf("the one-tap sign-in opened %q", id)
	}
	r.settle(t)
	if got := pressPasskeyTo(t, tb, a, consoleLoginPage); got != consoleLoginPage {
		t.Fatalf("the one-tap sign-in landed on %q", got)
	}
	r.settle(t)
	creds, err = rd.Credentials(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if pk := passkeyOf(t, creds); pk.UsedAt == nil {
		t.Error("K-EVENTS-CREDENTIAL-ID: after a passkey sign-in the passkey's usedAt is still unset")
	} else if usedBefore != nil && *pk.UsedAt <= *usedBefore {
		t.Errorf("K-EVENTS-CREDENTIAL-ID: after a passkey sign-in usedAt is %d, not newer than %d before it", *pk.UsedAt, *usedBefore)
	}
}

// TC-319-23 (#992's passkey-then-change-password leg): in the browser that
// holds TC-319-22's passkey, given the launch's cookies, CHANGE PASSWORD through the launcher
// (PrepareMethod password, kc_action=UPDATE_PASSWORD) asks for the passkey,
// then the new password, and returns to the console; the new password
// signs in and the old one is refused.
func (c *profilePasskey) tc23(t *testing.T) {
	r := c.r
	if !c.registered {
		t.Fatal("TC-319-22 registered no passkey")
	}
	l := r.mustPrepare(t, c.id, c.name, auth.MethodPassword)
	tb, a := c.tab, c.auth
	tb.t = t
	setLaunchCookies(t, tb, l)
	if id := openForPasskey(t, tb, a, l.next); id != "login-login" {
		t.Fatalf("the change's fresh sign-in opened %q", id)
	}
	r.settle(t)
	if got := pressPasskeyTo(t, tb, a, "login-login-update-password"); got != "login-login-update-password" {
		t.Fatalf("the passkey sign-in led to %q, want the new-password page", got)
	}
	next, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Destroy)
	r.settle(t)
	if got := tb.fillAndSubmit(map[string]string{"password-new": string(next.Reveal()), "password-confirm": string(next.Reveal())},
		"#kc-passwd-update-form input[type=submit]"); got != consoleLoginPage {
		t.Fatalf("the new password led to %q, want the launcher", got)
	}
	r.settle(t)
	g, _ := r.next(t)
	if got := g.signIn(consoleSignin(), c.name, next); got.pageID() != consoleLoginPage {
		t.Errorf("the new password: %q (%d) %q, want the console", got.pageID(), got.status, errorText(got))
	}
	r.settle(t)
	old, _ := r.next(t)
	if got := old.signIn(consoleSignin(), c.name, c.pw); got.pageID() != "login-login" {
		t.Errorf("the old password: %q (%d), want the sign-in page again", got.pageID(), got.status)
	}
	r.settle(t)
}

// TC-319-24 (AC4, TS-21's C18 leg): an account removes its authenticator
// app through Profile's change (profile.Changes.RemoveCredential): the
// first request answers a confirmation, the confirmed one a fresh sign-in
// that returns to Profile. Until the fresh sign-in is followed the
// credential is still listed, after a drain pass and with no job; the
// followed fresh sign-in lands on /profile and its job removes it.
func (r *accountsRig) tc319Remove(t *testing.T) {
	const name = "acct-319-24"
	id, pw := r.household(t, name)
	_, otp := r.enrol(t, id, name, pw, true)
	r.setAttrs(t, id, map[string][]string{flows.MarkerSecondStepHome: {"true"}, flows.MarkerSecondStepApp: {"true"}, flows.MarkerSecondStepAny: {"true"}})
	p, cookie := r.self(t, id, name, "sid-acct-319-24")
	app := r.credID(t, id, "otp")
	ch, err := profile.NewChanges(profile.ChangesDeps{Requests: r.requests, Credentials: r.users})
	if err != nil {
		t.Fatal(err)
	}
	ans, err := ch.RemoveCredential(t.Context(), p, app, "")
	if err != nil || ans.Confirm == nil || ans.Fresh != nil || ans.Job != nil {
		t.Fatalf("the first request: %+v, %v; want a confirmation only", ans, err)
	}
	ans, err = ch.RemoveCredential(t.Context(), p, app, ans.Confirm.Token)
	if err != nil || ans.Fresh == nil {
		t.Fatalf("the confirmed request: %+v, %v; want a fresh sign-in", ans, err)
	}
	if ans.Fresh.Return != auth.ProfilePath {
		t.Errorf("the fresh sign-in returns to %q, want %q", ans.Fresh.Return, auth.ProfilePath)
	}
	req := httptest.NewRequest(http.MethodDelete, "https://"+ConsoleHost+"/api/me/credentials/"+app, nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	w := httptest.NewRecorder()
	if _, err := r.authSvc.PrepareAction(w, req, ans.Fresh.Key(), ans.Fresh); err != nil {
		t.Fatal(err)
	}
	var pending *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Value != "" {
			pending = c
		}
	}
	if pending == nil {
		t.Fatal("PrepareAction set no cookie")
	}

	// next is never followed: after a drain pass nothing is removed and
	// no job runs.
	r.settle(t)
	r.runner.Wait()
	if !slices.ContainsFunc(r.creds(t, id), func(c struct{ ID, Type, UserLabel string }) bool { return c.ID == app }) {
		t.Fatal("the authenticator app was removed before the fresh sign-in")
	}
	if js := r.removeJobs(t, id); len(js) != 0 {
		t.Fatalf("%d removal jobs before the fresh sign-in", len(js))
	}

	// next is followed with a fresh sign-in: it lands on Profile, and the
	// job removes the credential.
	g := r.fresh(t)
	u, _ := url.Parse("https://" + ConsoleHost)
	g.jar.SetCookies(u, []*http.Cookie{{Name: auth.SessionCookieName, Value: string(cookie.Reveal()), Path: "/", Secure: true}, pending})
	a := g.follow("https://" + ConsoleHost + "/api/auth/signin?action=" + accounts.KindRemoveCredential)
	if a.pageID() != "login-login" {
		t.Fatalf("the fresh sign-in reached %q (%d)", a.pageID(), a.status)
	}
	r.settle(t)
	a = g.submit(a, "kc-form-login", map[string]string{"username": name, "password": string(pw.Reveal())})
	if a.pageID() != pageOTP {
		t.Fatalf("the fresh sign-in's second step is %q", a.pageID())
	}
	r.settle(t)
	a = g.submit(a, "kc-otp-login-form", map[string]string{"otp": r.otpCode(t, otp)})
	if a.at == nil || a.at.Path != auth.ProfilePath {
		t.Fatalf("the fresh sign-in ended at %v, want %s", a.at, auth.ProfilePath)
	}
	r.runner.Wait()
	js := r.removeJobs(t, id)
	if len(js) != 1 || js[0].Status != jobs.StatusSucceeded {
		t.Fatalf("removal jobs %+v, want one succeeded", js)
	}
	if slices.ContainsFunc(r.creds(t, id), func(c struct{ ID, Type, UserLabel string }) bool { return c.ID == app }) {
		t.Error("the authenticator app is still listed after the fresh sign-in")
	}
}

// removeJobs are the account's remove_credential jobs.
func (r *accountsRig) removeJobs(t *testing.T, account string) []*jobs.Job {
	t.Helper()
	all, err := r.ledger.ListJobs(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []*jobs.Job
	for _, j := range all {
		if j.Kind == accounts.KindRemoveCredential && strings.Contains(string(j.Spec), strconv.Quote(account)) {
			out = append(out, j)
		}
	}
	return out
}
