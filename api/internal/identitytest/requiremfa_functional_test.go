package identitytest

// The "require a second step" setting against the real identity service
// (geekdojo/geekdojo-brain#1167; TC-1167-55 to -58): inside
// TestSignInMethods_AgainstPinnedKeycloak, on the methods rig, with the
// setting's request, job, codes action and turn-on wired as main wires them
// (accounts_wiring.go) over an authorized runner of its own, as main's
// runner is, and the one marker writer as a sink of the sign-in history
// drain. The first-run rig's runner is system-only (jobs.NewRunner), and it
// refuses a person's submission.
//
// TC-1167-55 measures K-AIA-WITH-REQUIRED at the pin: whether Keycloak
// 26.8.2 runs a sign-in's kc_action and the account's pending
// CONFIGURE_RECOVERY_AUTHN_CODES in the one sign-in. It logs what ran, in
// order, and the kc_action_status the console's callback got, and holds the
// plan's fallback when only the kc_action runs: the job ends
// setup_incomplete, and the next sign-in asks for the codes.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/sessions"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// mfaRig is the methods rig with the setting's request and jobs.
type mfaRig struct {
	*methodsRig
	requests *accounts.Requests
	fresh    *accounts.Fresh
	// mfaRunner is the setting's runner: authorized by the kind policy, so a
	// person's own submission runs as it does in the api.
	mfaRunner *jobs.Runner
}

// newMFARig wires the setting on the methods rig: accounts.Changes' jobs
// (set_require_mfa, remove_credential and remove_second_steps among them)
// on an authorized runner over the rig's ledger, the fresh-sign-in action
// and the turn-on, the codes action, the request, and the marker writer as
// a drain sink.
func newMFARig(t *testing.T, r *methodsRig) *mfaRig {
	t.Helper()
	log, _ := logkittest.New()
	kp, err := authz.NewKindPolicy(resetApps{})
	if err != nil {
		t.Fatal(err)
	}
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	runner, err := jobs.NewAuthorizedRunner(r.ledger, nc, kp)
	if err != nil {
		t.Fatal(err)
	}
	ra, err := accounts.NewRoleAccounts(r.users)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := authz.NewRoles(authz.NewRoleTable(nil))
	if err != nil {
		t.Fatal(err)
	}
	guard, err := authz.NewRoleGuard(ra, r.lock, roles)
	if err != nil {
		t.Fatal(err)
	}
	ender := sessions.Ender{Admin: r.consoleRig.session}
	access, err := accounts.NewAccess(accounts.AccessDeps{Users: r.users, Sessions: ender, Facts: r.removed.Facts(), Lock: r.lock})
	if err != nil {
		t.Fatal(err)
	}
	table := r.sites.Table
	mw, err := markers.New(markers.Deps{Admin: r.consoleRig.session, Realm: baselineRealm, Lock: r.lock, Log: log, DoorOf: func(c string) (flows.Door, bool) {
		switch {
		case slices.Contains(table.Home.Clients, c):
			return flows.DoorHome, true
		case slices.Contains(table.App.Clients, c):
			return flows.DoorApp, true
		}
		return "", false
	}})
	if err != nil {
		t.Fatal(err)
	}
	r.consoleRig.users.set(mw)
	rev, err := accounts.NewRevoker(accounts.RevokerDeps{
		Sessions: ender, Users: r.users, Guard: guard, Lock: r.lock, Console: r.sessions, Moved: r.store,
		Removed: r.removed, Facts: r.removed.Facts(),
		Devices: accounts.NoHook{What: "devices"}, Apps: accounts.NoHook{What: "apps"}, Network: accounts.NoHook{What: "network"},
		Log: log, StepTimeout: 2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner.Register(rev.Workflow())
	m := &mfaRig{methodsRig: r, fresh: accounts.NewFresh(), mfaRunner: runner}
	groupRoles, err := r.designations.GroupRoles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// The group-app record and sync main wires (geekdojo/geekdojo-brain#1196);
	// no case here lists an app.
	groupApps, err := r.designations.GroupApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	appSync, err := accounts.NewGroupAppSync(accounts.GroupAppSyncDeps{Users: r.users, Record: groupApps, Apps: accounts.StaticGroupApps{},
		Lock: r.lock, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	changes, err := accounts.NewChanges(accounts.ChangesDeps{Guard: guard, Users: r.users, Access: access, Markers: mw,
		Designations: r.designations, Facts: ra, Revoker: rev, Removed: r.removed, Held: accounts.NewHeld(), Fresh: m.fresh,
		Lock: r.lock, Log: log, Console: r.sessions, GroupRoles: groupRoles, GroupApps: groupApps, AppSync: appSync,
		StepTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, wf := range changes.Workflows() {
		runner.Register(wf)
	}
	action, err := accounts.NewFreshAction(runner, m.fresh)
	if err != nil {
		t.Fatal(err)
	}
	r.consoleRig.fresh.set(action)
	codes, err := accounts.NewCodesSetup(r.users, r.lock)
	if err != nil {
		t.Fatal(err)
	}
	enable, err := accounts.NewRequireMFA(action)
	if err != nil {
		t.Fatal(err)
	}
	r.mfa.setSetup(codes, enable)
	acks, err := accounts.NewAcks(accounts.AcksDeps{Facts: ra, Apps: accounts.NoAppSignIns{}})
	if err != nil {
		t.Fatal(err)
	}
	if m.requests, err = accounts.NewRequests(accounts.RequestsDeps{Authorizer: kp, Runner: runner, Held: accounts.NewHeld(),
		Facts: ra, Credentials: r.users, Clock: r.clock, Acks: acks, Log: log}); err != nil {
		t.Fatal(err)
	}
	return m
}

// turnOn asks for the setting on or off for p's own account, as POST
// /api/accounts/jobs does.
func (m *mfaRig) turnOn(t *testing.T, p auth.Principal, on bool) accounts.Answer {
	t.Helper()
	spec, _ := json.Marshal(map[string]any{"accountId": p.Sub, "on": on})
	ans, err := m.requests.Request(t.Context(), p.Submitter(), "sid", accounts.RequestInput{Kind: accounts.KindSetRequireMFA, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	return ans
}

// runFresh runs kind for by with spec, marked fresh, as the fresh action
// does after the fresh sign-in, and returns the finished job.
func (m *mfaRig) runFresh(t *testing.T, by authz.Submitter, kind string, spec any) *jobs.Job {
	t.Helper()
	j, err := m.mfaRunner.SubmitFor(t.Context(), by, kind, spec, func(id string) error { m.fresh.Mark(id); return nil })
	if err != nil {
		t.Fatal(err)
	}
	m.mfaRunner.Wait()
	j, err = m.ledger.GetJob(t.Context(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// latest is the newest job of kind.
func (m *mfaRig) latest(t *testing.T, kind string) *jobs.Job {
	t.Helper()
	js, err := m.ledger.ListJobsByKind(t.Context(), kind, 1000)
	if err != nil || len(js) == 0 {
		t.Fatalf("no %s job (%v)", kind, err)
	}
	slices.SortFunc(js, func(x, y *jobs.Job) int { return x.CreatedAt.Compare(y.CreatedAt) })
	return js[len(js)-1]
}

// rep is the account's representation.
func (m *mfaRig) rep(t *testing.T, id string) (map[string][]string, []string) {
	t.Helper()
	_, out := m.admin(t).must(http.StatusOK, http.MethodGet, "/users/"+id, nil)
	var u struct {
		Attributes      map[string][]string `json:"attributes"`
		RequiredActions []string            `json:"requiredActions"`
	}
	if err := json.Unmarshal(out, &u); err != nil {
		t.Fatal(err)
	}
	return u.Attributes, u.RequiredActions
}

func (m *mfaRig) requireMFAOf(t *testing.T, id string) string {
	t.Helper()
	attrs, _ := m.rep(t, id)
	if v := attrs[flows.AttrRequireMFA]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// passwordAlone is a password sign-in at the home console and the app door:
// whether each got a code. The home sign-in returns to the console's own
// callback, which the client follows into (follow stops only at the door
// rig's callbackPath), so its code is read from the callback the rig
// recorded; the app door's is the redirect's.
func (m *mfaRig) passwordAlone(t *testing.T, name string, pw secret.Value) (home, app bool) {
	t.Helper()
	g, _ := m.next(t)
	m.settle(t)
	m.mu.Lock()
	seen := len(m.callbackQueries)
	m.mu.Unlock()
	g.signIn(m.homeAuth(baselineConsole, map[string]string{"redirect_uri": "https://" + ConsoleHost + consoleCallback}), name, pw)
	m.mu.Lock()
	home = slices.ContainsFunc(m.callbackQueries[seen:], func(q url.Values) bool { return q.Get("code") != "" })
	m.mu.Unlock()
	g2, _ := m.next(t)
	m.settle(t)
	a := g2.signIn(m.appAuth("rasputin-account", nil), name, pw)
	return home, a.loc != nil && a.loc.Query().Get("code") != ""
}

// tc55 is TC-1167-55: the guided setup.
func (m *mfaRig) tc55(t *testing.T) {
	const name = "tc1167-55"
	id, pw := m.user(t, name)
	p := auth.Principal{Sub: id, Name: name}

	// 1. Turning it on with no second step points to the setup.
	if ans := m.turnOn(t, p, true); ans.Setup == nil || ans.Setup.Needs != auth.NeedsSecondStep || ans.Fresh != nil || ans.Job != nil {
		t.Fatalf("on:true with nothing held: %+v, want setup_needed second_step", ans)
	}

	// 2. The launcher with a passkey and requireMFA adds the codes action.
	l, err := m.prepareMFA(t, id, name, auth.MethodPasskey, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, actions := m.rep(t, id); !slices.Contains(actions, flows.ActionRecoveryCodes) {
		t.Fatalf("the setup added no recovery-codes action: %v", actions)
	}

	// 3. One fresh sign-in: the passkey (kc_action) and, if Keycloak runs it
	// in the same sign-in, the pending codes action (K-AIA-WITH-REQUIRED).
	// The order is Keycloak's, and the case records it: each page is
	// answered as it comes, the codes page before or after the passkey.
	m.mu.Lock()
	callbacks := len(m.callbackQueries)
	m.mu.Unlock()
	tb := m.tabWith(t, l, webauthn.AuthenticatorTransportInternal)
	if got := tb.navigate(l.next); got != "login-login" {
		t.Fatalf("the setup's fresh sign-in opened %q", got)
	}
	pages := []string{signIn(tb, name, pw)}
	for range 2 {
		switch pages[len(pages)-1] {
		case "login-webauthn-register":
			tb.step(chromedp.SetValue(chromedp.ID("rasputin-passkey-name"), "1167 key"), "type the NAME")
			m.settle(t)
			pages = append(pages, tb.submit(chromedp.Click(chromedp.ID("rasputin-passkey-this-device")), "register"))
		case "login-login-recovery-authn-code-config":
			tb.step(chromedp.Click(chromedp.ID("kcRecoveryCodesConfirmationCheck")), "tick the box")
			m.settle(t)
			pages = append(pages, tb.submit(chromedp.Click(chromedp.ID("saveRecoveryAuthnCodesBtn")), "save the recovery codes"))
		}
	}
	passkeyRan := slices.Contains(pages, "login-webauthn-register")
	bothRan := passkeyRan && slices.Contains(pages, "login-login-recovery-authn-code-config")
	landing := evalT[string](tb, `location.pathname + location.search`)
	m.mu.Lock()
	var status string
	if len(m.callbackQueries) > callbacks {
		status = m.callbackQueries[len(m.callbackQueries)-1].Get("kc_action_status")
	}
	m.mu.Unlock()
	t.Logf("K-AIA-WITH-REQUIRED measured at Keycloak 26.8.2: pages after the password %v; both actions in one sign-in: %v; "+
		"kc_action_status %q; landed on %s", pages, bothRan, status, landing)
	if !passkeyRan {
		t.Fatalf("the setup's sign-in never showed the passkey registration: pages %v", pages)
	}
	if status != "success" {
		t.Fatalf("kc_action_status %q, want success", status)
	}

	// 4. The browser lands on Profile, where the setup started, and the job
	// turns it on (revised on purpose by TC-319-36: auth.ConsoleProfilePath).
	m.mfaRunner.Wait()
	j := m.latest(t, accounts.KindSetRequireMFA)
	if landing != auth.ConsoleProfilePath {
		t.Errorf("the setup landed on %s, want %s", landing, auth.ConsoleProfilePath)
	}
	if !bothRan {
		// The plan's fallback (plan-r5 Decision 4): only the kc_action ran,
		// so the job finds no codes, ends setup_incomplete and writes
		// nothing; the codes action asks at the next sign-in, and a second
		// turn-on then succeeds.
		if j.Status != jobs.StatusFailed || !strings.Contains(j.Error, "recovery codes") || m.requireMFAOf(t, id) != "" {
			t.Fatalf("only the kc_action ran: job %s %q, setting %q, want setup_incomplete and nothing written", j.Status, j.Error, m.requireMFAOf(t, id))
		}
		g, _ := m.next(t)
		a := g.signIn(consoleSignin(), name, pw)
		if a.pageID() != "login-login-recovery-authn-code-config" {
			t.Fatalf("the next sign-in reached %q, want the recovery-codes page", a.pageID())
		}
		m.settle(t)
		g.submit(a, "kc-recovery-codes-settings-form", nil)
		if ans := m.turnOn(t, p, true); ans.Fresh == nil {
			t.Fatalf("the second turn-on: %+v, want a fresh sign-in", ans)
		}
		j = m.runFresh(t, p.Submitter(), accounts.KindSetRequireMFA, accounts.RequireMFASpec{AccountID: id, On: true})
	}
	if j.Status != jobs.StatusSucceeded || m.requireMFAOf(t, id) != "true" {
		t.Fatalf("the turn-on job %s %q, setting %q", j.Status, j.Error, m.requireMFAOf(t, id))
	}
	// The converged profile keeps it: a converge run leaves it on.
	m.converge(t)
	if m.requireMFAOf(t, id) != "true" {
		t.Error("converge dropped the setting")
	}

	// 5. The password alone is refused at both doors.
	if home, app := m.passwordAlone(t, name, pw); home || app {
		t.Errorf("the password alone got a code: home %v, app %v", home, app)
	}

	// 8. Removing the passkey is refused while it is on.
	creds, err := m.users.CredentialList(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(creds, func(c accounts.Credential) bool { return markers.IsSecondStep(c.Type) })
	if i < 0 {
		t.Fatalf("no passkey among %+v", creds)
	}
	if j := m.runFresh(t, p.Submitter(), accounts.KindRemoveCredential, accounts.CredentialSpec{AccountID: id, CredentialID: creds[i].ID}); j.Status != jobs.StatusFailed ||
		!strings.Contains(j.Error, "keeps at least one passkey") {
		t.Errorf("removing the last passkey: %s %q, want refused", j.Status, j.Error)
	}

	// 9. Turning it off at a fresh sign-in restores the password alone at
	// both doors, and the markers are a never-opted-in account's.
	if ans := m.turnOn(t, p, false); ans.Fresh == nil {
		t.Fatalf("on:false: %+v, want a fresh sign-in", ans)
	}
	if j := m.runFresh(t, p.Submitter(), accounts.KindSetRequireMFA, accounts.RequireMFASpec{AccountID: id}); j.Status != jobs.StatusSucceeded {
		t.Fatalf("turning it off: %s %q", j.Status, j.Error)
	}
	// The app door, where the account holds no second step, admits the
	// password alone again. The home door asks for the passkey the account
	// holds there, as it asks any account that holds one (#987's rule, which
	// the setting never changed), so it is not asserted to admit a password
	// alone: TC-1167-55 step 9's "both doors" is disputed in the report.
	if _, app := m.passwordAlone(t, name, pw); !app {
		t.Errorf("after turning it off the app door refused the password alone")
	}
	attrs, _ := m.rep(t, id)
	if len(attrs[flows.AttrRequireMFA]) != 0 || len(attrs[flows.MarkerSecondStepApp]) != 0 {
		t.Errorf("after turning it off: setting %v, app-door marker %v", attrs[flows.AttrRequireMFA], attrs[flows.MarkerSecondStepApp])
	}
}

// tc56 is TC-1167-56: an account holding an authenticator app and codes
// gets 200 {next}; after the fresh sign-in the browser lands on the job's
// Tasks page, the job writes the setting, and the next sign-in asks for the
// second step. Turning it on again changes nothing.
func (m *mfaRig) tc56(t *testing.T) {
	const name = "tc1167-56"
	id, pw := m.user(t, name, flows.ActionRecoveryCodes, flows.ActionConfigureTOTP)
	g, _ := m.next(t)
	a := g.signIn(consoleSignin(), name, pw)
	var secretB32 string
	for range 3 {
		switch a.pageID() {
		case "login-login-recovery-authn-code-config":
			m.settle(t)
			a = g.submit(a, "kc-recovery-codes-settings-form", nil)
		case "login-login-config-totp":
			a, secretB32 = m.enrolTOTP(t, g, a)
		}
	}
	if secretB32 == "" {
		t.Fatalf("the setup sign-in ended on %q", a.pageID())
	}
	p := auth.Principal{Sub: id, Name: name}
	ans := m.turnOn(t, p, true)
	if ans.Fresh == nil || ans.Setup != nil {
		t.Fatalf("on:true with both held: %+v, want a fresh sign-in", ans)
	}
	cookie := m.session(t, id, name)
	req := httptest.NewRequest(http.MethodPost, "https://"+ConsoleHost+"/api/accounts/jobs", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	w := httptest.NewRecorder()
	next, err := m.authSvc.PrepareAction(w, req, ans.Fresh.Key(), ans.Fresh)
	if err != nil {
		t.Fatal(err)
	}
	var pending *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Value != "" {
			pending = &http.Cookie{Name: c.Name, Value: c.Value, Path: "/", Secure: true}
		}
	}
	g2 := m.goWith(t, launch{next: "https://" + ConsoleHost + next, session: cookie, pending: pending})
	step := m.passwordStep(t, g2, launch{next: "https://" + ConsoleHost + next}, name, pw)
	if step.pageID() != pageOTP {
		step = otpInstead(t, m.settle, g2, step)
	}
	m.settle(t)
	done := g2.submit(step, "kc-otp-login-form", map[string]string{"otp": m.otp.next(t, secretB32)})
	m.mfaRunner.Wait()
	j := m.latest(t, accounts.KindSetRequireMFA)
	if done.at == nil || done.at.Path != "/tasks" || done.at.Query().Get("id") != j.ID || j.Status != jobs.StatusSucceeded {
		t.Fatalf("the fresh sign-in landed on %v; job %s %s %q", done.at, j.ID, j.Status, j.Error)
	}
	if m.requireMFAOf(t, id) != "true" {
		t.Fatal("the job did not write the setting")
	}
	g3, _ := m.next(t)
	if again := g3.signIn(consoleSignin(), name, pw); !isSecondStep(again.pageID()) {
		t.Errorf("the next sign-in reached %q, want the second step", again.pageID())
	}
	if j := m.runFresh(t, p.Submitter(), accounts.KindSetRequireMFA, accounts.RequireMFASpec{AccountID: id, On: true}); j.Status != jobs.StatusSucceeded ||
		stepOutcomes(t, m.ledger, j.ID)[accounts.StepChange] != "unchanged" {
		t.Errorf("turning it on again: %s %q %v", j.Status, j.Error, stepOutcomes(t, m.ledger, j.ID))
	}
}

// tc57 is TC-1167-57: a password-only account with no codes follows the
// setup with a passkey and requireMFA, then cancels the registration: the
// setting stays unset, no codes action remains, and its next sign-in is
// password-only. A second attempt started and never returned from leaves
// the setting unset.
func (m *mfaRig) tc57(t *testing.T) {
	const name = "tc1167-57"
	id, pw := m.user(t, name)
	l, err := m.prepareMFA(t, id, name, auth.MethodPasskey, true)
	if err != nil {
		t.Fatal(err)
	}
	g := m.goWith(t, l)
	page := m.passwordStep(t, g, l, name, pw)
	// Keycloak 26.8.2 asks for the account's pending codes action before the
	// kc_action (TC-1167-55's K-AIA-WITH-REQUIRED log), so the codes page
	// may come first; it is saved, and the passkey registration is the one
	// cancelled.
	if page.pageID() == "login-login-recovery-authn-code-config" {
		m.settle(t)
		page = g.submit(page, "kc-recovery-codes-settings-form", nil)
	}
	if page.pageID() != "login-webauthn-register" {
		t.Fatalf("the page right after the password is %q, want login-webauthn-register", page.pageID())
	}
	m.settle(t)
	landed(t, g, g.submit(page, "kc-webauthn-settings-form", map[string]string{"cancel-aia": "true"}), "method-cancelled")
	m.mfaRunner.Wait()
	if _, actions := m.rep(t, id); slices.Contains(actions, flows.ActionRecoveryCodes) || m.requireMFAOf(t, id) != "" {
		t.Errorf("after the cancel: actions %v, setting %q", actions, m.requireMFAOf(t, id))
	}
	if home, app := m.passwordAlone(t, name, pw); !home || !app {
		t.Errorf("after the cancel the password alone: home %v, app %v, want both admitted", home, app)
	}
	l2, err := m.prepareMFA(t, id, name, auth.MethodPasskey, true)
	if err != nil {
		t.Fatal(err)
	}
	g2 := m.goWith(t, l2)
	if a := g2.follow(l2.next); a.pageID() != "login-login" {
		t.Fatalf("the second attempt opened %q", a.pageID())
	}
	m.mfaRunner.Wait()
	if m.requireMFAOf(t, id) != "" {
		t.Error("an abandoned setup turned the setting on")
	}
}

// tc58 is TC-1167-58: another administrator's remove_second_steps on an
// account that requires a second step removes the setting and keeps its
// roles, and its next password-only sign-in is admitted at both doors.
func (m *mfaRig) tc58(t *testing.T, adminID string) {
	const name = "tc1167-58"
	id, pw := m.user(t, name, flows.ActionRecoveryCodes, flows.ActionConfigureTOTP)
	g, _ := m.next(t)
	a := g.signIn(consoleSignin(), name, pw)
	for range 3 {
		switch a.pageID() {
		case "login-login-recovery-authn-code-config":
			m.settle(t)
			a = g.submit(a, "kc-recovery-codes-settings-form", nil)
		case "login-login-config-totp":
			a, _ = m.enrolTOTP(t, g, a)
		}
	}
	p := auth.Principal{Sub: id, Name: name}
	if j := m.runFresh(t, p.Submitter(), accounts.KindSetRequireMFA, accounts.RequireMFASpec{AccountID: id, On: true}); j.Status != jobs.StatusSucceeded {
		t.Fatalf("turning it on: %s %q", j.Status, j.Error)
	}
	if err := m.users.AddConsoleRole(t.Context(), id, "operator"); err != nil {
		t.Fatal(err)
	}
	m.settle(t)
	admin := auth.Principal{Sub: adminID, Roles: []string{"admin"}}
	if j := m.runFresh(t, admin.Submitter(), accounts.KindRemoveSecondSteps, accounts.AccountSpec{AccountID: id}); j.Status != jobs.StatusSucceeded {
		t.Fatalf("remove_second_steps: %s %q", j.Status, j.Error)
	}
	if m.requireMFAOf(t, id) != "" {
		t.Error("the setting is still on")
	}
	if roles, _ := m.users.ConsoleRoles(t.Context(), id); !slices.Contains(roles, "operator") {
		t.Errorf("roles %v, want operator kept", roles)
	}
	if home, app := m.passwordAlone(t, name, pw); !home || !app {
		t.Errorf("the password alone after the removal: home %v, app %v, want both admitted", home, app)
	}
}
