package identitytest

// The Accounts page's reads and live updates against the real identity
// service (geekdojo/geekdojo-brain#1020): TC-1020-24, TC-1020-26,
// TC-1020-27 and TC-1020-29 on the accounts rig, inside
// TestConsole_AgainstPinnedKeycloak. The people list is accounts.Directory
// as main wires it, and /ws/accounts is the api's own handler
// (apipkg.AccountsSocket) over the accounts notifier the drain feeds, as
// the composition root appends it to the user and admin sinks. The
// route's authorization is TC-1020-19's.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// frameWait bounds one /ws/accounts read: far outside a drain pass, so a
// frame that never comes fails in a minute, naming its action.
const frameWait = time.Minute

// row is the account's row in the people list.
func (r *accountsRig) row(t *testing.T, id string) accounts.PersonRow {
	t.Helper()
	return rowIn(t, r.directory, id)
}

func rowIn(t *testing.T, d *accounts.Directory, id string) accounts.PersonRow {
	t.Helper()
	rows, err := d.List(t.Context())
	if err != nil {
		t.Fatalf("the people list: %v", err)
	}
	for _, row := range rows {
		if row.ID == id {
			return row
		}
	}
	t.Fatalf("the people list holds no row for %s", id)
	return accounts.PersonRow{}
}

// accountsWS is an open /ws/accounts socket.
type accountsWS struct{ c *websocket.Conn }

// accountsSocket opens /ws/accounts, served by the api's handler over the
// rig's notifier. The handler subscribes before it upgrades, so a change
// after this returns is never missed.
func (r *accountsRig) accountsSocket(t *testing.T) accountsWS {
	t.Helper()
	srv := httptest.NewServer(apipkg.AccountsSocket(r.notifier, nil))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), frameWait)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("open /ws/accounts: %v", err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return accountsWS{c: c}
}

// frame reads the next frame, which must be exactly
// {"type":"accounts.changed"}, within frameWait.
func (w accountsWS) frame(t *testing.T, action string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), frameWait)
	defer cancel()
	typ, data, err := w.c.Read(ctx)
	if err != nil {
		t.Fatalf("no /ws/accounts frame came after %s: %v", action, err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil || typ != websocket.MessageText || len(m) != 1 || m["type"] != "accounts.changed" {
		t.Fatalf("after %s the frame was %q (%v), want {\"type\":\"accounts.changed\"} alone", action, data, err)
	}
}

// lockoutStored asserts the identity service stored a lockout event with
// the account's id (T295).
func (r *accountsRig) lockoutStored(t *testing.T, id string) {
	t.Helper()
	q := url.Values{"user": {id}, "type": {"USER_DISABLED_BY_TEMPORARY_LOCKOUT", "USER_DISABLED_BY_PERMANENT_LOCKOUT"}}
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/events?"+q.Encode(), nil)
	var evs []struct{ Type, UserID string }
	if err := json.Unmarshal(out, &evs); err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.UserID == id && strings.HasPrefix(e.Type, "USER_DISABLED_BY_") && strings.HasSuffix(e.Type, "_LOCKOUT") {
			return
		}
	}
	t.Errorf("T295: no USER_DISABLED_BY_*_LOCKOUT event stored for the held account: %+v", evs)
}

// unlockEventDrained asserts the drain delivered the unlock's admin event
// with resourcePath attack-detection/brute-force/users/<id> (T295).
func (r *accountsRig) unlockEventDrained(t *testing.T, id string) {
	t.Helper()
	want := "attack-detection/brute-force/users/" + id
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.adminEvents {
		if e.ResourcePath == want {
			return
		}
	}
	t.Errorf("T295: no drained admin event carried resourcePath %s", want)
}

// tc1020Live is TC-1020-24's registration and grant legs; its unlock leg
// is in T272 (tc40). Each action gets its own socket, opened after a drain
// pass has delivered everything before it, so the frame read is the
// action's own.
func (r *accountsRig) tc1020Live(t *testing.T) {
	// A REGISTER at the home door, started from the console's CREATE ACCOUNT
	// as TC-990-05's sign-ups are (signupURL), from a home-network address:
	// loopback below the door rig's tailnet range (doorTailnet,
	// 127.0.0.64/26), whose addresses the door refuses a sign-up
	// (NetworkFacts.AdmitsRegistration).
	r.settle(t)
	ws := r.accountsSocket(t)
	g := r.client(t, "127.0.0.50")
	a := g.follow(signupURL())
	if a.pageID() != "login-register" {
		t.Fatalf("the console's sign-up opened %q (%d) %q, want login-register", a.pageID(), a.status, errorText(a))
	}
	pw, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Destroy()
	r.settle(t)
	if reg := g.submit(a, "kc-register-form", map[string]string{
		"username": "acct-live-new", "email": "acct-live-new@door.invalid", "firstName": "Live", "lastName": "Person",
		"password": string(pw.Reveal()), "password-confirm": string(pw.Reveal()),
	}); reg.status >= http.StatusBadRequest || reg.pageID() == "login-register" {
		t.Fatalf("the registration was not taken: %q (%d) %q", reg.pageID(), reg.status, errorText(reg))
	}
	r.settle(t)
	ws.frame(t, "a REGISTER at the home door")

	// A grant_access Job.
	id, _ := r.user(t, "acct-live-grant")
	r.settle(t)
	ws = r.accountsSocket(t)
	ans, pending, err := r.ask(t, r.actor, accounts.KindGrantAccess, spec("accountId", id, "level", "user"), "")
	var j *jobs.Job
	switch {
	case err != nil:
		t.Fatalf("grant_access user: %v", err)
	case pending != nil:
		j = r.freshSignIn(t, r.cookie, pending, accounts.KindGrantAccess, r.actor.Name, r.actorPw, r.actorOTP)
	case ans.Job != nil:
		j = r.job(t, ans.Job.ID)
	default:
		t.Fatalf("grant_access user: %+v", ans)
	}
	if j.Status != jobs.StatusSucceeded {
		t.Fatalf("grant_access user: %s %q", j.Status, j.Error)
	}
	r.settle(t)
	ws.frame(t, "a grant_access Job")
}

// TC-1020-27: an account with a required action pending is designated by a
// privileged set_roles, and the list shows the role it waits for and no
// console role; once the person finishes setup, the list shows the role.
func (r *accountsRig) tc1020Designated(t *testing.T) {
	const name = "acct-desig"
	id, pw := r.user(t, name, flows.ActionRecoveryCodes)
	_, pending, err := r.ask(t, r.actor, accounts.KindSetRoles, spec("accountId", id, "role", "admin"), "")
	if err != nil || pending == nil {
		t.Fatalf("set_roles admin did not ask for a fresh sign-in: %v", err)
	}
	if j := r.freshSignIn(t, r.cookie, pending, accounts.KindSetRoles, r.actor.Name, r.actorPw, r.actorOTP); j.Status != jobs.StatusSucceeded {
		t.Fatalf("set_roles admin: %s %q", j.Status, j.Error)
	}
	row := r.row(t, id)
	if row.Designated == nil || row.Designated.Role != "admin" || row.Role != "" {
		t.Fatalf("before setup: designated %+v, role %q; want designated admin and no role", row.Designated, row.Role)
	}
	r.enrol(t, id, name, pw, false)
	r.settle(t)
	r.runner.Wait()
	row = r.row(t, id)
	if row.Role != "admin" || row.Designated != nil {
		t.Errorf("after setup: role %q, designated %+v; want admin and no designation", row.Role, row.Designated)
	}
}

// TC-1020-29 (T293): a row's lastSignIn is the newest stored sign-in, and
// 0 for a person who has never signed in.
func (r *accountsRig) tc1020LastSignIn(t *testing.T) {
	start := time.Now().UnixMilli()
	signedID, signedPw := r.user(t, "acct-last")
	neverID, _ := r.user(t, "acct-never")
	if a := r.fresh(t).signIn(r.appAuth("rasputin-account", nil), "acct-last", signedPw); a.loc == nil || a.loc.Path != callbackPath {
		t.Fatalf("the fixture's sign-in reached %q", a.pageID())
	}
	r.settle(t)
	if got := r.row(t, signedID).LastSignIn; got < start {
		t.Errorf("T293: lastSignIn %d, want at or after the test's start %d", got, start)
	}
	if got := r.row(t, neverID).LastSignIn; got != 0 {
		t.Errorf("T293: a person who never signed in reads lastSignIn %d, want 0", got)
	}
}

// noDesignations lists no designation: the rules rig makes none.
type noDesignations struct{}

func (noDesignations) List(context.Context) ([]accounts.Designation, error) { return nil, nil }

// codesLeft is the remaining count in a recovery-codes credentialData, as
// recoveryRemaining reads it from the Admin API.
func codesLeft(t *testing.T, credentialData string) int {
	t.Helper()
	var d struct {
		Remaining      *int `json:"remaining"`
		RemainingCodes *int `json:"remainingCodes"`
	}
	if err := json.Unmarshal([]byte(credentialData), &d); err != nil {
		t.Fatalf("the recovery codes' credential data: %v", err)
	}
	switch {
	case d.RemainingCodes != nil:
		return *d.RemainingCodes
	case d.Remaining != nil:
		return *d.Remaining
	}
	t.Fatal("the recovery codes' credential data holds no remaining count")
	return 0
}

// TC-1020-30 (F-1020-09; T294): an account that saved recovery codes reads
// recovery_codes in signIn, and codes.remaining equals the identity
// service's own count, with codes.total the saved count; one code used at
// sign-in lowers codes.remaining by one.
func (r *rulesRig) tc1020codes(t *testing.T) {
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: r.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := accounts.NewDirectory(accounts.DirectoryDeps{Users: users, Designations: noDesignations{}})
	if err != nil {
		t.Fatal(err)
	}
	a := r.account(t, "tc1020-codes", nil)
	_, codes := r.enrol(t, a, true, true)
	r.grantConsole(t, a, "operator")
	check := func(when string) int {
		t.Helper()
		row := rowIn(t, dir, a.id)
		want := codesLeft(t, r.recoveryRemaining(t, a))
		if !slices.Contains(row.SignIn, accounts.SignInRecoveryCodes) {
			t.Errorf("%s: signIn %v lacks %s", when, row.SignIn, accounts.SignInRecoveryCodes)
		}
		if row.Codes == nil || row.Codes.Remaining != want || row.Codes.Total != len(codes) {
			t.Fatalf("%s: codes %+v, want remaining %d of %d", when, row.Codes, want, len(codes))
		}
		return row.Codes.Remaining
	}
	before := check("after saving the codes")
	d := r.bothDoors()[0]
	g := r.fresh(t)
	step := g.signIn(d.auth(), a.name, a.pw)
	r.answerRecovery(t, g, r.recoveryInstead(t, g, step), codes[0]).code(t)
	r.settle(t)
	if after := check("after one code was used"); after != before-1 {
		t.Errorf("after one code was used codes.remaining is %d, want %d", after, before-1)
	}
}
