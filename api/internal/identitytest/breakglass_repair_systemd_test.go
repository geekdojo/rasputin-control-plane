package identitytest

// CI TC-321-54 to TC-321-62 (geekdojo/geekdojo-brain#321, PR 2; TC-321-57
// to -59 retired by geekdojo/geekdojo-brain#1010) and TC-1010-24 to -26: a
// break-glass repair session's two account powers on the console stack
// (console_systemd_test.go), against the real api, Keycloak and systemd.
//
//   - C1: with the administrator's second steps and recovery codes removed
//     through the Admin API, so it can no longer sign in, a repair session
//     resets its sign-in once, the alert is raised, and the account keeps
//     its admin role throughout and signs in again after it sets up
//     (C29; TC-1287-06: a reset changes credentials only).
//   - C9: the one old operator seeded in rasputin.db before the api starts
//     is imported by the api's own identity.move, and the blank-identity
//     marker arms (TC-1010-24). Once the identity data is wiped, one
//     critical identity:blank points to a restore, both doors refuse and
//     nothing converges (TC-1010-25); a repair session offers no move, and
//     its restart leaves the cluster blank (TC-1010-26,
//     geekdojo/geekdojo-brain#1010).
//
// It needs what the console stack needs, plus util-linux's script. Without
// them it skips, and under RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required it
// fails (TC-321-62).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/blankmarker"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest/signin"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// repairOp is the seeded pre-update operator's name. A pre-update cluster
// has one operator (geekdojo/geekdojo-brain#1167; Bryce, 2026-11-30: "Plan
// around there only ever being one account").
const repairOp = "ciopone"

// repairAdminName is the C1 fixture administrator.
const repairAdminName = "repair-admin-fixture"

// repairs is the test's state over the stack.
type repairs struct {
	*breakGlass
	origin string
	// handle is the seeded operator's handle.
	handle []byte
	// fixture is the C1 administrator; its session after C29 is the
	// console administrator's kept session for C9.
	fixture *adminFixture
	dbh     *sql.DB
}

func TestIdentitySystemd_BreakGlassRepairs(t *testing.T) {
	if _, err := exec.LookPath("script"); err != nil {
		functest.SkipOrFail(t, systemdSwitchEnv, "the break-glass repairs test needs util-linux's script: %v", err)
		return
	}
	rp := &repairs{origin: "https://" + consoleCID + ".local"}
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{clockSynced: true, seedDB: rp.seed})
	if s == nil {
		return
	}
	if s.port != "443" {
		t.Fatalf("the break-glass repairs test needs the api on :443, not %s", s.port)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(filepath.Dir(repairSocket)); err != nil {
			t.Errorf("remove %s: %v", filepath.Dir(repairSocket), err)
		}
	})
	rp.breakGlass = &breakGlass{t: t, s: s, ctx: ctx, admin: admin, local: s.client(nil)}
	s.awaitFiles(ctx, "the api serves the repair-code socket", repairSocket)

	rp.awaitSystemMove()
	rp.firstRunFalse("after the seed")
	rp.tc54Reset()
	rp.tc55OnceAndState()
	rp.tc56RoleBack()
	rp.tc24Armed()
	rp.tc60OtherSessions()
	mark := rp.tc25Blank()
	rp.tc26RepairUnderBlank(mark)
}

// seed writes the pre-update operator into rasputin.db (seedDB); the move
// imports it as the cluster's first account.
func (rp *repairs) seed(t *testing.T, dbPath string) {
	st, err := auth.OpenStore(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	h := make([]byte, 16)
	if _, err := rand.Read(h); err != nil {
		t.Fatal(err)
	}
	rp.handle = h
	if err := st.CreateUser(t.Context(), &auth.User{ID: h, Name: repairOp, DisplayName: repairOp, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("seed %s: %v", repairOp, err)
	}
}

// opID is the seeded operator's account id in the realm.
func (rp *repairs) opID() string { return auth.MovedAccountID(rp.handle) }

// realm is the Admin API's path for the realm.
func realmPath(rest string) string { return "/admin/realms/" + baselineRealm + rest }

// get reads path from the Admin API into out.
func (rp *repairs) get(path string, out any) {
	rp.t.Helper()
	if _, err := rp.admin.Admin(rp.ctx, http.MethodGet, realmPath(path), nil, out); err != nil {
		rp.t.Fatalf("GET %s: %v", path, err)
	}
}

// jobStatus waits until the job id has an outcome and returns its status
// and submitter.
func (rp *repairs) jobStatus(id string) (status, by string) {
	rp.t.Helper()
	err := proctest.Await(rp.ctx, nil, func(ctx context.Context) (bool, string, error) {
		if err := rp.s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		if err := rp.rdb().QueryRowContext(ctx, `SELECT status, created_by FROM jobs WHERE id = ?`, id).Scan(&status, &by); err != nil {
			return false, err.Error(), nil
		}
		return status == "succeeded" || status == "failed", "status " + status, nil
	}, func(last string) { rp.s.cfg.Logger.Info("repairs: waiting for a job", "job", id, "last", last) })
	if err != nil {
		rp.t.Fatal(errNamed("job "+id+" has an outcome", err))
	}
	return status, by
}

// awaitSystemMove waits on the fact that the api's own identity.move has
// imported the seeded operator.
func (rp *repairs) awaitSystemMove() {
	t := rp.t
	var id string
	err := proctest.Await(rp.ctx, nil, func(ctx context.Context) (bool, string, error) {
		if err := rp.s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		var status string
		err := rp.rdb().QueryRowContext(ctx, `SELECT id, status FROM jobs WHERE kind = 'identity.move' ORDER BY created_at DESC LIMIT 1`).Scan(&id, &status)
		switch {
		case err != nil:
			return false, "no identity.move job: " + err.Error(), nil
		case status == "failed":
			return false, "", &proctest.Final{Err: fmt.Errorf("the system identity.move failed")}
		}
		return status == "succeeded", "identity.move is " + status, nil
	}, func(last string) { rp.s.cfg.Logger.Info("repairs: waiting for the system move", "last", last) })
	if err != nil {
		t.Fatal(errNamed("the api's identity.move imported the seeded operator", err))
	}
	var u struct {
		Username string `json:"username"`
	}
	rp.get("/users/"+rp.opID(), &u)
	if u.Username != repairOp {
		t.Fatalf("the moved %s holds the name %q", repairOp, u.Username)
	}
}

// firstRunFalse asserts GET /api/auth/status reports firstRun false
// (TC-321-61).
func (rp *repairs) firstRunFalse(when string) {
	rp.t.Helper()
	status, b, _ := rp.call(rp.local, http.MethodGet, rp.origin+"/api/auth/status", "", nil)
	var st struct {
		FirstRun *bool `json:"firstRun"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &st) != nil || st.FirstRun == nil || *st.FirstRun {
		rp.t.Errorf("TC-321-61 %s: status %d %s, want firstRun false", when, status, b)
	}
}

// open redeems a fresh code at the console's origin.
func (rp *repairs) open() *http.Cookie {
	rp.t.Helper()
	status, code, c := rp.redeem(rp.local, rp.origin, rp.code())
	if status != http.StatusOK || c == nil {
		rp.t.Fatalf("redeem: %d %s", status, code)
	}
	return c
}

// post posts body to path with cookie, and returns the status and the
// decoded body.
func (rp *repairs) post(path, body string, c *http.Cookie) (int, map[string]any) {
	rp.t.Helper()
	var cs []*http.Cookie
	if c != nil {
		cs = append(cs, c)
	}
	status, b, _ := rp.call(rp.local, http.MethodPost, rp.origin+path, body, nil, cs...)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return status, out
}

// state is the repair state for c.
func (rp *repairs) state(c *http.Cookie) map[string]any {
	rp.t.Helper()
	status, b, _ := rp.call(rp.local, http.MethodGet, rp.origin+"/api/repair/state", "", nil, c)
	out := map[string]any{}
	if status != http.StatusOK || json.Unmarshal(b, &out) != nil {
		rp.t.Fatalf("repair state: %d %s", status, b)
	}
	return out
}

// action is the state's action id, or nil.
func action(st map[string]any, id string) map[string]any {
	as, _ := st["actions"].([]any)
	for _, a := range as {
		m, _ := a.(map[string]any)
		if m["id"] == id {
			return m
		}
	}
	return nil
}

// consoleClientID is the console client's internal id.
func (rp *repairs) consoleClientID() string {
	var cs []struct {
		ID string `json:"id"`
	}
	rp.get("/clients?clientId="+baselineConsole, &cs)
	if len(cs) != 1 {
		rp.t.Fatalf("%d console clients", len(cs))
	}
	return cs[0].ID
}

// tc54Reset is TC-321-54: the fixture administrator can no longer sign in;
// a repair session lists it, confirms it by name, and resets it. Since
// geekdojo/geekdojo-brain#1167 an administrator's password alone signs in,
// so the lock-out is the one the require-a-second-step deny names: the
// setting on, and no second step left (SentenceRequireMFA points a sole
// administrator to the repair code).
func (rp *repairs) tc54Reset() {
	t := rp.t
	// The fixture holds app admin, so TC-321-55 proves the reset lowers it
	// to user (F-321-38).
	rp.fixture = rp.adminFixture(repairAdminName, true)
	a := rp.fixture
	var creds []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	rp.get("/users/"+a.id+"/credentials", &creds)
	for _, c := range creds {
		if c.Type == "password" {
			continue
		}
		if _, err := rp.admin.Admin(rp.ctx, http.MethodDelete, realmPath("/users/"+a.id+"/credentials/"+c.ID), nil, nil); err != nil {
			t.Fatalf("delete the fixture's %s: %v", c.Type, err)
		}
	}
	userPath := realmPath("/users/" + a.id)
	var rep map[string]any
	if _, err := rp.admin.Admin(rp.ctx, http.MethodGet, userPath, nil, &rep); err != nil {
		t.Fatal(err)
	}
	attrs, _ := rep["attributes"].(map[string]any)
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs[flows.AttrRequireMFA] = []string{"true"}
	rep["attributes"] = attrs
	if _, err := rp.admin.Admin(rp.ctx, http.MethodPut, userPath, rep, nil); err != nil {
		t.Fatalf("turn on the fixture's require-a-second-step setting: %v", err)
	}
	// With no Steps, any page after the password is an error: the sign-in
	// must not be offered a way to set up a second step on its own.
	plain := signin.Console{Origin: rp.origin, Transport: admitted{next: rp.local.Transport, log: rp.s.cfg.Logger}, Logger: rp.s.cfg.Logger}
	if _, pages, err := signin.ConsoleSignIn(rp.ctx, plain, a.name, a.pw); err == nil {
		t.Fatalf("TC-321-54: the fixture's sign-in reached the console without a second step (pages %v)", pages)
	}

	sess := rp.open()
	reset := action(rp.state(sess), "reset")
	targets, _ := reset["targets"].([]any)
	if !slices.ContainsFunc(targets, func(x any) bool { m, _ := x.(map[string]any); return m["id"] == a.id && m["name"] == a.name }) {
		t.Fatalf("TC-321-54: the reset targets %v don't list the fixture", reset)
	}
	status, body := rp.post("/api/repair/reset", `{"accountId":"`+a.id+`"}`, sess)
	msg, _ := body["error"].(string)
	token, _ := body["stateToken"].(string)
	if status != http.StatusConflict || body["code"] != "repair_confirm" || !strings.Contains(msg, a.name) || token == "" {
		t.Fatalf("TC-321-54: no token: %d %v, want 409 naming %s", status, body, a.name)
	}
	temp, err := randomSecret(rp.s.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	a.pw.Destroy()
	a.pw = temp
	req, _ := json.Marshal(map[string]string{"accountId": a.id, "stateToken": token, "password": string(temp.Reveal())})
	status, body = rp.post("/api/repair/reset", string(req), sess)
	id, _ := body["id"].(string)
	if status != http.StatusAccepted || id == "" {
		t.Fatalf("TC-321-54: confirmed: %d %v", status, body)
	}
	var kind string
	if err := rp.rdb().QueryRowContext(rp.ctx, `SELECT kind FROM jobs WHERE id = ?`, id).Scan(&kind); err != nil || kind != "accounts.repair_reset" {
		t.Errorf("TC-321-54: the job's kind %q (%v)", kind, err)
	}
	if st, by := rp.jobStatus(id); st != "succeeded" || by != "break-glass" {
		t.Fatalf("TC-321-54: accounts.repair_reset %s by %s", st, by)
	}
	status, body = rp.post("/api/repair/reset", string(req), sess)
	if status != http.StatusForbidden || body["code"] != "repair_reset_used" {
		t.Errorf("TC-321-55: a second reset: %d %v, want 403 repair_reset_used", status, body)
	}
}

// tc55OnceAndState is TC-321-55 (with TC-1287-06): the alert row and the
// account's state. The repair reset changes credentials only, so the
// account keeps console admin and app admin and has no designation.
func (rp *repairs) tc55OnceAndState() {
	t := rp.t
	a := rp.fixture
	if n := rp.count(`SELECT COUNT(*) FROM persisted_alerts WHERE labels LIKE ? AND title = ?`,
		`%"alertname":"BreakGlassSignInReset"%`, "A break-glass repair reset an administrator's sign-in."); n != 1 {
		t.Errorf("TC-321-55: %d reset alert rows, want 1", n)
	}
	var roles []map[string]any
	rp.get("/users/"+a.id+"/role-mappings/clients/"+rp.consoleClientID(), &roles)
	if !slices.ContainsFunc(roles, func(r map[string]any) bool { return r["name"] == "admin" }) {
		t.Errorf("TC-1287-06: console roles %v, want admin kept", roles)
	}
	var u struct {
		Attributes      map[string][]string `json:"attributes"`
		RequiredActions []string            `json:"requiredActions"`
	}
	rp.get("/users/"+a.id, &u)
	if v := u.Attributes["rasputin_app_role"]; len(v) != 1 || v[0] != "admin" {
		t.Errorf("TC-1287-06: app access %v, want admin kept", v)
	}
	for _, want := range []string{flows.ActionRecoveryCodes, flows.ActionUpdatePassword} {
		if !slices.Contains(u.RequiredActions, want) {
			t.Errorf("TC-321-55: required actions %v lack %s", u.RequiredActions, want)
		}
	}
	var creds []struct {
		Type string `json:"type"`
	}
	rp.get("/users/"+a.id+"/credentials", &creds)
	for _, c := range creds {
		if slices.Contains([]string{"otp", "webauthn", "webauthn-passwordless", "recovery-authn-codes"}, c.Type) {
			t.Errorf("TC-321-55: the fixture still holds %s", c.Type)
		}
	}
	if n := rp.count(`SELECT COUNT(*) FROM designations WHERE sub = ?`, a.id); n != 0 {
		t.Errorf("TC-1287-06: %d designation rows for the fixture, want none", n)
	}
	if n := rp.count(`SELECT COUNT(*) FROM console_sessions WHERE sub = ?`, a.id); n != 0 {
		t.Errorf("TC-321-55: %d console sessions of the fixture left", n)
	}
}

// tc56RoleBack is TC-321-56 (with TC-1287-06): the fixture chooses an
// authenticator app (the action added here stands in for its choice), signs
// in with the temporary password, sets a new one, enrols the app and saves
// codes, and still holds admin with no designation.
func (rp *repairs) tc56RoleBack() {
	t := rp.t
	a := rp.fixture
	userPath := realmPath("/users/" + a.id)
	var rep map[string]any
	if _, err := rp.admin.Admin(rp.ctx, http.MethodGet, userPath, nil, &rep); err != nil {
		t.Fatal(err)
	}
	ras, _ := rep["requiredActions"].([]any)
	rep["requiredActions"] = append(ras, flows.ActionConfigureTOTP)
	if _, err := rp.admin.Admin(rp.ctx, http.MethodPut, userPath, rep, nil); err != nil {
		t.Fatalf("add the authenticator-app action: %v", err)
	}
	next, err := randomSecret(rp.s.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	a.next, a.secret = next, ""
	// The setup sign-in may end at the console or be refused there; the
	// grant that follows decides the role.
	_ = rp.signInAs(a)
	if a.secret == "" {
		t.Fatal("TC-321-56: the sign-in showed no authenticator app setup")
	}
	a.pw.Destroy()
	a.pw, a.next = next, secret.Value{}
	err = proctest.Await(rp.ctx, nil, func(ctx context.Context) (bool, string, error) {
		var roles []struct {
			Name string `json:"name"`
		}
		if _, err := rp.admin.Admin(ctx, http.MethodGet, realmPath("/users/"+a.id+"/role-mappings/clients/"+rp.consoleClientID()), nil, &roles); err != nil {
			return false, err.Error(), nil
		}
		held := slices.ContainsFunc(roles, func(r struct {
			Name string `json:"name"`
		}) bool {
			return r.Name == "admin"
		})
		var n int
		if err := rp.rdb().QueryRowContext(ctx, `SELECT COUNT(*) FROM designations WHERE sub = ?`, a.id).Scan(&n); err != nil {
			return false, err.Error(), nil
		}
		return held && n == 0, fmt.Sprintf("admin held %v, designation rows %d", held, n), nil
	}, func(last string) { rp.s.cfg.Logger.Info("repairs: waiting for the role to come back", "last", last) })
	if err != nil {
		t.Fatal(errNamed("TC-321-56: the fixture holds admin and has no designation", err))
	}
	rp.s.awaitGrantDrained(rp.ctx, rp.admin, a.id)
	if err := rp.signInAs(a); err != nil {
		t.Fatalf("TC-321-56: the fixture's sign-in after the role came back: %v", err)
	}
}

// tc60OtherSessions is TC-321-60, before the wipe (TC-1010-24): a console
// session can't submit identity.move, a replaced repair session is
// refused, and no move job is made.
func (rp *repairs) tc60OtherSessions() {
	t := rp.t
	const moves = `SELECT COUNT(*) FROM jobs WHERE kind = 'identity.move'`
	before := rp.count(moves)
	status, body := rp.post("/api/jobs", `{"kind":"identity.move","spec":{}}`, rp.fixture.session)
	if status != http.StatusForbidden || body["code"] != "job_system_only" {
		t.Errorf("TC-321-60: POST /api/jobs identity.move by a console session: %d %v, want 403 job_system_only", status, body)
	}
	old := rp.open()
	rp.open() // a newer redemption
	if status, b, _ := rp.call(rp.local, http.MethodGet, rp.origin+"/api/repair/state", "", nil, old); status != http.StatusUnauthorized {
		t.Errorf("TC-321-60: a replaced repair session: %d %s, want 401", status, b)
	}
	if after := rp.count(moves); after != before {
		t.Errorf("TC-321-60: identity.move jobs went from %d to %d", before, after)
	}
}

// alert is one GET /api/alerts entry.
type alert struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

// blankAlerts is the identity:blank entries of GET /api/alerts, read with
// the console administrator's kept session.
func (rp *repairs) blankAlerts() []alert {
	rp.t.Helper()
	status, b, _ := rp.call(rp.local, http.MethodGet, rp.origin+"/api/alerts", "", nil, rp.fixture.session)
	if status != http.StatusOK {
		rp.t.Fatalf("GET /api/alerts with the kept session: %d %s", status, b)
	}
	var list []alert
	if err := json.Unmarshal(b, &list); err != nil {
		rp.t.Fatalf("GET /api/alerts: %v: %s", err, b)
	}
	var out []alert
	for _, a := range list {
		if a.ID == "identity:blank" {
			out = append(out, a)
		}
	}
	return out
}

// setting is one rasputin.db setting's value, empty when unset.
func (rp *repairs) setting(key string) string {
	rp.t.Helper()
	var v string
	err := rp.rdb().QueryRowContext(rp.ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		rp.t.Fatalf("read the setting %s: %v", key, err)
	}
	return v
}

// TC-1010-24: after the system move the blank-identity marker is armed,
// the realm's id is recorded, and nothing reads as blank.
func (rp *repairs) tc24Armed() {
	t := rp.t
	err := proctest.Await(rp.ctx, nil, func(context.Context) (bool, string, error) {
		if err := rp.s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		return rp.setting(blankmarker.KeyArmedBootID) != "", "the marker is not armed", nil
	}, func(last string) { rp.s.cfg.Logger.Info("repairs: waiting for the armed marker", "last", last) })
	if err != nil {
		t.Fatal(errNamed("TC-1010-24: "+blankmarker.KeyArmedBootID+" is set", err))
	}
	if rp.setting(converge.RealmIDKey) == "" {
		t.Errorf("TC-1010-24: %s is not recorded", converge.RealmIDKey)
	}
	if got := rp.blankAlerts(); len(got) != 0 {
		t.Errorf("TC-1010-24: identity:blank shows before the wipe: %+v", got)
	}
}

// doorPages are both doors' authorization pages, which the door's policy
// refuses while the identity service is not ready.
func doorPages(t *testing.T) []string {
	t.Helper()
	table, err := doors.New(consoleCID)
	if err != nil {
		t.Fatal(err)
	}
	return []string{table.Home.Issuer + "/protocol/openid-connect/auth", table.App.Issuer + "/protocol/openid-connect/auth"}
}

// doorsRefuse reports the doors that do not answer 503, each with what it
// answered.
func (rp *repairs) doorsRefuse() []string {
	rp.t.Helper()
	var bad []string
	for _, u := range doorPages(rp.t) {
		if status, b, _ := rp.call(rp.local, http.MethodGet, u, "", nil); status != http.StatusServiceUnavailable {
			bad = append(bad, fmt.Sprintf("%s: %d %s", u, status, tail(b, 3)))
		}
	}
	return bad
}

// blankTitle is C9's alert title (alerts.lostAccountsAlertTitle).
const blankTitle = "Sign-in has lost its accounts, but this cluster still has its accounts from before the sign-in update. Restore a backup to bring them back."

// TC-1010-25: a wiped identity data directory on an armed cluster reads as
// blank. One critical identity:blank names C9's state, both doors refuse
// while /healthz answers, a converge is refused, nothing migrates, converges
// or arms, first run stays closed, and the api logs the realm cause. It
// returns the wipe's ledger mark: the newest created_at before it.
func (rp *repairs) tc25Blank() int64 {
	t := rp.t
	var mark int64
	if err := rp.rdb().QueryRowContext(rp.ctx, `SELECT COALESCE(MAX(created_at), 0) FROM jobs`).Scan(&mark); err != nil {
		t.Fatal(err)
	}
	recorded := rp.setting(converge.RealmIDKey)
	if err := rp.s.wipeIdentityData(rp.ctx); err != nil {
		t.Fatalf("TC-1010-25: wipe the identity data: %v\n%s", err, rp.s.pair.KCOutput())
	}
	err := proctest.Await(rp.ctx, nil, func(context.Context) (bool, string, error) {
		if err := rp.s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		return len(rp.blankAlerts()) > 0, "no identity:blank alert", nil
	}, func(last string) { rp.s.cfg.Logger.Info("repairs: waiting for identity:blank", "last", last) })
	if err != nil {
		t.Fatal(errNamed("TC-1010-25: /api/alerts lists identity:blank after the wipe", err))
	}
	var realm struct {
		ID string `json:"id"`
	}
	rp.get("", &realm)
	if realm.ID == "" || realm.ID == recorded {
		t.Errorf("TC-1010-25: the re-imported realm's id %q, want a new one (recorded %q)", realm.ID, recorded)
	}
	if got := rp.blankAlerts(); len(got) != 1 || got[0].Severity != "crit" || got[0].Title != blankTitle {
		t.Errorf("TC-1010-25: identity:blank alerts %+v, want one crit titled %q", got, blankTitle)
	}
	if bad := rp.doorsRefuse(); len(bad) != 0 {
		t.Errorf("TC-1010-25: doors not answering 503 while blank: %v", bad)
	}
	if status, b, _ := rp.call(rp.local, http.MethodGet, rp.origin+"/healthz", "", nil); status != http.StatusOK {
		t.Errorf("TC-1010-25: /healthz while blank: %d %s", status, b)
	}
	status, body := rp.post("/api/jobs", `{"kind":"identity.converge","spec":{}}`, rp.fixture.session)
	id, _ := body["id"].(string)
	if status != http.StatusCreated || id == "" {
		t.Fatalf("TC-1010-25: POST /api/jobs identity.converge: %d %v", status, body)
	}
	if st, _ := rp.jobStatus(id); st != "failed" {
		t.Errorf("TC-1010-25: identity.converge while blank: %s, want failed", st)
	}
	var jobErr sql.NullString
	if err := rp.rdb().QueryRowContext(rp.ctx, `SELECT error FROM jobs WHERE id = ?`, id).Scan(&jobErr); err != nil {
		t.Fatal(err)
	}
	if want := identitystate.Blank.Sentence(); !strings.Contains(jobErr.String, want) {
		t.Errorf("TC-1010-25: identity.converge's error %q, want the blank sentence %q", jobErr.String, want)
	}
	if n := rp.count(`SELECT COUNT(*) FROM jobs WHERE kind IN ('identity.migrate', 'identity.converge', 'identity.arm') AND created_at > ? AND id <> ?`,
		mark, id); n != 0 {
		t.Errorf("TC-1010-25: %d identity.migrate, identity.converge or identity.arm jobs after the wipe", n)
	}
	rp.firstRunFalse("TC-1010-25 while blank")
	if !rp.logHas("event=identity.blank cause=realm") {
		t.Error("TC-1010-25: the api log holds no identity.blank with cause=realm")
	}
	return mark
}

// TC-1010-26: under blank a repair session offers the restart and the reset
// and no move, and a restart leaves the cluster blank: only a restore
// re-bases it.
func (rp *repairs) tc26RepairUnderBlank(mark int64) {
	t := rp.t
	sess := rp.open()
	st := rp.state(sess)
	want := identitystate.Blank.Sentence()
	if st["sentence"] != want || action(st, "restart") == nil || action(st, "reset") == nil || action(st, "move") != nil {
		t.Errorf("TC-1010-26: the repair page under blank: %v, want the blank sentence, restart and reset, and no move", st)
	}
	status, body := rp.post("/api/repair/restart", `{}`, sess)
	id, _ := body["id"].(string)
	if status != http.StatusAccepted || id == "" {
		t.Fatalf("TC-1010-26: the repair session's restart: %d %v", status, body)
	}
	if st, by := rp.jobStatus(id); st != "succeeded" || by != "break-glass" {
		t.Fatalf("TC-1010-26: identity.restart %s by %s", st, by)
	}
	err := proctest.Await(rp.ctx, nil, func(ctx context.Context) (bool, string, error) {
		if err := rp.s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		if _, err := rp.admin.Admin(ctx, http.MethodGet, realmPath(""), nil, nil); err != nil {
			return false, "the Admin API: " + err.Error(), nil
		}
		s, _ := rp.state(sess)["sentence"].(string)
		return s == want, "the repair page reads " + s, nil
	}, func(last string) { rp.s.cfg.Logger.Info("repairs: waiting for the restarted service", "last", last) })
	if err != nil {
		t.Fatal(errNamed("TC-1010-26: the restarted service answers and the repair page reads blank", err))
	}
	if got := rp.blankAlerts(); len(got) != 1 || got[0].Title != blankTitle {
		t.Errorf("TC-1010-26: identity:blank alerts after the restart %+v, want the one", got)
	}
	if bad := rp.doorsRefuse(); len(bad) != 0 {
		t.Errorf("TC-1010-26: doors not answering 503 after the restart: %v", bad)
	}
	if rp.logHas("identity.blank_marker.rebased") {
		t.Error("TC-1010-26: the api log holds identity.blank_marker.rebased")
	}
	if n := rp.count(`SELECT COUNT(*) FROM jobs WHERE kind = 'identity.move' AND created_at > ?`, mark); n != 0 {
		t.Errorf("TC-1010-26: %d identity.move jobs after the wipe", n)
	}
}

// rdb is one read-only handle on rasputin.db for the whole run, so the
// polls below don't each open one.
func (rp *repairs) rdb() *sql.DB {
	if rp.dbh == nil {
		rp.dbh = rp.db()
	}
	return rp.dbh
}
