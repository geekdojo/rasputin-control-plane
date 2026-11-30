package identitytest

// Identity 5.1's move of the pre-update operator against the real identity
// service (geekdojo/geekdojo-brain#1004; TC-1004-01, -02, -04, -05, -06,
// -07, -08, -20 and -22; revised by geekdojo/geekdojo-brain#1167, TC-1167-22
// and -24): the first-run rig's home door, console sign-in, first account's
// give, designated-role grant and observer, with identity.move as main wires
// it over the auth store's old tables and the realm, on a runner the kind
// table decides with the move's state. A fixture rasputin.db is built here by
// auth.Store with the one pre-update operator a pre-update cluster has
// (Bryce, 2026-11-30: "Plan around there only ever being one account"), with
// a passkey row (a soft P-256 authenticator's COSE key, its private key kept
// by the fixture) and a session row. The move makes it the cluster's first
// account, administrator from import. Identity 5.2's bridge
// (geekdojo/geekdojo-brain#1005, TC-1005-29 to -32; TS-31's bridge leg) sets
// its first password and email through auth.Service's real routes, from the
// fixture's old soft passkey, and the old session is read after the move.
//
// It starts an Env of its own, closed with proof in its cleanup. It skips
// without RASPUTIN_IDENTITY_HOME or RASPUTIN_IDENTITY_THEME and fails instead
// under RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/passkeytest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/breakglass"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/move"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// oldOp is one pre-update operator of the fixture.
type oldOp struct {
	handle []byte
	name   string
	want   string // the mapped sign-in name
	key    *ecdsa.PrivateKey
}

// alwaysReady is the identity service's readiness in the rig: the Env is
// ready before any case runs.
type alwaysReady struct{}

func (alwaysReady) Ready(context.Context) error { return nil }

type moveRig struct {
	*firstRunRig
	moveStore  *move.Store
	state      *move.State
	moveRunner *jobs.Runner
	moveLog    *logkittest.Recorder
	ops        []oldOp
	// door is the door account that took "bryce" before the move.
	door      string
	removedID string // the moved person accounts.delete removed (TC-1004-06)
	ids       map[string]string
	created   map[string]int64
	// codes are each moved operator's saved recovery codes, by id.
	codes map[string][]string
	// passwords are the first passwords the bridge set, by id.
	passwords map[string]secret.Value
	// beforeKept is the old tables' dump taken after the fixture, without
	// the rows of the person TC-1004-06 removes.
	beforeKept map[string]string
}

func newMoveRig(t *testing.T, env *Env) *moveRig {
	t.Helper()
	r := &moveRig{firstRunRig: newFirstRunRig(t, env)}
	ctx := t.Context()
	var err error
	if r.moveStore, err = move.OpenStore(ctx, r.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.moveStore.Close() })
	log, rec := logkittest.New()
	r.moveLog = rec
	if r.state, err = move.NewState(r.store, r.moveStore, r.users, r.removed); err != nil {
		t.Fatal(err)
	}
	mover, err := move.New(move.Deps{Admin: r.session, OldUsers: r.store, Persons: r.users, FirstAdmins: r.admins, Giver: r.give,
		Facts: r.removed.Facts(), Removed: r.removed, Ready: alwaysReady{}, Records: r.moveStore, Lock: r.lock,
		Realm: baselineRealm, Now: time.Now, Log: log, StepTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	kp, err := authz.NewKindPolicy(resetApps{}, authz.WithMoveState(r.state))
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
	if r.moveRunner, err = jobs.NewAuthorizedRunner(r.ledger, nc, kp); err != nil {
		t.Fatal(err)
	}
	r.moveRunner.Register(mover.Workflow())
	r.installBridge(t, log)
	r.codes, r.passwords = map[string][]string{}, map[string]secret.Value{}
	return r
}

// installBridge installs the move's bridge on the console's auth service
// as main wires it (identitymove_wiring.go): move.Accounts over the
// record, the old store and the first account's row; accounts.set_first_password
// on the move's authorized runner, so the kind table decides its bridge
// grant; the real password policy over a staged deny list.
func (r *moveRig) installBridge(t *testing.T, log *slog.Logger) {
	t.Helper()
	accts, err := move.NewAccounts(r.moveStore, r.state, r.store, r.admins)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, flows.DenylistFile), []byte("correcthorsebatterystaple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checker, err := pwpolicy.New(dir, flows.PasswordPolicy)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := accounts.NewFirstPassword(accounts.FirstPasswordDeps{Users: r.users, Checker: checker, Removed: r.removed, Facts: r.moveStore,
		Runner: r.moveRunner, Passwords: accounts.NewHeld(), Emails: accounts.NewHeld(), FirstAdmins: r.admins, Lock: r.lock, Log: log,
		StepTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	r.moveRunner.Register(fp.Workflow())
	if err := r.authSvc.InstallBridge(auth.BridgeDeps{Accounts: accts, FirstPassword: fp, SignInOrigin: "https://" + r.sites.Table.Home.Host,
		NewCorrelationID: rand.Text, Now: time.Now, Rand: rand.Reader, Log: log}); err != nil {
		t.Fatal(err)
	}
}

// seed writes the one pre-update operator, Bryce, with a passkey row and a
// session row, and converges out of first run. A door account takes
// "bryce" before the move (tcFixture), so Bryce maps to bryce-2.
func (r *moveRig) seed(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	for i, o := range []struct{ name, want string }{
		{"Bryce", "bryce-2"},
	} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h := make([]byte, 16)
		if _, err := rand.Read(h); err != nil {
			t.Fatal(err)
		}
		at := base.Add(time.Duration(i) * time.Minute)
		if err := r.store.CreateUser(ctx, &auth.User{ID: h, Name: o.name, DisplayName: "Old " + o.name, CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if err := r.store.CreateCredential(ctx, &auth.Credential{ID: append([]byte("pk-"), h...), UserID: h, PublicKey: passkeytest.COSE(key),
			AttestationType: "none", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if err := r.store.CreateSession(ctx, &auth.Session{Token: fmt.Sprintf("old-session-%x", h), UserID: h, CreatedAt: at,
			ExpiresAt: at.Add(24 * time.Hour), LastActiveAt: at}); err != nil {
			t.Fatal(err)
		}
		r.ops = append(r.ops, oldOp{handle: h, name: o.name, want: o.want, key: key})
	}
	r.converge(t)
}

// status checks first run is closed and first_admin names the moved
// operator, or nobody before the move (geekdojo/geekdojo-brain#1167).
func (r *moveRig) status(t *testing.T, stage string, moved bool) {
	t.Helper()
	g, _ := r.next(t)
	st := g.send(http.MethodGet, "https://"+ConsoleHost+"/api/auth/status", nil, nil)
	if !strings.Contains(string(st.body), `"firstRun":false`) {
		t.Errorf("%s: status %s, want not first run", stage, st.body)
	}
	want := []string(nil)
	if moved {
		want = []string{auth.MovedAccountID(r.ops[0].handle)}
	}
	if c := r.claims(t); !slices.Equal(c, want) {
		t.Errorf("%s: first_admin rows %v, want %v", stage, c, want)
	}
}

// dump is the old tables, ordered, as text.
func (r *moveRig) dump(t *testing.T) map[string]string {
	t.Helper()
	db := r.db(t)
	defer func() { _ = db.Close() }()
	out := map[string]string{}
	for _, table := range []string{"users", "credentials", "sessions"} {
		rows, err := db.QueryContext(t.Context(), "SELECT * FROM "+table+" ORDER BY 1")
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		var b strings.Builder
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%#v\n", vals)
		}
		_ = rows.Close()
		out[table] = b.String()
	}
	return out
}

// runMove submits the system move as the scheduler does and returns its
// job and step outcomes.
func (r *moveRig) runMove(t *testing.T) (*jobs.Job, map[string]json.RawMessage) {
	t.Helper()
	j, err := r.moveRunner.SubmitRawSpec(t.Context(), move.Kind, json.RawMessage(`{}`), "scheduler")
	if err != nil {
		t.Fatal(err)
	}
	r.moveRunner.Wait()
	return r.moveJob(t, j.ID)
}

func (r *moveRig) moveJob(t *testing.T, id string) (*jobs.Job, map[string]json.RawMessage) {
	t.Helper()
	job, err := r.ledger.GetJob(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := r.ledger.ListSteps(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]json.RawMessage{}
	for _, s := range steps {
		out[s.Name] = s.Result
	}
	return job, out
}

func outcome(raw json.RawMessage) string {
	var o struct {
		Outcome string `json:"outcome"`
	}
	_ = json.Unmarshal(raw, &o)
	return o.Outcome
}

// realm is every person's username and createdTimestamp by id.
func (r *moveRig) realm(t *testing.T) (map[string]string, map[string]int64) {
	t.Helper()
	people, err := r.users.People(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	names, created := map[string]string{}, map[string]int64{}
	for _, p := range people {
		names[p.ID], created[p.ID] = p.Username, p.Created
	}
	return names, created
}

// rep is the account's representation.
func (r *moveRig) rep(t *testing.T, id string) map[string]any {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/"+id, nil)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (r *moveRig) realmRoles(t *testing.T, id string) []string {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/"+id+"/role-mappings/realm", nil)
	var roles []struct{ Name string }
	_ = json.Unmarshal(out, &roles)
	var names []string
	for _, x := range roles {
		names = append(names, x.Name)
	}
	return names
}

func (r *moveRig) credTypes(t *testing.T, id string) []string {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/"+id+"/credentials", nil)
	var creds []struct{ Type string }
	_ = json.Unmarshal(out, &creds)
	var types []string
	for _, c := range creds {
		types = append(types, c.Type)
	}
	return types
}

func (r *moveRig) consoleRoles(t *testing.T, id string) []string {
	t.Helper()
	roles, err := r.users.ConsoleRoles(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return roles
}

func (r *moveRig) designation(t *testing.T, id string) (accounts.Designation, bool) {
	t.Helper()
	x, ok, err := r.designations.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return x, ok
}

// assertMoved checks the moved operator as the move leaves it: the
// cluster's first account, console admin and app admin from import, no
// designation, its given fact set (TC-1167-22).
func (r *moveRig) assertMoved(t *testing.T, o oldOp) {
	t.Helper()
	id := auth.MovedAccountID(o.handle)
	rep := r.rep(t, id)
	attrs, _ := rep["attributes"].(map[string]any)
	app, _ := attrs[accounts.AttrAppRole].([]any)
	actions, _ := rep["requiredActions"].([]any)
	if rep["username"] != o.want || rep["enabled"] != true || len(app) != 1 || app[0] != "admin" {
		t.Errorf("%s: username %v enabled %v app %v", o.name, rep["username"], rep["enabled"], app)
	}
	if !slices.Contains(actions, any(flows.ActionRecoveryCodes)) {
		t.Errorf("%s: required actions %v", o.name, actions)
	}
	if e, ok := rep["email"]; ok && e != "" {
		t.Errorf("%s: email %v, want none", o.name, e)
	}
	if !slices.Contains(r.realmRoles(t, id), "offline_access") {
		t.Errorf("%s: realm roles %v, want offline_access", o.name, r.realmRoles(t, id))
	}
	if c := r.credTypes(t, id); len(c) != 0 {
		t.Errorf("%s: credentials %v, want none", o.name, c)
	}
	if c := r.consoleRoles(t, id); !slices.Contains(c, string(authz.Admin)) {
		t.Errorf("%s: console roles %v, want admin", o.name, c)
	}
	if x, ok := r.designation(t, id); ok {
		t.Errorf("%s: designation %+v, want none", o.name, x)
	}
	if row, ok, err := r.admins.FirstAdmin(t.Context()); err != nil || !ok || row.Sub != id || !row.Given {
		t.Errorf("%s: first account %+v %v %v, want it, given", o.name, row, ok, err)
	}
}

// authenticator is o's old soft passkey, as the fixture registered it.
func (o oldOp) authenticator() *passkeytest.Authenticator {
	return &passkeytest.Authenticator{Key: o.key, CredentialID: append([]byte("pk-"), o.handle...), UserHandle: o.handle}
}

// consoleURL is path on the console.
func consoleURL(path string) string { return "https://" + ConsoleHost + path }

// postJSON posts body as JSON to the console's path from g, its cookies
// included.
func postJSON(t *testing.T, g *goClient, path string, body []byte) doorAnswer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, consoleURL(path), strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.c.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return doorAnswer{status: resp.StatusCode, header: resp.Header, body: raw, at: req.URL}
}

// codeIn is a coded body's code.
func codeIn(a doorAnswer) string {
	var b struct{ Code string }
	_ = json.Unmarshal(a.body, &b)
	return b.Code
}

// ceremony runs the bridge's ceremony from g with o's old passkey and
// returns finish's answer.
func (r *moveRig) ceremony(t *testing.T, g *goClient, o oldOp) doorAnswer {
	t.Helper()
	begin := postJSON(t, g, "/api/auth/bridge/begin", nil)
	if begin.status != http.StatusOK {
		t.Fatalf("%s: begin %d %s", o.want, begin.status, begin.body)
	}
	ch, err := passkeytest.ChallengeOf(begin.body)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := o.authenticator().Assert(passkeytest.Request{Challenge: ch, RPID: ConsoleHost, Origin: "https://" + ConsoleHost})
	if err != nil {
		t.Fatal(err)
	}
	return postJSON(t, g, "/api/auth/bridge/finish", assertion)
}

// hasConsoleSession reports whether g holds a console session cookie.
func hasConsoleSession(g *goClient) bool {
	u, _ := url.Parse(consoleURL("/"))
	for _, c := range g.jar.Cookies(u) {
		if c.Name == auth.SessionCookieName {
			return true
		}
	}
	return false
}

// bridge sets o's first password and email through the bridge
// (TC-1005-29, TC-1005-30; TC-1167-33): the grant is single-use, acts only
// for its own account and opens no session; the account reads back its
// email, confirmed because it is the first account, and a password that is
// not temporary; the job's spec holds only
// the account id; a second ceremony is refused has_password.
func (r *moveRig) bridge(t *testing.T, o oldOp, email string) secret.Value {
	t.Helper()
	id := auth.MovedAccountID(o.handle)
	pw, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	r.top.Cleanup(pw.Destroy)
	r.passwords[id] = pw
	g, _ := r.next(t)
	sessions := r.countRows(t, "console_sessions")
	if fin := r.ceremony(t, g, o); fin.status != http.StatusOK {
		t.Fatalf("%s: finish %d %s", o.want, fin.status, fin.body)
	}
	var grant struct {
		Name         string `json:"name"`
		PreviousName string `json:"previousName"`
	}
	st := g.send(http.MethodGet, consoleURL("/api/auth/bridge"), nil, nil)
	if err := json.Unmarshal(st.body, &grant); err != nil || grant.Name != o.want || (o.name != o.want && grant.PreviousName != o.name) {
		t.Errorf("%s: the grant reads %s", o.want, st.body)
	}
	body, _ := json.Marshal(map[string]string{"password": string(pw.Reveal()), "email": email})
	if a := postJSON(t, g, "/api/auth/bridge/password", body); a.status != http.StatusOK {
		t.Fatalf("%s: password %d %s", o.want, a.status, a.body)
	}
	if a := postJSON(t, g, "/api/auth/bridge/password", body); a.status != http.StatusConflict || codeIn(a) != auth.BridgeCodeGrantUsed {
		t.Errorf("%s: the grant's second use: %d %s", o.want, a.status, a.body)
	}
	if hasConsoleSession(g) || r.countRows(t, "console_sessions") != sessions {
		t.Errorf("%s: the bridge opened a console session", o.want)
	}
	js, err := r.ledger.ListJobsByKind(t.Context(), accounts.FirstPasswordKind, 1000)
	if err != nil {
		t.Fatal(err)
	}
	mine := 0
	for _, j := range js {
		if strings.Contains(string(j.Spec), id) {
			mine++
			if string(j.Spec) != `{"accountId":"`+id+`"}` || j.CreatedBy != id || j.Status != jobs.StatusSucceeded {
				t.Errorf("%s: the job %s by %q, %s", o.want, j.Spec, j.CreatedBy, j.Status)
			}
		} else if j.CreatedBy == id {
			t.Errorf("%s: a job for another account: %s", o.want, j.Spec)
		}
	}
	if mine != 1 {
		t.Errorf("%s: %d first-password jobs, want 1", o.want, mine)
	}
	rep := r.rep(t, id)
	attrs, _ := rep["attributes"].(map[string]any)
	actions, _ := rep["requiredActions"].([]any)
	confirmed, _ := attrs[flows.AttrConfirmedEmail].([]any)
	if rep["email"] != strings.ToLower(email) || len(confirmed) != 1 || confirmed[0] != strings.ToLower(email) ||
		slices.Contains(actions, any("UPDATE_PASSWORD")) {
		t.Errorf("%s: email %v, confirmed %v, required actions %v", o.want, rep["email"], attrs[flows.AttrConfirmedEmail], actions)
	}
	if !slices.Contains(r.credTypes(t, id), "password") {
		t.Errorf("%s: credentials %v, want a password", o.want, r.credTypes(t, id))
	}
	g2, _ := r.next(t)
	if again := r.ceremony(t, g2, o); again.status != http.StatusConflict || codeIn(again) != auth.BridgeCodeHasPassword {
		t.Errorf("%s: a second bridge: %d %s", o.want, again.status, again.body)
	}
	return pw
}

// countRows counts table's rows in rasputin.db.
func (r *moveRig) countRows(t *testing.T, table string) int {
	t.Helper()
	db := r.db(t)
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// oldMe is /api/auth/me for o's pre-update session cookie alone.
func (r *moveRig) oldMe(t *testing.T, o oldOp) (int, map[string]any) {
	t.Helper()
	g, _ := r.next(t)
	a := g.send(http.MethodGet, consoleURL("/api/auth/me"), nil, http.Header{"Cookie": {"rasputin-session=" + fmt.Sprintf("old-session-%x", o.handle)}})
	var m map[string]any
	_ = json.Unmarshal(a.body, &m)
	return a.status, m
}

// dumpKept is the old tables without the rows of handle.
func (r *moveRig) dumpKept(t *testing.T, handle []byte) map[string]string {
	t.Helper()
	db := r.db(t)
	defer func() { _ = db.Close() }()
	out := map[string]string{}
	for table, col := range map[string]string{"users": "id", "credentials": "user_id", "sessions": "user_id"} {
		rows, err := db.QueryContext(t.Context(), "SELECT * FROM "+table+" WHERE "+col+" <> ? ORDER BY 1", handle)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		var b strings.Builder
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%#v\n", vals)
		}
		_ = rows.Close()
		out[table] = b.String()
	}
	return out
}

// drive answers the sign-in's pages until the console: the profile page
// (the email the person sets first), the recovery codes (atCodes runs on
// the page, before they are saved) and the authenticator app.
func (r *moveRig) drive(t *testing.T, p person, a doorAnswer, atCodes func(doorAnswer)) {
	t.Helper()
	for range 6 {
		switch a.pageID() {
		case "login-login-update-profile":
			r.settle(t)
			a = p.g.submit(a, "kc-update-profile-form", map[string]string{"firstName": "Moved", "email": p.email})
		case "login-login-recovery-authn-code-config":
			if atCodes != nil {
				atCodes(a)
			}
			a = r.saveCodes(t, p, a)
		case "login-login-config-totp":
			a, _ = r.enrolTOTP(t, p.g, a)
		case consoleLoginPage:
			r.atConsole(t, p, a)
			return
		default:
			t.Fatalf("%s: the sign-in reached %q (%d) %q", p.name, a.pageID(), a.status, errorText(a))
		}
	}
	t.Fatalf("%s: the sign-in did not reach the console", p.name)
}

// complete sets the moved operator's first password and email through the
// bridge, then signs in with the password and saves recovery codes, adding
// no second step, and returns the client that reached the console
// (TC-1167-22).
func (r *moveRig) complete(t *testing.T, o oldOp) (string, *goClient) {
	t.Helper()
	id := auth.MovedAccountID(o.handle)
	email := o.want + "@move.invalid"
	pw := r.bridge(t, o, email)
	g, _ := r.next(t)
	p := person{name: o.want, email: email, pw: pw, g: g}
	r.drive(t, p, g.signIn(consoleSignin(), o.want, pw), func(a doorAnswer) {
		fields, _ := g.form(a, "kc-recovery-codes-settings-form")
		r.codes[id] = strings.Split(fields.Get("generatedRecoveryAuthnCodes"), ",")
	})
	r.runner.Wait()
	return id, g
}

// ---- the test ----------------------------------------------------------------

func TestMove_AgainstPinnedKeycloak(t *testing.T) {
	p := NewPackage(func() (Config, error) {
		c, err := ConfigFromEnv()
		c.DoorMode = true
		return c, err
	})
	if !p.RequireTheme(t) {
		return
	}
	env := p.Env(t)
	if env == nil {
		return
	}
	t.Cleanup(func() {
		if err := env.Close(context.Background()); err != nil {
			t.Errorf("identitytest: teardown proof failed: %v", err)
		}
	})
	importBaseline(t, env)
	r := newMoveRig(t, env)

	t.Run("TC-1004-22 K-PARTIALIMPORT at the pinned Keycloak", func(t *testing.T) { r.tc22(t) })
	var before map[string]string
	t.Run("TC-1004-01 TC-1004-08 the fixture and a door account that took bryce", func(t *testing.T) { before = r.tcFixture(t) })
	t.Run("TC-1004-04 TC-1004-06 TC-1004-08 TC-1167-22 the move, the operator administrator from import", func(t *testing.T) { r.tcMove(t, before) })
	t.Run("TC-1005-32 TC-1167-24 the old session after the move", func(t *testing.T) { r.tc1005_32(t) })
	t.Run("TC-1004-02 a re-run creates no second account", func(t *testing.T) { r.tc02(t, before) })
	t.Run("TC-1004-02 F-1004-10 a re-run whose mapping changed keeps the held name", func(t *testing.T) { r.tc02Remapped(t) })
	t.Run("TC-1004-04 TC-1004-05 TC-1005-29 TC-1005-30 TC-1167-22 TC-1167-24 the bridge, then a password-only console", func(t *testing.T) {
		r.tc04(t)
	})
	var token string
	t.Run("TC-1004-20 the repair re-run's refusals", func(t *testing.T) { token = r.tc20(t) })
	t.Run("TC-1004-07 TC-1167-15 the repair re-run gives the first account again", func(t *testing.T) { r.tc07(t, token) })
	t.Run("TC-1004-06 C15 deleting the moved person", func(t *testing.T) { r.tc06(t) })
	t.Run("TC-1005-32 the old tables after the bridge", func(t *testing.T) { r.tc1005_32Tables(t) })
}

// TC-1004-22: partialImport with SKIP adds a new user under its own id with
// its attributes, required action and realm role and no credential or
// email; skips a user whose id exists under the same username, leaving it
// unchanged; and answers 409 "Duplicate resource error" for a user whose id
// exists under another username, leaving the realm unchanged (measured at
// 26.8.2, F-1004-10).
func (r *moveRig) tc22(t *testing.T) {
	api := r.admin(t)
	id := auth.MovedAccountID([]byte("k-partialimport-probe"))
	user := map[string]any{"id": id, "username": "kpi-probe", "enabled": true, "firstName": "Probe",
		"attributes": map[string][]string{accounts.AttrAppRole: {"user"}}, "requiredActions": []string{flows.ActionRecoveryCodes},
		"realmRoles": []string{"offline_access"}}
	var res struct{ Added, Skipped, Overwritten int }
	_, out := api.must(http.StatusOK, http.MethodPost, "/partialImport", map[string]any{"ifResourceExists": "SKIP", "users": []any{user}})
	if err := json.Unmarshal(out, &res); err != nil || res.Added != 1 || res.Skipped != 0 {
		t.Fatalf("the first import: %+v %v (%s)", res, err, out)
	}
	rep := r.rep(t, id)
	attrs, _ := rep["attributes"].(map[string]any)
	if rep["username"] != "kpi-probe" || rep["enabled"] != true || fmt.Sprint(attrs[accounts.AttrAppRole]) != "[user]" ||
		fmt.Sprint(rep["requiredActions"]) != "["+flows.ActionRecoveryCodes+"]" {
		t.Errorf("ADDED: %v", rep)
	}
	if e, ok := rep["email"]; ok && e != "" {
		t.Errorf("ADDED with email %v", e)
	}
	if !slices.Contains(r.realmRoles(t, id), "offline_access") || len(r.credTypes(t, id)) != 0 {
		t.Errorf("ADDED: realm roles %v, credentials %v", r.realmRoles(t, id), r.credTypes(t, id))
	}
	unchanged := func(stage string) {
		t.Helper()
		if again := r.rep(t, id); again["firstName"] != "Probe" || again["username"] != "kpi-probe" || again["createdTimestamp"] != rep["createdTimestamp"] {
			t.Errorf("%s changed the user: %v", stage, again)
		}
	}
	user["firstName"] = "Changed"
	_, out = api.must(http.StatusOK, http.MethodPost, "/partialImport", map[string]any{"ifResourceExists": "SKIP", "users": []any{user}})
	res = struct{ Added, Skipped, Overwritten int }{}
	if err := json.Unmarshal(out, &res); err != nil || res.Skipped != 1 || res.Added != 0 {
		t.Errorf("the same id and username again: %+v %v (%s)", res, err, out)
	}
	unchanged("SKIPPED")
	user["username"] = "kpi-changed"
	_, out = api.must(http.StatusConflict, http.MethodPost, "/partialImport", map[string]any{"ifResourceExists": "SKIP", "users": []any{user}})
	if !strings.Contains(string(out), "Duplicate resource error") {
		t.Errorf("the same id under another username: %s, want Duplicate resource error", out)
	}
	unchanged("the 409")
	if _, out := api.must(http.StatusOK, http.MethodGet, "/users?exact=true&username=kpi-changed", nil); strings.TrimSpace(string(out)) != "[]" {
		t.Errorf("the 409 left a user named kpi-changed: %s", out)
	}
	api.must(http.StatusNoContent, http.MethodDelete, "/users/"+id, nil)
}

// tcFixture seeds the old operators, signs a door account up as bryce
// before the move (TC-1004-08), and checks first run is closed with the
// door account claiming nothing (TC-1004-01). It returns the old tables'
// dump taken after the api opened the fixture.
func (r *moveRig) tcFixture(t *testing.T) map[string]string {
	r.seed(t)
	r.status(t, "before the move", false)
	if p, err := r.state.Pending(t.Context()); err != nil || !p {
		t.Fatalf("Pending before the move: %v %v", p, err)
	}
	door := r.newPerson(t, "bryce")
	r.atConsole(t, door, r.register(t, door, r.openForm(t, door), ""))
	r.door = r.idOf(t, "bryce")
	if _, ok := r.designation(t, r.door); ok || len(r.consoleRoles(t, r.door)) != 0 {
		t.Errorf("the door account was designated or given a role")
	}
	r.beforeKept = r.dumpKept(t, r.ops[0].handle)
	return r.dump(t)
}

// tcMove: the move succeeds; the old operator is imported under its moved
// id and mapped name, with no credential and no email, and is the cluster's
// first account, console admin and app admin from import with no
// designation (TC-1004-04 revised by TC-1167-22); the door account is
// untouched and the old Bryce is bryce-2, in the job's result and the rows
// (TC-1004-08); the old tables are byte-equal (TC-1004-06); first run stays
// closed.
func (r *moveRig) tcMove(t *testing.T, before map[string]string) {
	job, res := r.runMove(t)
	if job.Status != jobs.StatusSucceeded {
		t.Fatalf("the move: %s %q", job.Status, job.Error)
	}
	for _, o := range r.ops {
		r.assertMoved(t, o)
	}
	if rep := r.rep(t, r.door); rep["username"] != "bryce" {
		t.Errorf("the door account is %v", rep["username"])
	}
	if _, ok := r.designation(t, r.door); ok || len(r.consoleRoles(t, r.door)) != 0 {
		t.Error("the move designated the door account or gave it a role")
	}
	var result struct {
		Accounts []move.Moved `json:"accounts"`
	}
	if err := json.Unmarshal(res[move.StepImport], &result); err != nil || len(result.Accounts) != len(r.ops) {
		t.Fatalf("the import's result %s (%v)", res[move.StepImport], err)
	}
	rows, err := r.moveStore.Rows(t.Context())
	if err != nil || len(rows) != len(r.ops) {
		t.Fatalf("%d move rows (%v)", len(rows), err)
	}
	for _, o := range r.ops {
		id := auth.MovedAccountID(o.handle)
		if !slices.Contains(result.Accounts, move.Moved{AccountID: id, From: o.name, To: o.want}) {
			t.Errorf("the result lacks %s -> %s", o.name, o.want)
		}
		i := slices.IndexFunc(rows, func(x move.Row) bool { return x.AccountID == id })
		if i < 0 || rows[i].OldName != o.name || rows[i].NewName != o.want || string(rows[i].Handle) != string(o.handle) {
			t.Errorf("the row for %s: %+v", o.name, rows)
		}
	}
	if after := r.dump(t); !mapsEqual(after, before) {
		t.Errorf("the move changed the old tables")
	}
	r.ids, r.created = r.realm(t)
	r.status(t, "after the move", true)
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TC-1004-02: a second system move is not_needed and imports nothing.
// With the rows deleted (a crash before record), the move runs again: the
// same accounts under the same ids and names, createdTimestamp unchanged,
// and the rows written once more. The old tables stay byte-equal.
func (r *moveRig) tc02(t *testing.T, before map[string]string) {
	job, res := r.runMove(t)
	if job.Status != jobs.StatusSucceeded || outcome(res[move.StepCheck]) != "not_needed" || outcome(res[move.StepImport]) != "not_needed" {
		t.Errorf("the second move: %s, check %q import %q", job.Status, outcome(res[move.StepCheck]), outcome(res[move.StepImport]))
	}
	names, created := r.realm(t)
	if !mapsEqual(names, r.ids) || fmt.Sprint(created) != fmt.Sprint(r.created) {
		t.Errorf("a not_needed move changed the realm")
	}
	db := r.db(t)
	if _, err := db.ExecContext(t.Context(), `DELETE FROM identity_move`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	job, _ = r.runMove(t)
	if job.Status != jobs.StatusSucceeded {
		t.Fatalf("the move after a crash before record: %s %q", job.Status, job.Error)
	}
	names, created = r.realm(t)
	if !mapsEqual(names, r.ids) || fmt.Sprint(created) != fmt.Sprint(r.created) {
		t.Errorf("SKIP changed an account: %v (was %v)", names, r.ids)
	}
	if rows, _ := r.moveStore.Rows(t.Context()); len(rows) != len(r.ops) {
		t.Errorf("%d rows after the re-run, want %d", len(rows), len(r.ops))
	}
	if after := r.dump(t); !mapsEqual(after, before) {
		t.Errorf("a re-run changed the old tables")
	}
}

// TC-1004-02, F-1004-10: a crash before record, and then the door account
// that pushed Bryce and bryce to bryce-2 and bryce-3 is deleted, so a fresh
// mapping would give them bryce and bryce-2, which partialImport answers
// 409 for. The re-run succeeds: each moved account keeps the name it
// holds, createdTimestamp unchanged, and the rows record those names.
func (r *moveRig) tc02Remapped(t *testing.T) {
	db := r.db(t)
	if _, err := db.ExecContext(t.Context(), `DELETE FROM identity_move`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	r.admin(t).must(http.StatusNoContent, http.MethodDelete, "/users/"+r.door, nil)
	delete(r.ids, r.door)
	delete(r.created, r.door)
	job, _ := r.runMove(t)
	if job.Status != jobs.StatusSucceeded {
		t.Fatalf("the re-run with a changed mapping: %s %q", job.Status, job.Error)
	}
	names, created := r.realm(t)
	if !mapsEqual(names, r.ids) || fmt.Sprint(created) != fmt.Sprint(r.created) {
		t.Errorf("the re-run changed an account: %v (was %v)", names, r.ids)
	}
	rows, err := r.moveStore.Rows(t.Context())
	if err != nil || len(rows) != len(r.ops) {
		t.Fatalf("%d rows after the re-run (%v), want %d", len(rows), err, len(r.ops))
	}
	for _, o := range r.ops {
		id := auth.MovedAccountID(o.handle)
		if i := slices.IndexFunc(rows, func(x move.Row) bool { return x.AccountID == id }); i < 0 || rows[i].NewName != o.want {
			t.Errorf("the row for %s: %+v, want %s", o.name, rows, o.want)
		}
	}
}

// TC-1004-04 and TC-1004-05 (revised by TC-1167-22 and -24, one
// operator): the first account bridges, sets a password and saves codes,
// adding no second step. Its first /api/auth/me holds admin and GET
// /api/nodes answers 200; no grant job runs for it, no console session is
// ended (no rolechange.ended), and no second sign-in is needed. It is not
// waiting: the waiting count does not count it. Its old session no longer
// resolves (E3). First run stays closed.
func (r *moveRig) tc04(t *testing.T) {
	o := r.ops[0]
	id, g := r.complete(t, o)
	r.settle(t)
	status, m := me(t, g.c)
	if roles, _ := m["roles"].([]any); status != http.StatusOK || !slices.Contains(roles, any(string(authz.Admin))) {
		t.Errorf("/api/auth/me after the first sign-in: %d %v, want admin", status, m)
	}
	if a := g.send(http.MethodGet, consoleURL("/api/nodes"), nil, nil); a.status != http.StatusOK {
		t.Errorf("GET /api/nodes: %d %s", a.status, a.body)
	}
	for _, j := range r.grantJobs(t) {
		if strings.Contains(string(j.Spec), id) {
			t.Errorf("a grant job ran for the first account: %s", j.ID)
		}
	}
	for _, rec := range r.apiRec.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "rolechange.ended" {
			if sub, _ := logkittest.Attr(rec, "sub"); sub == id {
				t.Error("the first account's console session was ended")
			}
		}
	}
	if x, ok := r.designation(t, id); ok {
		t.Errorf("a designation: %+v", x)
	}
	base := 0
	if dp, err := r.users.Read(t.Context(), r.door); err == nil && dp.AppRole == "" {
		base = 1 // the door account, when it holds no app access
	}
	if n, err := r.waiting.Count(t.Context()); err != nil || n != base {
		t.Errorf("the waiting count %d (%v), want %d: the moved operator is not waiting", n, err, base)
	}
	if code, _ := r.oldMe(t, o); code != http.StatusUnauthorized {
		t.Errorf("the old session after the bridge: %d, want 401", code)
	}
	r.status(t, "after the first sign-in", true)
}

// TC-1004-06 (C15): accounts.delete of the moved person removes only its
// credentials and sessions rows; its users row is byte-equal.
func (r *moveRig) tc06(t *testing.T) {
	rv := revokeOn(t, r.consoleRig)
	o := r.ops[0]
	id := auth.MovedAccountID(o.handle)
	before := r.dump(t)
	users, creds, sess := rv.movedRows(t, o.handle)
	if creds != 1 || sess != 1 {
		t.Fatalf("the fixture holds %d credentials and %d sessions for %s", creds, sess, o.name)
	}
	rv.revokeOK(t, id, accounts.Delete, rv.adminID)
	after, creds, sess := rv.movedRows(t, o.handle)
	if creds != 0 || sess != 0 || after != users {
		t.Errorf("after the delete: %d credentials, %d sessions, users row changed %v", creds, sess, after != users)
	}
	now := r.dump(t)
	if now["users"] != before["users"] {
		t.Error("the delete changed the users table")
	}
	r.removedID = id
}

// c9 deletes every person in the realm, service accounts kept, so C9's
// state holds.
func (r *moveRig) c9(t *testing.T) {
	t.Helper()
	people, err := r.users.People(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range people {
		r.admin(t).must(http.StatusNoContent, http.MethodDelete, "/users/"+p.ID, nil)
	}
}

// TC-1004-20: in C9's state, a stale token is refused before any job row
// exists, and with a person in the realm a repair submission is refused
// the same way. It returns the current token.
func (r *moveRig) tc20(t *testing.T) string {
	r.c9(t)
	st, err := r.state.Repair(t.Context())
	if err != nil || !st.Holds || st.Accounts != len(r.ops) {
		t.Fatalf("C9: %+v %v, want holding with %d", st, err, len(r.ops))
	}
	count := func() int {
		js, err := r.ledger.ListJobsByKind(t.Context(), move.Kind, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return len(js)
	}
	n := count()
	repair := breakglass.Session{}.Submitter()
	_, err = r.moveRunner.SubmitFor(t.Context(), repair, move.Kind, move.Spec{Repair: true, StateToken: "stale"}, nil)
	var kr *authz.KindRefusal
	if !errors.As(err, &kr) || kr.Code != authz.CodeStateChanged {
		t.Errorf("a stale token: %v, want state_changed", err)
	}
	loc, _ := r.admin(t).must(http.StatusCreated, http.MethodPost, "/users", map[string]any{"username": "c9-person", "enabled": true})
	_, err = r.moveRunner.SubmitFor(t.Context(), repair, move.Kind, move.Spec{Repair: true, StateToken: st.Token}, nil)
	if !errors.As(err, &kr) || kr.Code != authz.CodeMoveState {
		t.Errorf("a person in the realm: %v, want move_state", err)
	}
	r.admin(t).must(http.StatusNoContent, http.MethodDelete, loc, nil)
	if got := count(); got != n {
		t.Errorf("the refusals left %d move jobs, want %d", got, n)
	}
	return st.Token
}

// TC-1004-07 (revised by TC-1167-15, one operator): a repair session's
// re-run in C9's state with the current token succeeds: the operator is
// back under the same id and mapped name with no credential, and, imported
// afresh, is given administrator again. First run stays closed.
func (r *moveRig) tc07(t *testing.T, token string) {
	j, err := r.moveRunner.SubmitFor(t.Context(), breakglass.Session{}.Submitter(), move.Kind, move.Spec{Repair: true, StateToken: token}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.moveRunner.Wait()
	job, _ := r.moveJob(t, j.ID)
	if job.Status != jobs.StatusSucceeded || job.CreatedBy != "break-glass" {
		t.Fatalf("the repair re-run: %s %q by %q", job.Status, job.Error, job.CreatedBy)
	}
	names, _ := r.realm(t)
	want := map[string]string{}
	for _, o := range r.ops {
		want[auth.MovedAccountID(o.handle)] = o.want
	}
	if !mapsEqual(names, want) {
		t.Errorf("the realm after the re-run %v, want %v", names, want)
	}
	for _, o := range r.ops {
		r.assertMoved(t, o)
	}
	r.status(t, "after the repair re-run", true)
}

// TC-1005-32 (issue TC-05; revised by TC-1167-24): after the move and
// before its bridge, the first account's old session is an administrator
// session of its moved account that needs a password.
func (r *moveRig) tc1005_32(t *testing.T) {
	o := r.ops[0]
	code, m := r.oldMe(t, o)
	if code != http.StatusOK || m["sub"] != auth.MovedAccountID(o.handle) || m["name"] != o.want ||
		fmt.Sprint(m["roles"]) != "[admin]" || fmt.Sprint(m["preUpdate"]) != "map[needsPassword:true]" {
		t.Errorf("%s's old session after the move: %d %v", o.want, code, m)
	}
}

// tc1005_32Tables: the old tables are byte-equal to the fixture's except
// for the removed person's credentials and sessions rows (C15): the
// bridge wrote none of them.
func (r *moveRig) tc1005_32Tables(t *testing.T) {
	if got := r.dumpKept(t, r.ops[0].handle); !mapsEqual(got, r.beforeKept) {
		t.Errorf("the old tables changed beyond C15's rows")
	}
	db := r.db(t)
	defer func() { _ = db.Close() }()
	for _, table := range []string{"credentials", "sessions"} {
		var n int
		if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM "+table+" WHERE user_id = ?", r.ops[0].handle).Scan(&n); err != nil || n != 0 {
			t.Errorf("the removed person's %s: %d (%v)", table, n, err)
		}
	}
}
