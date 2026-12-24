package identitytest

// First run, open sign-up and the first administrator against the real
// identity service (geekdojo/geekdojo-brain#990, Identity 4.8; TC-990-01,
// -03, -04, -05, -11, -13, -19, -20, -24 and -29): the console rig's home
// door and console sign-in, with the claim's real collaborators (the auth
// store's first-run predicate, accounts.FirstAccount, accounts.Observer and
// accounts.grant_designated_role on the real job runner) and registration's
// real waiting count, in-use email check and removed-name list. CI connects
// from loopback, so the network facts are injected at the policy's Network
// interface: loopback 127.0.0.0/24 is the home network, unless a case names
// the peer as a node or tailnet address. The real NetworkSource is the unit
// tests' and the bench's (TC-990-15, TC-990-30).
//
// It starts an Env of its own, closed with proof in its cleanup. It skips
// without RASPUTIN_IDENTITY_HOME or RASPUTIN_IDENTITY_THEME and fails instead
// under RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"context"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/sessions"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The sentences a sign-up meets.
const (
	firstRunSourceSentence = "Create your account from a device on your home network."
	firstRunFullSentence   = "Too many people are waiting for access. Ask an administrator."
	firstRunEmailSentence  = "Use a different email, or ask an administrator."
)

// switchNetwork is registration's network facts, replaceable per case.
type switchNetwork struct {
	mu sync.Mutex
	f  policy.NetworkFacts
}

func (n *switchNetwork) set(f policy.NetworkFacts) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.f = f
}

func (n *switchNetwork) Facts(context.Context) (policy.NetworkFacts, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.f, nil
}

// homeFacts is loopback as the home network, with the door rig's tailnet.
func homeFacts() policy.NetworkFacts {
	return policy.NetworkFacts{HomeSubnets: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/24")}, Tailnet: []netip.Prefix{doorTailnet}}
}

// firstRunRig is the console rig with the claim and registration wired as
// main wires them.
type firstRunRig struct {
	*consoleRig
	store   *auth.Store
	users   *accounts.Users
	waiting *accounts.Waiting
	removed *removednames.Store
	runner  *jobs.Runner
	ledger  *jobs.Store
	net     *switchNetwork
	otp     *totpCodes
	ip      atomic.Uint32
	rec     *logkittest.Recorder
	// give is the first account's give and lock the one accounts lock the
	// rig's grants hold, which the move's import shares, as main wires them
	// (geekdojo/geekdojo-brain#1167).
	give *accounts.FirstAdmin
	lock *sync.Mutex
	// top is the test the rig was built in. A person outlives the subtest
	// that made them (TC-990-01's A and B sign in again in TC-990-03 and
	// TC-990-05), so their passwords are destroyed when it ends.
	top *testing.T
}

func newFirstRunRig(t *testing.T, env *Env) *firstRunRig {
	t.Helper()
	r := &firstRunRig{consoleRig: newConsoleRig(t, env), net: &switchNetwork{f: homeFacts()}, otp: &totpCodes{used: map[string]bool{}}, top: t}
	r.ip.Store(1)
	ctx := t.Context()
	var err error
	if r.store, err = auth.OpenStore(ctx, r.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.store.Close() })
	log, rec := logkittest.New()
	r.rec = rec
	if r.removed, err = removednames.OpenStore(ctx, r.dbPath, testMAC(t), log); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.removed.Close() })
	if r.users, err = accounts.NewUsers(accounts.UsersDeps{Admin: r.session, Realm: baselineRealm, ConsoleClient: baselineConsole}); err != nil {
		t.Fatal(err)
	}
	ra, err := accounts.NewRoleAccounts(r.users)
	if err != nil {
		t.Fatal(err)
	}
	first, err := accounts.NewFirstAccount(r.users)
	if err != nil {
		t.Fatal(err)
	}
	if r.waiting, err = accounts.NewWaiting(r.users, r.designations); err != nil {
		t.Fatal(err)
	}
	lock := &sync.Mutex{}
	ender := sessions.Ender{Admin: r.session}
	access, err := accounts.NewAccess(accounts.AccessDeps{Users: r.users, Sessions: ender, Facts: r.removed.Facts(), Lock: lock})
	if err != nil {
		t.Fatal(err)
	}
	granter, err := accounts.NewGranter(accounts.GranterDeps{Designations: r.designations, Facts: ra, Roles: r.users, Users: r.users,
		Access: access, Lock: lock, Log: log, StepTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// The first account's give, as main wires it (geekdojo/geekdojo-brain#1167).
	give, err := accounts.NewFirstAdmin(accounts.FirstAdminDeps{Roles: r.users, Users: r.users, Access: access, Facts: r.admins, Lock: lock})
	if err != nil {
		t.Fatal(err)
	}
	r.mfa.setGive(give)
	r.give, r.lock = give, lock
	if r.ledger, err = jobs.OpenStore(ctx, r.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.ledger.Close() })
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	r.runner = jobs.NewRunner(r.ledger, nc)
	r.runner.Register(granter.Workflow())
	observer, err := accounts.NewObserver(accounts.ObserverDeps{Designations: r.designations, Facts: ra, Runner: r.runner, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.claim.set(r.store.FirstRun, first, observer)
	r.reg.mu.Lock()
	r.reg.network, r.reg.waiting, r.reg.emails, r.reg.removed = r.net, r.waiting, r.users, r.removed
	r.reg.mu.Unlock()
	r.converge(t)
	return r
}

// converge runs converge on the rig's inputs, first run included.
func (r *firstRunRig) converge(t *testing.T) {
	t.Helper()
	if _, err := r.conv.Run(t.Context()); err != nil {
		t.Fatalf("converge: %v%s", err, r.convergeFailure())
	}
	r.settle(t)
}

// next is a Go client from a fresh loopback address on the home network
// (127.0.0.2 to 127.0.0.63, below the door rig's tailnet range).
func (r *firstRunRig) next(t *testing.T) (*goClient, string) {
	t.Helper()
	n := r.ip.Add(1)
	if n > 63 {
		t.Fatal("the rig ran out of home-network loopback addresses")
	}
	ip := "127.0.0." + strconv.Itoa(int(n))
	return r.client(t, ip), ip
}

// signupURL is the console's CREATE ACCOUNT link.
func signupURL() string { return "https://" + ConsoleHost + "/api/auth/signup" }

// person is a sign-up's account.
type person struct {
	name, email string
	pw          secret.Value
	g           *goClient
}

func (r *firstRunRig) newPerson(t *testing.T, name string) person {
	t.Helper()
	pw, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	r.top.Cleanup(pw.Destroy)
	g, _ := r.next(t)
	return person{name: name, email: name + "@firstrun.invalid", pw: pw, g: g}
}

// openForm starts the sign-up and returns the registration page.
func (r *firstRunRig) openForm(t *testing.T, p person) doorAnswer {
	t.Helper()
	a := p.g.follow(signupURL())
	if a.pageID() != "login-register" {
		t.Fatalf("%s: the sign-up opened %q (%d) %q", p.name, a.pageID(), a.status, a.sentence())
	}
	return a
}

// register posts the registration form for p, with its own email unless
// email is set, and returns the answer, followed.
func (r *firstRunRig) register(t *testing.T, p person, form doorAnswer, email string) doorAnswer {
	t.Helper()
	if email == "" {
		email = p.email
	}
	r.settle(t)
	return p.g.submit(form, "kc-register-form", map[string]string{
		"username": p.name, "email": email, "firstName": "First", "lastName": "Run",
		"password": string(p.pw.Reveal()), "password-confirm": string(p.pw.Reveal()),
	})
}

// saveCodes answers the recovery-codes page.
func (r *firstRunRig) saveCodes(t *testing.T, p person, a doorAnswer) doorAnswer {
	t.Helper()
	if a.pageID() != "login-login-recovery-authn-code-config" {
		t.Fatalf("%s: want the recovery-codes page, got %q (%d) %q", p.name, a.pageID(), a.status, errorText(a))
	}
	r.settle(t)
	return p.g.submit(a, "kc-recovery-codes-settings-form", nil)
}

// atConsole asserts the answer is the console's launcher after a callback
// that minted a session.
func (r *firstRunRig) atConsole(t *testing.T, p person, a doorAnswer) {
	t.Helper()
	if a.pageID() != consoleLoginPage {
		t.Fatalf("%s: ended on %q (%d) %q, want the console after the callback", p.name, a.pageID(), a.status, errorText(a))
	}
	r.settle(t)
}

// me is p's /api/auth/me.
func (r *firstRunRig) me(t *testing.T, p person) map[string]any {
	t.Helper()
	a := p.g.send(http.MethodGet, "https://"+ConsoleHost+"/api/auth/me", nil, nil)
	if a.status != http.StatusOK {
		t.Fatalf("%s: /api/auth/me answered %d", p.name, a.status)
	}
	var m map[string]any
	if err := json.Unmarshal(a.body, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// idOf is the account id of the sign-in name.
func (r *firstRunRig) idOf(t *testing.T, name string) string {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(name), nil)
	var users []map[string]any
	if err := json.Unmarshal(out, &users); err != nil || len(users) != 1 {
		t.Fatalf("%s: %d accounts (%v)", name, len(users), err)
	}
	return users[0]["id"].(string)
}

// exists reports whether an account has the sign-in name.
func (r *firstRunRig) exists(t *testing.T, name string) bool {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(name), nil)
	var users []map[string]any
	_ = json.Unmarshal(out, &users)
	return len(users) > 0
}

// claims are the first_admin rows' subjects.
func (r *firstRunRig) claims(t *testing.T) []string {
	t.Helper()
	db := r.db(t)
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(t.Context(), `SELECT sub FROM first_admin`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func (r *firstRunRig) designated(t *testing.T) []accounts.Designation {
	t.Helper()
	ds, err := r.designations.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// recoveryDefault is the realm's recovery-codes defaultAction.
func (r *firstRunRig) recoveryDefault(t *testing.T) bool {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/authentication/required-actions/"+flows.ActionRecoveryCodes, nil)
	var a struct {
		DefaultAction bool `json:"defaultAction"`
	}
	if err := json.Unmarshal(out, &a); err != nil {
		t.Fatal(err)
	}
	return a.DefaultAction
}

// ---- the test ----------------------------------------------------------------

func TestFirstRun_AgainstPinnedKeycloak(t *testing.T) {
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
	r := newFirstRunRig(t, env)

	var a, b, c person
	t.Run("TC-990-29 a sign-up from a node or tailnet address is refused at the door", func(t *testing.T) { r.tc29(t) })
	t.Run("TC-990-04 TS-31 a pre-update operator: not first run, and a sign-up claims nothing", func(t *testing.T) { r.tc04(t) })
	t.Run("TC-990-01 TC-1167-20 TC-1023-23 IA-F1 TS-19 the account created first is the one administrator, resuming at its recovery codes", func(t *testing.T) { a, b, c = r.tc01(t) })
	t.Run("TC-990-05 IA-F5 a role-less account holds self only; app and mesh sign-ins refused", func(t *testing.T) { r.tc05(t, b) })
	t.Run("TC-990-03 TC-1167-18 the first account is administrator from creation, with no second step", func(t *testing.T) { r.tc03(t, a) })
	t.Run("TC-1167-21 F-1167-01 a demotion of the first account is not undone at its next sign-in", func(t *testing.T) { r.tc1167_21(t, a) })
	t.Run("TC-990-24 TC-1167-20 TC-1023-23 the recovery codes are a default action during first run only; a later sign-up holds no role; a pending one survives", func(t *testing.T) { r.tc24(t, c) })
	t.Run("TC-990-11 T250 T251 T252", func(t *testing.T) { r.tc11(t, a) })
	t.Run("TC-990-19 F-991-12 a removed and an in-use email get the same answer", func(t *testing.T) { r.tc19(t, a) })
	t.Run("TC-990-20 #1145 a listed password is refused at sign-up", func(t *testing.T) { r.tc20(t) })
	t.Run("TC-990-13 the 21st waiting account is refused", func(t *testing.T) { r.tc13(t) })
}

// TC-990-29: with the client's loopback peer named as a node address, then
// as a tailnet address, the sign-up is the door's 403 with the sentence and
// the back link, and the identity service serves no registration page.
func (r *firstRunRig) tc29(t *testing.T) {
	defer r.net.set(homeFacts())
	for what, facts := range map[string]func(peer netip.Addr) policy.NetworkFacts{
		"a node address": func(peer netip.Addr) policy.NetworkFacts {
			f := homeFacts()
			f.Nodes = []netip.Addr{peer}
			return f
		},
		"a tailnet address": func(peer netip.Addr) policy.NetworkFacts {
			f := homeFacts()
			f.Tailnet = append(f.Tailnet, netip.PrefixFrom(peer, 32))
			return f
		},
	} {
		g, ip := r.next(t)
		r.net.set(facts(netip.MustParseAddr(ip)))
		got := g.follow(signupURL())
		if got.status != http.StatusForbidden || !shows(got, firstRunSourceSentence) || got.pageID() == "login-register" {
			t.Errorf("%s: %d page %q, want the door's 403 with %q", what, got.status, got.pageID(), firstRunSourceSentence)
		}
		if !strings.Contains(string(got.body), "https://"+ConsoleHost+"/login") {
			t.Errorf("%s: the refusal has no link back to the sign-in", what)
		}
	}
}

// TC-990-04: with a pre-update users row and no claim, status says not
// first run, and an ordinary sign-up and its callback write no claim and
// no designation. The row and the account are removed after, so the cases
// below start in first run.
func (r *firstRunRig) tc04(t *testing.T) {
	if err := r.store.CreateUser(t.Context(), &auth.User{ID: []byte("0123456789abcdef"), Name: "op", DisplayName: "Op", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	r.converge(t)
	g, _ := r.next(t)
	st := g.send(http.MethodGet, "https://"+ConsoleHost+"/api/auth/status", nil, nil)
	if !strings.Contains(string(st.body), `"firstRun":false`) {
		t.Errorf("status with a pre-update operator: %s", st.body)
	}
	pp := r.newPerson(t, "tc990-04")
	got := r.register(t, pp, r.openForm(t, pp), "")
	r.atConsole(t, pp, got) // no recovery-codes page outside first run
	if c := r.claims(t); len(c) != 0 {
		t.Errorf("a sign-up with a pre-update operator claimed %v", c)
	}
	if d := r.designated(t); len(d) != 0 {
		t.Errorf("a sign-up with a pre-update operator designated %v", d)
	}
	db := r.db(t)
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(t.Context(), `DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	r.admin(t).must(http.StatusNoContent, http.MethodDelete, "/users/"+r.idOf(t, pp.name), nil)
	r.converge(t)
	if first, err := r.store.FirstRun(t.Context()); err != nil || !first {
		t.Fatalf("first run after the cleanup: %v %v", first, err)
	}
}

// TC-990-01 (revised by TC-1167-20): A registers first and stops at "Save
// your recovery codes"; B registers and saves its codes, so B's callback
// runs first; then A finishes. One first_admin row names A, given once A's
// callback completes; no designation is written; B's session holds no role
// and A's holds the administrator's capabilities.
//
// TC-1023-23 (a): A leaves at the recovery-codes page, while status still
// reads first run, and finishes from a new client with a fresh sign-in,
// which resumes at the same page. C registers after A and before any claim
// and leaves at the same page; TC-990-24 resumes it after converge.
func (r *firstRunRig) tc01(t *testing.T) (person, person, person) {
	if !r.recoveryDefault(t) {
		t.Error("during first run the recovery codes are not a default action")
	}
	a := r.newPerson(t, "tc990-01-a")
	b := r.newPerson(t, "tc990-01-b")
	c := r.newPerson(t, "tc1023-23-c")
	if got := r.register(t, a, r.openForm(t, a), ""); got.pageID() != "login-login-recovery-authn-code-config" {
		t.Fatalf("A's sign-up ended on %q, want the recovery-codes page", got.pageID())
	}
	if got := r.register(t, c, r.openForm(t, c), ""); got.pageID() != "login-login-recovery-authn-code-config" {
		t.Fatalf("C's sign-up ended on %q, want the recovery-codes page", got.pageID())
	}
	if st := a.g.send(http.MethodGet, "https://"+ConsoleHost+"/api/auth/status", nil, nil); !strings.Contains(string(st.body), `"firstRun":true`) {
		t.Errorf("status with A at its recovery codes: %s", st.body)
	}
	bCodes := r.register(t, b, r.openForm(t, b), "")
	r.atConsole(t, b, r.saveCodes(t, b, bCodes))
	aID := r.idOf(t, a.name)
	if c := r.claims(t); !slices.Equal(c, []string{aID}) {
		t.Errorf("first_admin rows %v after B's callback, want only A (%s), created first", c, aID)
	}
	if roles, _ := r.users.ConsoleRoles(t.Context(), aID); len(roles) != 0 {
		t.Errorf("A holds %v before its own callback", roles)
	}
	a = r.resume(t, a)

	if d := r.designated(t); len(d) != 0 {
		t.Errorf("designations %+v, want none", d)
	}
	if row, ok, err := r.admins.FirstAdmin(t.Context()); err != nil || !ok || row.Sub != aID || !row.Given {
		t.Errorf("first account %+v %v %v, want A, given", row, ok, err)
	}
	// TC-1285-26: the first account holds Administrator's operations; B,
	// who is not first, the self operations alone.
	if ops := opsOf(r.me(t, b)["operations"]); len(ops) == 0 || !slices.Equal(ops, roleOps()) {
		t.Errorf("B: operations %v, want the self operations only", ops)
	}
	if ops := opsOf(r.me(t, a)["operations"]); !holdsAll(ops, roleOps("admin")) {
		t.Errorf("A: operations %v, want the administrator's", ops)
	}
	if n := len(r.apiRec.Matching(slog.LevelInfo, "First run is over")); n != 1 {
		t.Errorf("%d firstrun.claimed records, want 1", n)
	}
	return a, b, c
}

// resume is TC-1023-23's fresh sign-in: p, who left a sign-up at the
// recovery-codes page, signs in through the console's SIGN IN with p's
// password from a new client (a fresh cookie jar), lands on that page
// again, saves there and ends at the console. It returns p on the new
// client, which holds p's session.
func (r *firstRunRig) resume(t *testing.T, p person) person {
	t.Helper()
	p.g, _ = r.next(t)
	got := p.g.signIn(consoleSignin(), p.name, p.pw)
	if got.pageID() != "login-login-recovery-authn-code-config" {
		t.Fatalf("%s: a fresh sign-in after leaving at the recovery codes reached %q (%d) %q, want the recovery-codes page", p.name, got.pageID(), got.status, errorText(got))
	}
	r.atConsole(t, p, r.saveCodes(t, p, got))
	return p
}

// TC-990-05: B holds self only; its app sign-in and its private-network
// sign-in are refused with the app-access sentence.
func (r *firstRunRig) tc05(t *testing.T, b person) {
	if b.g == nil {
		t.Fatal("TC-990-01 did not run")
	}
	g, _ := r.next(t)
	refused(t, "the app sign-in", g.signIn(r.appAuth(doorTestApp, nil), b.name, b.pw), flows.SentenceNoAppAccess)
	g2, _ := r.next(t)
	refused(t, "the private-network sign-in", g2.signIn(r.homeAuth(baselineMesh, nil), b.name, b.pw), flows.SentenceNoAppAccess)
}

// grantJobs are the grant's jobs in the ledger, oldest first.
func (r *firstRunRig) grantJobs(t *testing.T) []*jobs.Job {
	t.Helper()
	js, err := r.ledger.ListJobs(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []*jobs.Job
	for _, j := range js {
		if j.Kind == accounts.GrantKind {
			out = append(out, j)
		}
	}
	slices.SortFunc(out, func(x, y *jobs.Job) int { return x.CreatedAt.Compare(y.CreatedAt) })
	return out
}

// outcomes are a job's step outcomes, by step.
func (r *firstRunRig) outcomes(t *testing.T, id string) map[string]string {
	t.Helper()
	return stepOutcomes(t, r.ledger, id)
}

// stepOutcomes are job id's step outcomes in ledger, by step.
func stepOutcomes(t *testing.T, ledger *jobs.Store, id string) map[string]string {
	t.Helper()
	steps, err := ledger.ListSteps(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, s := range steps {
		var o struct {
			Outcome string `json:"outcome"`
		}
		_ = json.Unmarshal(s.Result, &o)
		out[s.Name] = o.Outcome
	}
	return out
}

// enrolTOTP answers the authenticator-app setup page.
func (r *firstRunRig) enrolTOTP(t *testing.T, g *goClient, a doorAnswer) (doorAnswer, string) {
	t.Helper()
	if a.pageID() != "login-login-config-totp" {
		t.Fatalf("want the authenticator-app setup page, got %q (%d) %q", a.pageID(), a.status, errorText(a))
	}
	m := regexp.MustCompile(`<img id="kc-totp-secret-qr-code" src="([^"]*)"`).FindSubmatch(a.body)
	if m == nil {
		t.Fatal("the setup page shows no QR code")
	}
	text, err := decodeQR(html.UnescapeString(string(m[1])))
	if err != nil {
		t.Fatalf("decode the QR code: %v", err)
	}
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "otpauth" {
		t.Fatal("the QR code holds no otpauth URI")
	}
	secretB32 := u.Query().Get("secret")
	r.settle(t)
	return g.submit(a, "kc-totp-settings-form", map[string]string{"totp": r.otp.next(t, secretB32), "userLabel": "First run phone"}), secretB32
}

// consoleSignin is the console's SIGN IN, followed to the door's login page.
func consoleSignin() string { return "https://" + ConsoleHost + "/api/auth/signin" }

// TC-990-03 (revised by TC-1167-18): the first account A, holding a
// password and recovery codes and no second step, is administrator from its
// sign-up's callback: console admin and app admin, with no grant job and no
// designation; once the drain has passed the give's events its console
// session still resolves with admin and its identity session is still
// listed, with no rolechange.ended; it carries no require-a-second-step
// setting; and a later password-only sign-in reaches the console as
// administrator.
func (r *firstRunRig) tc03(t *testing.T, a person) {
	if a.g == nil {
		t.Fatal("TC-990-01 did not run")
	}
	a.g.t = t // the client was made in TC-990-01, which has ended; its cookie jar holds A's first session
	aID := r.idOf(t, a.name)
	r.settle(t)
	r.runner.Wait()
	if roles, _ := r.users.ConsoleRoles(t.Context(), aID); !slices.Contains(roles, string(authz.Admin)) {
		t.Errorf("console roles %v, want admin", roles)
	}
	pr, err := r.users.Read(t.Context(), aID)
	if err != nil || pr.AppRole != accounts.AppAdmin || pr.RequireMFA {
		t.Errorf("app access %q, require MFA %v (%v), want admin and off", pr.AppRole, pr.RequireMFA, err)
	}
	if js := r.grantJobs(t); len(js) != 0 {
		t.Errorf("%d grant jobs, want none", len(js))
	}
	if d := r.designated(t); len(d) != 0 {
		t.Errorf("designations %v, want none", d)
	}
	if ops := opsOf(r.me(t, a)["operations"]); !holdsAll(ops, roleOps("admin")) {
		t.Errorf("A's first session after the drain: operations %v", ops)
	}
	if n := r.sessionCount(t, aID); n == 0 {
		t.Error("A's identity session was ended")
	}
	for _, rec := range r.apiRec.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "rolechange.ended" {
			if sub, _ := logkittest.Attr(rec, "sub"); sub == aID {
				t.Error("A's console session was ended by a role change")
			}
		}
	}

	// A later password-only sign-in reaches the console as administrator.
	g, _ := r.next(t)
	done := g.signIn(consoleSignin(), a.name, a.pw)
	if isSecondStep(done.pageID()) {
		t.Fatalf("the first account's password was asked for a second step: %q", done.pageID())
	}
	r.atConsole(t, a, done)
	resp := g.send(http.MethodGet, "https://"+ConsoleHost+"/api/auth/me", nil, nil)
	var m map[string]any
	_ = json.Unmarshal(resp.body, &m)
	if ops := opsOf(m["operations"]); !holdsAll(ops, roleOps("admin")) {
		t.Errorf("the administrator's operations %v", ops)
	}
}

// sessionsOf counts sub's console sessions.
func (r *firstRunRig) sessionsOf(t *testing.T, sub string) int {
	t.Helper()
	db := r.db(t)
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM console_sessions WHERE sub = ?`, sub).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TC-990-24: after the claim and converge's next run, the recovery codes
// are no default action, and a new account's sign-up ends at the callback
// with no recovery-codes page.
//
// TC-1023-23 (b): C, who left its first-run sign-up at the recovery-codes
// page in TC-990-01, still resumes there on a fresh sign-in once converge
// has turned the default action off, and holds no role after.
func (r *firstRunRig) tc24(t *testing.T, c person) {
	if c.g == nil {
		t.Fatal("TC-990-01 did not run")
	}
	r.converge(t)
	off := !r.recoveryDefault(t)
	if !off {
		t.Error("after the claim the recovery codes are still a default action")
	}
	p := r.newPerson(t, "tc990-24")
	r.atConsole(t, p, r.register(t, p, r.openForm(t, p), ""))
	// TC-1167-20: a sign-up after the claim holds no role.
	if roles, _ := r.users.ConsoleRoles(t.Context(), r.idOf(t, p.name)); len(roles) != 0 {
		t.Errorf("a sign-up after the claim holds %v", roles)
	}
	if !off {
		return // C's resume proves nothing while the default action is still on
	}
	r.resume(t, c)
	if roles, _ := r.users.ConsoleRoles(t.Context(), r.idOf(t, c.name)); len(roles) != 0 {
		t.Errorf("C, resumed after converge, holds %v", roles)
	}
}

// tc1167_21 is TC-1167-21 (F-1167-01 end to end): a second administrator
// the first account made sets the first account to operator; the first
// account signs in again, and its /api/auth/me shows operator and its
// mappings hold no console admin: the given fact keeps the give from
// running again.
func (r *firstRunRig) tc1167_21(t *testing.T, a person) {
	if a.g == nil {
		t.Fatal("TC-990-01 did not run")
	}
	aID := r.idOf(t, a.name)
	second := r.newPerson(t, "tc1167-21-b")
	// The recovery codes stay a default action until converge's next run
	// (TC-990-24, after this case), so the sign-up asks for them.
	r.atConsole(t, second, r.saveCodes(t, second, r.register(t, second, r.openForm(t, second), "")))
	if err := r.users.SetConsoleRoles(t.Context(), r.idOf(t, second.name), []string{string(authz.Admin)}); err != nil {
		t.Fatal(err)
	}
	// The second administrator's set_roles writes the role as Users does.
	if err := r.users.SetConsoleRoles(t.Context(), aID, []string{string(authz.Operator)}); err != nil {
		t.Fatal(err)
	}
	r.settle(t)
	g, _ := r.next(t)
	r.atConsole(t, a, g.signIn(consoleSignin(), a.name, a.pw))
	resp := g.send(http.MethodGet, "https://"+ConsoleHost+"/api/auth/me", nil, nil)
	var m map[string]any
	_ = json.Unmarshal(resp.body, &m)
	if roles := stringList(m["roles"]); !slices.Equal(roles, []string{string(authz.Operator)}) {
		t.Errorf("/api/auth/me roles %v, want operator", roles)
	}
	if roles, _ := r.users.ConsoleRoles(t.Context(), aID); slices.Contains(roles, string(authz.Admin)) {
		t.Errorf("the first account's mappings %v hold admin again", roles)
	}
}

// TC-990-11: T250, the unfiltered listing's createdTimestamp and no service
// account; T251, prompt=create's registration page ending as a code at the
// console's callback (TC-990-01's); T252, the listing carrying each email
// lower-cased, so EmailInUse finds the account from the upper-case form.
func (r *firstRunRig) tc11(t *testing.T, a person) {
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users?first=0&max=1000&briefRepresentation=false", nil)
	var list []map[string]any
	if err := json.Unmarshal(out, &list); err != nil || len(list) == 0 {
		t.Fatalf("the listing: %d, %v", len(list), err)
	}
	for _, u := range list {
		if _, ok := u["createdTimestamp"].(float64); !ok {
			t.Errorf("%v carries no createdTimestamp", u["username"])
		}
		if name, _ := u["username"].(string); strings.HasPrefix(name, "service-account-") {
			t.Errorf("the listing holds %s", name)
		}
	}
	r.mu.Lock()
	codes := 0
	for _, q := range r.callbackQueries {
		if q.Get("code") != "" {
			codes++
		}
	}
	r.mu.Unlock()
	if codes == 0 {
		t.Error("no sign-up reached the console's callback with a code")
	}
	in, err := r.users.EmailInUse(t.Context(), strings.ToUpper(a.email))
	if err != nil || !in {
		t.Errorf("the upper-case email: %v, %v", in, err)
	}
	stored := 0
	for _, u := range list {
		if e, _ := u["email"].(string); strings.EqualFold(e, a.email) {
			stored++
			if e != strings.ToLower(e) {
				t.Errorf("the listing carries %q, not lower-cased", e)
			}
		}
	}
	if stored != 1 {
		t.Errorf("the listing carries the account's email %d times", stored)
	}
}

// correlationRE is a door page's reference line.
var correlationRE = regexp.MustCompile(`Reference: [^<]*`)

// TC-990-19: a removed account's email and an existing account's email,
// each posted at registration through the real door, get responses
// byte-identical but for the correlation id; the theme's own taken-email
// sentence is the same.
func (r *firstRunRig) tc19(t *testing.T, a person) {
	if err := r.removed.Record(t.Context(), "tc990-19-removed", "removed@firstrun.invalid"); err != nil {
		t.Fatal(err)
	}
	x, y := r.newPerson(t, "tc990-19-x"), r.newPerson(t, "tc990-19-y")
	fx, fy := r.openForm(t, x), r.openForm(t, y)
	gone := r.register(t, x, fx, "removed@firstrun.invalid")
	taken := r.register(t, y, fy, a.email)
	for what, got := range map[string]doorAnswer{"removed": gone, "in use": taken} {
		if got.status != http.StatusForbidden || !shows(got, firstRunEmailSentence) {
			t.Errorf("%s: %d %q", what, got.status, got.pageID())
		}
	}
	if strip := func(b []byte) string { return correlationRE.ReplaceAllString(string(b), "") }; strip(gone.body) != strip(taken.body) || gone.status != taken.status {
		t.Errorf("the two answers differ:\n%s\n----\n%s", gone.body, taken.body)
	}
	if r.exists(t, x.name) || r.exists(t, y.name) {
		t.Error("a refused registration created an account")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "ui", "identity-theme", "src", "login", "messages", "messages_en.properties"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\nemailExistsMessage="+firstRunEmailSentence+"\n") {
		t.Error("the theme's emailExistsMessage is not the door's sentence")
	}
}

// TC-990-20: a sign-up with a password from the staged deny list is refused
// with its sentence and creates no account; with one off the list, the
// account is created.
func (r *firstRunRig) tc20(t *testing.T) {
	listed, _ := listedEntries(t, r.env.kcHome)
	defer listed.Destroy()
	p := r.newPerson(t, "tc990-20-listed")
	p.pw = secret.New(listed.Reveal())
	got := r.register(t, p, r.openForm(t, p), "")
	if !shows(got, denylistSentence) || r.exists(t, p.name) {
		t.Errorf("a listed password: page %q (%d), account created %v", got.pageID(), got.status, r.exists(t, p.name))
	}
	q := r.newPerson(t, "tc990-20-unlisted")
	r.atConsole(t, q, r.register(t, q, r.openForm(t, q), ""))
	if !r.exists(t, q.name) {
		t.Error("an unlisted password created no account")
	}
}

// TC-990-13: with 20 enabled role-less accounts waiting, a 21st person's
// sign-up and its form post are each the door's 403 with the cap's
// sentence and the back link, logged at INFO as registration_full, and the
// realm still holds 20 waiting.
func (r *firstRunRig) tc13(t *testing.T) {
	n, err := r.waiting.Count(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	add := func(i int) {
		r.admin(t).must(http.StatusCreated, http.MethodPost, "/users", map[string]any{
			"username": "tc990-13-w" + strconv.Itoa(i), "enabled": true, "email": "w" + strconv.Itoa(i) + "@firstrun.invalid", "firstName": "W",
		})
	}
	for i := n; i < accounts.WaitingCap-1; i++ {
		add(i)
	}
	late := r.newPerson(t, "tc990-13-late")
	form := r.openForm(t, late) // opened at 19 waiting
	add(accounts.WaitingCap - 1)
	if c, _ := r.waiting.Count(t.Context()); c != accounts.WaitingCap {
		t.Fatalf("%d waiting, want %d", c, accounts.WaitingCap)
	}
	posted := r.register(t, late, form, "")
	fresh, _ := r.next(t)
	opened := fresh.follow(signupURL())
	for what, got := range map[string]doorAnswer{"the post": posted, "the sign-up": opened} {
		if got.status != http.StatusForbidden || !shows(got, firstRunFullSentence) || !strings.Contains(string(got.body), "https://"+ConsoleHost+"/login") {
			t.Errorf("%s: %d page %q", what, got.status, got.pageID())
		}
	}
	if c, _ := r.waiting.Count(t.Context()); c != accounts.WaitingCap || r.exists(t, late.name) {
		t.Errorf("after the refusals: %d waiting, the 21st exists %v", c, r.exists(t, late.name))
	}
	full := 0
	for _, rec := range r.apiRec.Records() {
		if v, _ := logkittest.Attr(rec, "refused"); v == "registration_full" && rec.Level == slog.LevelInfo {
			full++
		}
	}
	if full < 2 {
		t.Errorf("%d INFO registration_full records, want 2", full)
	}
}
