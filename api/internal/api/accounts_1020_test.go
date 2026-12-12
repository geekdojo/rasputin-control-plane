package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
)

// Identity 6.2's api (geekdojo/geekdojo-brain#1020): the acknowledgements on
// every route, the batch, and the Accounts reads.

// stateFacts are every account's facts, changeable.
type stateFacts struct {
	mu  sync.Mutex
	f   authz.AccountFacts
	err error
}

func (s *stateFacts) Facts(_ context.Context, sub string) (authz.AccountFacts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.f
	f.Sub = sub
	return f, s.err
}

func (s *stateFacts) set(change func(*authz.AccountFacts)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(&s.f)
}

// namedApps keeps sessions for, and needs a confirmed email at, names.
type namedApps []string

func (a namedApps) KeepSessions(context.Context) ([]string, error)       { return a, nil }
func (a namedApps) NeedConfirmedEmail(context.Context) ([]string, error) { return a, nil }

// confirmNeededResp is a 409 confirm_needed's body.
type confirmNeededResp struct {
	codedError
	StateToken string `json:"stateToken"`
}

func confirmOf(t *testing.T, w *httptest.ResponseRecorder) confirmNeededResp {
	t.Helper()
	var c confirmNeededResp
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatalf("decode %d %s: %v", w.Code, w.Body.String(), err)
	}
	return c
}

func (s *submitted) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.jobs)
}

// TC-1020-01 and TC-1020-04: GIVE ACCESS with apps and devices user and no
// role submits exactly one accounts.grant_access, with no set_roles, no
// confirm_email and no fresh sign-in; the 202 names the job.
func TestAccounts_TC1020_01_04_GiveAccessUser(t *testing.T) {
	f, sub := accountJobsRouteWith(t, true, &stateFacts{f: authz.AccountFacts{Enabled: true}}, accounts.NoAppSignIns{})
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	w := postAccountJob(f, `{"changes":[{"kind":"accounts.grant_access","spec":{"accountId":"sub-w","level":"user"}}]}`, admin)
	if w.Code != http.StatusAccepted || strings.TrimSpace(w.Body.String()) != `{"jobs":["job-1"]}` {
		t.Fatalf("GIVE ACCESS: %d %s", w.Code, w.Body.String())
	}
	if len(sub.jobs) != 1 || sub.jobs[0] != "accounts.grant_access by sub-alice" || strings.Contains(w.Header().Get("Set-Cookie"), "pending") {
		t.Errorf("submitted %v", sub.jobs)
	}
}

// TC-1020-02 (the api's part): an administrator's set_roles for their own
// account is refused with the kind table's code and sentence, and nothing
// is submitted.
func TestAccounts_TC1020_02_OwnRole(t *testing.T) {
	f, sub := accountJobsRoute(t, true)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	for _, body := range []string{
		`{"kind":"accounts.set_roles","spec":{"accountId":"sub-alice","role":"viewer"}}`,
		`{"changes":[{"kind":"accounts.set_roles","spec":{"accountId":"sub-alice","role":"viewer"}}]}`,
	} {
		w := postAccountJob(f, body, admin)
		wantRefused(t, "own role", w, "job_own_account")
	}
	if sub.count() != 0 {
		t.Errorf("submitted %v", sub.jobs)
	}
}

// TC-1020-03: DELETE without a token is 409 confirm_needed naming the apps
// that keep a session; the token is accepted; a token from before the
// target's state changed is not.
func TestAccounts_TC1020_03_DeleteRoundTrip(t *testing.T) {
	facts := &stateFacts{f: authz.AccountFacts{Username: "maya", Roles: []string{"viewer"}, Enabled: true}}
	f, sub := accountJobsRouteWith(t, true, facts, namedApps{"Immich", "Mealie"})
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	const del = `{"kind":"accounts.delete","spec":{"accountId":"sub-bob"}}`
	w := postAccountJob(f, del, admin)
	c := confirmOf(t, w)
	if w.Code != http.StatusConflict || c.Code != "confirm_needed" || len(c.StateToken) != 64 || c.CorrelationID == "" ||
		!strings.Contains(c.Error, "Immich and Mealie keep their own session") || !strings.Contains(c.Error, "Their data inside apps stays in those apps.") {
		t.Fatalf("no token: %d %s", w.Code, w.Body.String())
	}
	if sub.count() != 0 || len(f.logs.withAttr("code", "confirm_needed")) != 0 {
		t.Fatalf("a 409 submitted %v or wrote a refusal record", sub.jobs)
	}
	withToken := `{"kind":"accounts.delete","spec":{"accountId":"sub-bob"},"stateToken":"` + c.StateToken + `"}`
	facts.set(func(x *authz.AccountFacts) { x.Enabled = false })
	w = postAccountJob(f, withToken, admin)
	if again := confirmOf(t, w); w.Code != http.StatusConflict || again.StateToken == c.StateToken || sub.count() != 0 {
		t.Fatalf("after the target changed: %d %s", w.Code, w.Body.String())
	}
	facts.set(func(x *authz.AccountFacts) { x.Enabled = true })
	w = postAccountJob(f, withToken, admin)
	if w.Code != http.StatusAccepted || strings.TrimSpace(w.Body.String()) != `{"job":"job-1"}` || sub.count() != 1 {
		t.Errorf("with the token: %d %s, submitted %v", w.Code, w.Body.String(), sub.jobs)
	}
}

// TC-1020-09 (the server's half): the reset asks for the token first,
// holding nothing and preparing nothing; with the token it answers next,
// and no job exists until the callback.
func TestAccounts_TC1020_09_ResetAcknowledged(t *testing.T) {
	f, _ := resetRoute(t, true)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	const good = `{"password":"a long unlisted passphrase"}`
	w := postResetOnce(f, "sub-bob", good, admin)
	c := confirmOf(t, w)
	if w.Code != http.StatusConflict || c.Code != "confirm_needed" || c.StateToken == "" ||
		strings.Contains(w.Header().Get("Set-Cookie"), "pending") {
		t.Fatalf("no token: %d %s, cookies %q", w.Code, w.Body.String(), w.Header().Get("Set-Cookie"))
	}
	w = postResetOnce(f, "sub-bob", `{"password":"a long unlisted passphrase","stateToken":"`+c.StateToken+`"}`, admin)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"next":"/api/auth/signin?action=accounts.reset_password"`) ||
		!strings.Contains(w.Header().Get("Set-Cookie"), "pending") {
		t.Fatalf("with the token: %d %s", w.Code, w.Body.String())
	}
	if rows := f.rows(t, accounts.ResetKind); len(rows) != 0 {
		t.Errorf("%d reset jobs before the callback", len(rows))
	}
}

// TC-1020-11: POST /api/jobs refuses every acknowledged kind with 400
// account_change_route and one record naming the kind, token or not, and
// starts no job; a drawer batch with a lowering change answers one 409, and
// proceeds with its token.
func TestAccounts_TC1020_11_NoSecondWay(t *testing.T) {
	f, sub := accountJobsRouteWith(t, true, &stateFacts{f: authz.AccountFacts{Roles: []string{"admin"}, Enabled: true, AppRole: "admin"}},
		accounts.NoAppSignIns{})
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	for _, k := range []string{accounts.KindDelete, accounts.KindDisable, accounts.KindRevokeAccess, accounts.KindDecline, accounts.KindSetEmail,
		accounts.KindRemoveSecondSteps, accounts.ResetKind, accounts.KindSetRoles, accounts.KindGrantAccess} {
		for _, body := range []string{
			`{"kind":"` + k + `","spec":{"accountId":"sub-bob"}}`,
			`{"kind":"` + k + `","spec":{"accountId":"sub-bob"},"stateToken":"x"}`,
		} {
			w := f.do(t, http.MethodPost, "/api/jobs", body, admin)
			e := coded(t, w)
			if w.Code != http.StatusBadRequest || e.Code != "account_change_route" ||
				e.Error != "This change is made from Accounts, which asks you to confirm it first, so it wasn't started." {
				t.Errorf("POST /api/jobs %s: %d %+v", k, w.Code, e)
			}
		}
		if recs := f.logs.withAttr("kind", k); len(recs) != 2 {
			t.Errorf("%s: %d records naming the kind, want 2", k, len(recs))
		}
		if rows := f.rows(t, k); len(rows) != 0 {
			t.Errorf("%s: %d jobs", k, len(rows))
		}
	}
	const batch = `{"changes":[{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","role":"viewer"}},` +
		`{"kind":"accounts.grant_access","spec":{"accountId":"sub-bob","level":"user"}}]`
	w := postAccountJob(f, batch+`}`, admin)
	c := confirmOf(t, w)
	if w.Code != http.StatusConflict || c.Code != "confirm_needed" || !strings.Contains(c.Error, "Rasputin role") ||
		!strings.Contains(c.Error, "from administrator to user") || sub.count() != 0 {
		t.Fatalf("the batch, no token: %d %s, submitted %v", w.Code, w.Body.String(), sub.jobs)
	}
	w = postAccountJob(f, batch+`,"stateToken":"`+c.StateToken+`"}`, admin)
	if w.Code != http.StatusAccepted || sub.count() != 2 {
		t.Errorf("the batch with its token: %d %s, submitted %v", w.Code, w.Body.String(), sub.jobs)
	}
	// A batch body that also names a kind is malformed.
	w = postAccountJob(f, `{"kind":"accounts.enable","changes":[]}`, admin)
	if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "invalid_request" || len(f.logs.withAttr("cause", "batch_mixed")) != 1 {
		t.Errorf("a mixed body: %d %+v", w.Code, e)
	}
}

// TC-1020-12 (the routes' part): with the acknowledgement's facts read
// failing, a set_roles or grant_access alone, in a batch, or a reset,
// answers 503 identity_not_ready with the sentence, and nothing is
// submitted, held or prepared.
func TestAccounts_TC1020_12_FailsClosed(t *testing.T) {
	down := &stateFacts{err: errors.New("down")}
	f, sub := accountJobsRouteWith(t, true, down, accounts.NoAppSignIns{})
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	const msg = "The sign-in service isn't ready, so the change wasn't started. Try again."
	for _, body := range []string{
		`{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","role":"viewer"}}`,
		`{"kind":"accounts.grant_access","spec":{"accountId":"sub-bob","level":"user"}}`,
		`{"changes":[{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","role":"viewer"}}]}`,
	} {
		w := postAccountJob(f, body, admin)
		if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "identity_not_ready" || e.Error != msg ||
			strings.Contains(w.Header().Get("Set-Cookie"), "pending") {
			t.Errorf("%s: %d %+v", body, w.Code, e)
		}
	}
	if sub.count() != 0 || len(f.logs.withAttr("cause", "acks")) != 3 {
		t.Errorf("submitted %v, %d acks records", sub.jobs, len(f.logs.withAttr("cause", "acks")))
	}
	rf, _ := resetRoute(t, false)
	acks, err := accounts.NewAcks(accounts.AcksDeps{Facts: down, Apps: accounts.NoAppSignIns{}})
	if err != nil {
		t.Fatal(err)
	}
	rf.srv.SetResetAcks(acks)
	w := postResetOnce(rf, "sub-bob", `{"password":"a long unlisted passphrase"}`, rf.authenticateAs(t, "sub-alice", "alice", "admin"))
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "identity_not_ready" || e.Error != msg ||
		strings.Contains(w.Header().Get("Set-Cookie"), "pending") {
		t.Errorf("the reset: %d %+v", w.Code, e)
	}
}

// fakeDirectory lists rows, or fails with cause.
type fakeDirectory struct {
	rows  []accounts.PersonRow
	cause string
}

func (d fakeDirectory) List(context.Context) ([]accounts.PersonRow, error) {
	if d.cause != "" {
		return nil, &accounts.ReadError{Cause: d.cause, Err: errors.New("down")}
	}
	return d.rows, nil
}

type fakeGroups struct {
	gs  []accounts.Group
	err error
}

func (g fakeGroups) Groups(context.Context) ([]accounts.Group, error) { return g.gs, g.err }

// TC-1020-16 (the route's part): a failed read answers 503
// accounts_unavailable with the sentence and one record with its fixed
// cause, and no rows; unwired, 503 identity_not_ready.
func TestAccounts_TC1020_16_ReadsFailClosed(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	if w := f.do(t, http.MethodGet, "/api/accounts", "", admin); w.Code != http.StatusServiceUnavailable || coded(t, w).Code != "identity_not_ready" {
		t.Errorf("unwired: %d %s", w.Code, w.Body.String())
	}
	for _, cause := range []string{"list", "roles", "locked", "credentials", "events", "groups"} {
		f.srv.SetAccountsDirectory(fakeDirectory{cause: cause, rows: []accounts.PersonRow{{ID: "x"}}}, fakeGroups{})
		w := f.do(t, http.MethodGet, "/api/accounts", "", admin)
		e := coded(t, w)
		if w.Code != http.StatusServiceUnavailable || e.Code != "accounts_unavailable" ||
			e.Error != "Rasputin can't read the accounts right now. Try again." || strings.Contains(w.Body.String(), "people") {
			t.Errorf("%s: %d %s", cause, w.Code, w.Body.String())
		}
		if recs := f.logs.withAttr("cause", cause); len(recs) == 0 {
			t.Errorf("%s: no record with the cause", cause)
		}
	}
	f.srv.SetAccountsDirectory(fakeDirectory{rows: []accounts.PersonRow{{ID: "p1", Username: "maya", Locked: true}}}, fakeGroups{})
	w := f.do(t, http.MethodGet, "/api/accounts", "", admin)
	var body struct {
		People []accounts.PersonRow `json:"people"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || len(body.People) != 1 || !body.People[0].Locked {
		t.Errorf("the list: %d %s", w.Code, w.Body.String())
	}
}

type fakeIdentityState struct {
	st  identitystate.State
	err error
}

func (s fakeIdentityState) State(context.Context) (identitystate.State, error) { return s.st, s.err }

type fakeDoors map[string]error

func (d fakeDoors) DoorUp(_ context.Context, name string) (bool, error) {
	err, ok := d[name]
	return ok && err == nil, err
}

// TC-1020-17: the strip's data: the identity state, the home door up, the
// app door whose read failed unknown, and emailApps; 200.
func TestAccounts_TC1020_17_Status(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	if w := f.do(t, http.MethodGet, "/api/accounts/status", "", admin); w.Code != http.StatusServiceUnavailable {
		t.Errorf("unwired: %d", w.Code)
	}
	f.srv.SetAccountsStatus(AccountsStatusDeps{Identity: fakeIdentityState{st: identitystate.Ready},
		Doors: fakeDoors{"home": nil, "app": errors.New("down")}, HomeHost: "home.example", AppHost: "apps.example",
		Apps: namedApps{"Immich", "Vaultwarden", "Mealie"}})
	w := f.do(t, http.MethodGet, "/api/accounts/status", "", admin)
	want := `{"identity":"ready","doors":[{"name":"home","host":"home.example","state":"up"},{"name":"app","host":"apps.example","state":"unknown"}],"emailApps":["Immich","Vaultwarden","Mealie"]}`
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("status: %d %s", w.Code, w.Body.String())
	}
	f.srv.SetAccountsStatus(AccountsStatusDeps{Identity: fakeIdentityState{err: errors.New("down")}, Doors: fakeDoors{"app": nil},
		Apps: accounts.NoAppSignIns{}})
	w = f.do(t, http.MethodGet, "/api/accounts/status", "", admin)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"identity":"unknown"`) || !strings.Contains(w.Body.String(), `"state":"down"`) ||
		!strings.Contains(w.Body.String(), `"emailApps":[]`) {
		t.Errorf("unread parts: %d %s", w.Code, w.Body.String())
	}
}

// TC-1020-18: the groups for GIVE ACCESS, and a failed read.
func TestAccounts_TC1020_18_Groups(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	if w := f.do(t, http.MethodGet, "/api/accounts/groups", "", admin); w.Code != http.StatusServiceUnavailable {
		t.Errorf("unwired: %d", w.Code)
	}
	f.srv.SetAccountsDirectory(fakeDirectory{}, fakeGroups{gs: []accounts.Group{{ID: "g1", Name: "Family"}}})
	w := f.do(t, http.MethodGet, "/api/accounts/groups", "", admin)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"groups":[{"id":"g1","name":"Family"}]}` {
		t.Errorf("groups: %d %s", w.Code, w.Body.String())
	}
	f.srv.SetAccountsDirectory(fakeDirectory{}, fakeGroups{})
	if w := f.do(t, http.MethodGet, "/api/accounts/groups", "", admin); strings.TrimSpace(w.Body.String()) != `{"groups":[]}` {
		t.Errorf("no groups: %s", w.Body.String())
	}
	f.srv.SetAccountsDirectory(fakeDirectory{}, fakeGroups{err: errors.New("down")})
	w = f.do(t, http.MethodGet, "/api/accounts/groups", "", admin)
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "accounts_unavailable" || len(f.logs.withAttr("cause", "groups")) != 1 {
		t.Errorf("a failed read: %d %+v", w.Code, e)
	}
}

// TC-1020-19 (the per-role half; the classes are in wantClass): a viewer,
// an operator and a role-less person each get 403 and no data from every
// Accounts read and the socket.
func TestAccounts_TC1020_19_PerRole(t *testing.T) {
	f := newAPIFixture(t)
	f.srv.SetAccountsDirectory(fakeDirectory{rows: []accounts.PersonRow{{ID: "p1", Username: "secret-name"}}},
		fakeGroups{gs: []accounts.Group{{ID: "g1", Name: "secret-group"}}})
	f.srv.SetAccountsStatus(AccountsStatusDeps{Identity: fakeIdentityState{st: identitystate.Ready}, Doors: fakeDoors{},
		Apps: accounts.NoAppSignIns{}, HomeHost: "secret-host"})
	f.srv.SetAccountsNotifier(accounts.NewNotifier())
	for _, roles := range [][]string{{"viewer"}, {"operator"}, nil} {
		ck := f.authenticateAs(t, "sub-x", "x", roles...)
		for _, p := range []string{"/api/accounts", "/api/accounts/status", "/api/accounts/groups", "/ws/accounts"} {
			w := f.do(t, http.MethodGet, p, "", ck)
			if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "secret") {
				t.Errorf("%v GET %s: %d %s", roles, p, w.Code, w.Body.String())
			}
		}
	}
	if w := f.do(t, http.MethodGet, "/api/accounts", "", f.authenticateAs(t, "sub-a", "a", "admin")); w.Code != http.StatusOK {
		t.Errorf("an administrator: %d", w.Code)
	}
}
