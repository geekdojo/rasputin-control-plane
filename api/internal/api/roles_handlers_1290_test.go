package api

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// geekdojo/geekdojo-brain#1290: GET /api/roles refuses a degraded table,
// the ROLES matrix route is gone, and a drawer's save while the start sweep
// holds the door answers its 503.

// TC-1290-36 (Go): a degraded table answers 503 roles_unavailable with one
// WARN cause=degraded under the body's correlation id; no table answers the
// same with cause=unwired; once the same Roles holds a whole table, 200
// with the custom role. GET /api/roles/operations answers 200 throughout.
func TestRoles_TC1290_36_DegradedRefuses(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-a", "a", "admin")
	check := func(state, cause string) {
		t.Helper()
		w := f.do(t, http.MethodGet, "/api/roles", "", admin)
		e := coded(t, w)
		if w.Code != http.StatusServiceUnavailable || e.Code != "roles_unavailable" || e.Error != "Rasputin can't read the roles yet." {
			t.Errorf("TC-1290-36 %s: %d %s", state, w.Code, w.Body.String())
		}
		recs := f.logs.withAttr("cause", cause)
		if len(recs) != 1 || recs[0].Level != slog.LevelWarn || recs[0].Message != "api: request refused" ||
			attrs(recs[0])["code"] != "roles_unavailable" || attrs(recs[0])["correlation_id"] != e.CorrelationID {
			t.Errorf("TC-1290-36 %s: %d cause=%s records %v", state, len(recs), cause, recs)
		}
		if w := f.do(t, http.MethodGet, "/api/roles/operations", "", admin); w.Code != http.StatusOK {
			t.Errorf("TC-1290-36 %s: operations %d", state, w.Code)
		}
	}
	check("unwired", "unwired")
	roles, err := authz.NewRoles(authz.BuiltinRoleTable())
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetRoles(roles)
	check("degraded", "degraded")
	if err := roles.Replace(authz.NewRoleTable([]authz.RoleDef{{ID: "r-129012901290", Name: "Helpers", Ops: []authz.Operation{2}}})); err != nil {
		t.Fatal(err)
	}
	if w := f.do(t, http.MethodGet, "/api/roles", "", admin); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"Helpers"`) {
		t.Errorf("TC-1290-36 whole: %d %s", w.Code, w.Body.String())
	}
}

// TC-1290-29: GET /api/accounts/roles answers an administrator as an
// unregistered route does, and no registered rule names it.
func TestAccountsRoles_TC1290_29_RouteGone(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	f.srv.SetAccountsDefinitions(AccountsDefsDeps{Claims: fakeClaims{}, Policy: testPolicy})
	gone := f.do(t, http.MethodGet, "/api/accounts/roles", "", admin)
	never := f.do(t, http.MethodGet, "/api/accounts/never-registered-1290", "", admin)
	if gone.Code != never.Code || gone.Body.String() != never.Body.String() {
		t.Errorf("TC-1290-29: %d %s, an unregistered route %d %s", gone.Code, gone.Body.String(), never.Code, never.Body.String())
	}
	real := routeFixture(t).srv.routes()
	if _, ok := real.Rule("GET /api/accounts/roles"); ok {
		t.Error("TC-1290-29: GET /api/accounts/roles is still registered")
	}
	for p := range real.rules {
		if strings.Contains(p, "/api/accounts/roles") {
			t.Errorf("TC-1290-29: a rule names it: %s", p)
		}
	}
}

// fixedRoles1290 is the console client's roles, never written.
type fixedRoles1290 struct{}

func (fixedRoles1290) ConsoleClientRoles(context.Context) ([]string, error) {
	return authz.RoleNames(), nil
}
func (fixedRoles1290) CreateConsoleClientRole(context.Context, string) error { return nil }
func (fixedRoles1290) DeleteConsoleClientRole(context.Context, string) error { return nil }

type noAlerts1290 struct{}

func (noAlerts1290) RaiseConsoleRoleRestored(context.Context, string, string, time.Time) error {
	return nil
}

// TC-1290-42 (the handler's answer): with a real ConsoleRoleIntegrity over
// a degraded table inside a real StartSweep, POST /api/accounts/jobs
// answers 503 accounts_update_failed with its sentence, single and batch,
// and never reaches the requests behind the gate.
func TestAccountJobs_TC1290_42_DegradedDoor(t *testing.T) {
	roles, err := authz.NewRoles(authz.BuiltinRoleTable())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	integrity, err := accounts.NewConsoleRoleIntegrity(accounts.ConsoleRoleIntegrityDeps{Users: fixedRoles1290{}, Roles: roles,
		Alerts: noAlerts1290{}, Lock: &sync.Mutex{}, Now: time.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	sweep, err := accounts.NewStartSweep(accounts.StartSweepDeps{Lock: &sync.Mutex{}, ConsoleRoles: integrity, Groups: sweepOK(true),
		Record: sweepNone{}, Users: sweepNone{}, Designations: sweepNone{}, Ready: sweepNone{}, Now: time.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	sweep.PassEnded(t.Context(), 1)
	f := newAPIFixture(t)
	next := &countRequests{}
	f.srv.SetAccountRequests(accounts.GatedRequests{Next: next, Sweep: sweep})
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	const sentence = "Rasputin couldn't finish updating accounts, so the change wasn't started. It keeps trying on its own, and account changes are paused until it succeeds."
	for _, body := range []string{
		`{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","roles":["viewer"]}}`,
		`{"kind":"accounts.set_group_role","spec":{"groupId":"g","roles":["operator"]}}`,
		`{"changes":[{"kind":"accounts.grant_access","spec":{"accountId":"sub-bob","level":"user"}},{"kind":"accounts.set_roles","spec":{"accountId":"sub-bob","roles":["viewer"]}}]}`,
	} {
		w := postAccountJob(f, body, admin)
		if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "accounts_update_failed" || e.Error != sentence {
			t.Errorf("TC-1290-42 %.40s: %d %+v", body, w.Code, e)
		}
	}
	if next.n != 0 {
		t.Errorf("TC-1290-42: the requests behind the gate were called %d times", next.n)
	}
}

// countRequests counts the account requests that reached it.
type countRequests struct{ n int }

func (c *countRequests) Request(context.Context, authz.Submitter, string, accounts.RequestInput) (accounts.Answer, error) {
	c.n++
	return accounts.Answer{}, nil
}

func (c *countRequests) RequestAll(context.Context, authz.Submitter, string, []accounts.RequestInput, string) (accounts.Answer, error) {
	c.n++
	return accounts.Answer{}, nil
}
