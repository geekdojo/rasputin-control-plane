package identitytest

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// geekdojo/geekdojo-brain#1287 against the pinned Keycloak: several direct
// roles, groups carrying any role, a designated role set, and the start
// sweep's group step.

// The cases' custom roles: rAcct1287 carries set_group_role and not
// Operator's operations; rRead1287 a read operation; rPriv1287 an operation
// Operator lacks.
const (
	rAcct1287 = "r-128700000a01"
	rRead1287 = "r-128700000a02"
	rPriv1287 = "r-128700000a03"
)

func opNo(name string) any { return int(authz.OperationNamed(name)) }

// customRoles records the cases' roles and has the console-role check
// create them as client roles, as the start sweep's first step does.
func (r *accountsRig) customRoles(t *testing.T) {
	t.Helper()
	r.recordRole(t, rAcct1287, "TC1287 Group roles", opNo("accounts.read"), opNo("accounts.set_group_role"))
	r.recordRole(t, rRead1287, "TC1287 Reader", opNo("nodes.read"))
	r.recordRole(t, rPriv1287, "TC1287 Role setter", opNo("accounts.read"), opNo("accounts.set_roles"))
	r.reloadRoles(t)
	r.consoleRoleCheck.Check(t.Context())
	for _, id := range []string{rAcct1287, rRead1287, rPriv1287} {
		if !slices.Contains(r.clientRoles(t), id) {
			t.Fatalf("the client role %s was not created", id)
		}
	}
}

// mapRole maps role directly to the account at the Admin API.
func (r *accountsRig) mapRole(t *testing.T, id, role string) {
	t.Helper()
	cid, rep := r.consoleRole(t, role)
	r.admin(t).must(http.StatusNoContent, http.MethodPost, "/users/"+id+"/role-mappings/clients/"+cid, []any{rep})
}

// pending sets the account's required actions.
func (r *accountsRig) pending(t *testing.T, id string, actions ...string) {
	t.Helper()
	_, rep := r.userRep(t, id)
	rep["requiredActions"] = append([]string{}, actions...)
	r.admin(t).must(http.StatusNoContent, http.MethodPut, "/users/"+id, rep)
	r.settle(t)
}

// groupRows are the group's rows in group_roles and group_roles_ext.
func (r *accountsRig) groupRows(t *testing.T, gid string) (builtin, ext []string) {
	t.Helper()
	db := r.roleDB(t)
	read := func(table string) []string {
		rows, err := db.QueryContext(t.Context(), `SELECT role FROM `+table+` WHERE group_id = ? ORDER BY role`, gid)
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
	return read("group_roles"), read("group_roles_ext")
}

// changeOutcome is the job's change step outcome.
func (r *accountsRig) changeOutcome(t *testing.T, jobID string) string {
	t.Helper()
	steps, err := r.ledger.ListSteps(t.Context(), jobID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if s.Name == accounts.StepChange {
			var o struct {
				Outcome string `json:"outcome"`
			}
			_ = json.Unmarshal(s.Result, &o)
			return o.Outcome
		}
	}
	return ""
}

// setRolesAs runs set_roles on id as the actor, through the fresh sign-in
// when asked, and returns the finished job.
func (r *accountsRig) setRolesAs(t *testing.T, id string, roles ...string) *jobs.Job {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"accountId": id, "roles": append([]string{}, roles...)})
	ans, pending, err := r.ask(t, r.actor, accounts.KindSetRoles, string(b), "")
	switch {
	case err != nil:
		t.Fatalf("set_roles %v: %v", roles, err)
	case pending != nil:
		return r.freshSignIn(t, r.cookie, pending, accounts.KindSetRoles, r.actor.Name, r.actorPw, r.actorOTP)
	case ans.Job == nil:
		t.Fatalf("set_roles %v: %+v", roles, ans)
	}
	return r.job(t, ans.Job.ID)
}

// readyNow1287 is identity ready.
type readyNow1287 struct{}

func (readyNow1287) Ready(context.Context) error { return nil }

// tc1287 is TC-1287-17, -23, -38, -39 and -40, over custom roles recorded
// first.
func (r *accountsRig) tc1287(t *testing.T) {
	r.customRoles(t)
	cid, _ := r.consoleRole(t, "viewer")

	// TC-1287-23: a group given [operator, custom] holds both at the Admin
	// API; the record splits them.
	gid := r.group1195(t, "TC1287 Family")
	succeeded(t, "set_group_role [operator custom]", r.setGroupRoles(t, gid, "operator", rRead1287))
	if got := r.groupMappings(t, gid); !slices.Equal(got, authz.RoleSet([]string{"operator", rRead1287})) {
		t.Errorf("TC-1287-23: G's mappings %v", got)
	}
	if b, e := r.groupRows(t, gid); !slices.Equal(b, []string{"operator"}) || !slices.Equal(e, []string{rRead1287}) {
		t.Errorf("TC-1287-23: group_roles %v, group_roles_ext %v", b, e)
	}

	// TC-1287-38: the custom mapping removed at the Admin API, as an older
	// release's check does, is put back by the sweep; a second sweep writes
	// nothing.
	_, rep := r.consoleRole(t, rRead1287)
	r.admin(t).must(http.StatusNoContent, http.MethodDelete, "/groups/"+gid+"/role-mappings/clients/"+cid, []any{rep})
	restored := func() int {
		n := 0
		for _, rec := range r.acctLog.Records() {
			if ev, _ := logkittest.Attr(rec, "event"); ev == "accounts.group_roles.restored" {
				n++
			}
		}
		return n
	}
	sweep := func() {
		t.Helper()
		s, err := accounts.NewStartSweep(accounts.StartSweepDeps{Lock: r.lock, ConsoleRoles: r.consoleRoleCheck, Groups: r.integrity,
			Record: r.groupRoles, Users: r.users, Designations: r.designations, Ready: readyNow1287{}, Now: time.Now,
			Log: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		s.PassEnded(t.Context(), 1)
		if err := s.Gate(t.Context()); err != nil {
			t.Fatalf("TC-1287-38: the sweep: %v", err)
		}
	}
	sweep()
	if got := r.groupMappings(t, gid); !slices.Contains(got, rRead1287) {
		t.Errorf("TC-1287-38: G's custom mapping not back: %v", got)
	}
	before := restored()
	sweep()
	if restored() != before {
		t.Error("TC-1287-38: the second sweep wrote")
	}

	// TC-1287-17 (CAP-G1): an account holding only rAcct1287, with
	// UPDATE_PASSWORD pending and directly in a group G17 that carries no
	// role, giving G17 operator (which neither G17 nor the account holds) is
	// refused own_gain, and nothing changes.
	g17 := r.group1195(t, "TC1287 Own gain")
	m, _ := r.member1195(t, "tc1287-member")
	r.mapRole(t, m, rAcct1287)
	r.pending(t, m, "UPDATE_PASSWORD")
	r.joinGroup(t, m, g17)
	mappings := r.groupMappings(t, g17)
	b0, e0 := r.groupRows(t, g17)
	if slices.Contains(mappings, "operator") || slices.Contains(b0, "operator") {
		t.Fatalf("TC-1287-17: G17 already carries operator: mappings %v, rows %v", mappings, b0)
	}
	by := authz.Person(authz.Subject{Sub: m, Roles: []string{rAcct1287}, Table: r.roleTable.Current()})
	j, err := r.runner.SubmitFor(t.Context(), by, accounts.KindSetGroupRole, accounts.GroupRoleSpec{GroupID: g17, Roles: []string{"operator"}},
		nil) // own_gain is decided before the fresh sign-in is read

	if err != nil {
		t.Fatalf("TC-1287-17: submit: %v", err)
	}
	if j = r.job(t, j.ID); j.Status != jobs.StatusFailed || j.Error != "You can't give yourself access. Ask another administrator." {
		t.Errorf("TC-1287-17: job %s %q, want own_gain", j.Status, j.Error)
	}
	if b, e := r.groupRows(t, g17); !slices.Equal(r.groupMappings(t, g17), mappings) || !slices.Equal(b, b0) || !slices.Equal(e, e0) {
		t.Errorf("TC-1287-17: G17 changed: mappings %v, rows %v %v", r.groupMappings(t, g17), b, e)
	}

	// TC-1287-39: two direct roles, then one.
	p, _ := r.member1195(t, "tc1287-person")
	succeeded(t, "set_roles [operator custom]", r.setRolesAs(t, p, "operator", rPriv1287))
	if got := authz.RoleSet(r.userClientRoles(t, p)); !slices.Equal(got, authz.RoleSet([]string{"operator", rPriv1287})) {
		t.Errorf("TC-1287-39: mappings %v", got)
	}
	f, err := r.ra.Facts(t.Context(), p)
	if err != nil || !slices.Contains(f.Roles, "operator") || !slices.Contains(f.Roles, rPriv1287) {
		t.Errorf("TC-1287-39: facts %+v, %v", f, err)
	}
	caps := authz.For(authz.Subject{Sub: p, Roles: f.Roles, Table: r.roleTable.Current()})
	for _, op := range []string{"app.deploy", "accounts.set_roles"} {
		if !caps.HasOp(authz.OperationNamed(op)) {
			t.Errorf("TC-1287-39: the union lacks %s", op)
		}
	}
	succeeded(t, "set_roles [viewer]", r.setRolesAs(t, p, "viewer"))
	if got := r.userClientRoles(t, p); !slices.Equal(got, []string{"viewer"}) {
		t.Errorf("TC-1287-39: after [viewer] %v", got)
	}

	// TC-1287-40: a designated role set, granted once the action is done.
	d, _ := r.member1195(t, "tc1287-designated")
	r.mapRole(t, d, "viewer")
	r.pending(t, d, "UPDATE_PASSWORD")
	j = r.setRolesAs(t, d, "viewer", rPriv1287)
	if j.Status != jobs.StatusSucceeded || r.changeOutcome(t, j.ID) != "designated" {
		t.Fatalf("TC-1287-40: job %s %q, change %q", j.Status, j.Error, r.changeOutcome(t, j.ID))
	}
	var console string
	var roles []byte
	if err := r.roleDB(t).QueryRowContext(t.Context(), `SELECT console_role, roles FROM designations WHERE sub = ?`, d).Scan(&console, &roles); err != nil ||
		console != "viewer" || string(roles) != `["`+rPriv1287+`","viewer"]` {
		t.Errorf("TC-1287-40: row %q %s (%v)", console, roles, err)
	}
	r.pending(t, d)
	g, err := r.runner.Submit(t.Context(), accounts.GrantKind, accounts.GrantSpec{AccountID: d}, "accounts.designation")
	if err != nil {
		t.Fatal(err)
	}
	succeeded(t, "TC-1287-40 the grant", r.job(t, g.ID))
	if got := authz.RoleSet(r.userClientRoles(t, d)); !slices.Equal(got, authz.RoleSet([]string{"viewer", rPriv1287})) {
		t.Errorf("TC-1287-40: mappings %v", got)
	}
	var n int
	if err := r.roleDB(t).QueryRowContext(t.Context(), `SELECT COUNT(*) FROM designations WHERE sub = ?`, d).Scan(&n); err != nil || n != 0 {
		t.Errorf("TC-1287-40: %d rows left (%v)", n, err)
	}
}
