package accounts

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// While the role table is degraded (geekdojo/geekdojo-brain#1290): every
// role-mapping step is refused at the guard and writes nothing, and the
// start sweep's existing door holds every account request.

// TC-1290-40: set_roles, set_group_role and grant_waiting each fail at their
// change step with roles_unavailable's sentence under a degraded guard
// table; no console or group role is written, the group-role record is
// unchanged, and no designation is chosen, confirmed or cleared.
func TestChanges_TC1290_40_DegradedStepsWriteNothing(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	help := rA1288
	c.done("bob", "bob@example.invalid", "admin", help)
	g := c.groupWith(t, "G")
	c.setRoles(g, "operator", help)
	if err := c.groupRoles.Set(t.Context(), g, []string{"operator", help}); err != nil {
		t.Fatal(err)
	}
	c.done("wait", "wait@example.invalid")
	if err := c.designations.Designate(t.Context(), Designation{Sub: "wait", ConsoleRole: "operator", Roles: []string{"operator"},
		Reason: ReasonWaiting}); err != nil {
		t.Fatal(err)
	}
	bobBefore, bobHas := c.designation(t, "bob")
	waitBefore, _ := c.designation(t, "wait")
	recordBefore := c.record(t)
	if err := c.roles.Replace(authz.BuiltinRoleTable()); err != nil {
		t.Fatal(err)
	}
	writes := func() []string {
		return c.log.only("remove-console", "add-console", "group-add", "group-remove", "choose-roles", "choose:", "withdraw", "clear")
	}
	before := len(writes())
	for name, run := range map[string]func() result{
		"set_roles": func() result {
			return c.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "bob", Roles: []string{"viewer"}}, true, "")
		},
		"set_group_role": func() result { return c.setGroupRoleJob(t, g, true, "operator") },
		"grant_waiting":  func() result { return c.grantWaiting(t, "wait", true) },
	} {
		r := run()
		s := r.step(StepChange)
		if r.job.Status != jobs.StatusFailed || r.job.Error != authz.SentenceRolesUnavailable || s == nil || s.Status != jobs.StepFailed {
			t.Errorf("TC-1290-40 %s: %s %q, step %+v", name, r.job.Status, r.job.Error, s)
		}
	}
	if w := writes(); len(w) != before {
		t.Errorf("TC-1290-40: writes %v", w[before:])
	}
	if got := c.rolesOf(g); !slices.Equal(got, slices.Sorted(slices.Values([]string{"operator", help}))) {
		t.Errorf("TC-1290-40: group roles %v", got)
	}
	if got := c.record(t); !reflect.DeepEqual(got, recordBefore) {
		t.Errorf("TC-1290-40: record %v, was %v", got, recordBefore)
	}
	if after, has := c.designation(t, "bob"); has != bobHas || !reflect.DeepEqual(after, bobBefore) {
		t.Errorf("TC-1290-40: bob's designation %+v, was %+v", after, bobBefore)
	}
	if after, _ := c.designation(t, "wait"); !reflect.DeepEqual(after, waitBefore) {
		t.Errorf("TC-1290-40: the waiting row %+v, was %+v", after, waitBefore)
	}
}

// TC-1290-42: a real ConsoleRoleIntegrity over a degraded table, inside a
// real StartSweep with identity ready: a pass end leaves the gate
// ErrAccountsUpdateFailed, and GatedRequests refuses set_roles,
// set_group_role and a batch holding set_roles without calling Next. Once
// a whole table is in and a further pass ends, the gate opens.
func TestStartSweep_TC1290_42_DegradedDoorHolds(t *testing.T) {
	rr := newConsoleRoleRig(t, authz.RoleNames(), authz.BuiltinRoleTable())
	calls := &sweepCalls{}
	record, err := OpenGroupRoles(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = record.Close() })
	log, _ := logkittest.New()
	sweep, err := NewStartSweep(StartSweepDeps{Lock: &sync.Mutex{}, ConsoleRoles: rr.c, Groups: &sweepCheck{name: "group_roles", log: calls, ok: true},
		Record: record, Users: &sweepGroups{log: calls}, Designations: &sweepDes{log: calls}, Ready: &sweepReady{},
		Now: steppedNow(time.Unix(1000, 0), time.Millisecond), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	sweep.PassEnded(t.Context(), 1)
	if err := sweep.Gate(t.Context()); !errors.Is(err, ErrAccountsUpdateFailed) {
		t.Fatalf("TC-1290-42 gate %v, want ErrAccountsUpdateFailed", err)
	}
	next := &recNext{}
	gr := GatedRequests{Next: next, Sweep: sweep}
	spec := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	setRoles := RequestInput{Kind: KindSetRoles, Spec: spec(RoleSpec{AccountID: "bob", Roles: []string{"viewer"}})}
	setGroup := RequestInput{Kind: KindSetGroupRole, Spec: spec(GroupRoleSpec{GroupID: "g", Roles: []string{"operator"}})}
	grant := RequestInput{Kind: KindGrantAccess, Spec: spec(AccountSpec{AccountID: "bob"})}
	for name, err := range map[string]error{
		"set_roles":      func() error { _, e := gr.Request(t.Context(), adminSubmitter, "sid", setRoles); return e }(),
		"set_group_role": func() error { _, e := gr.Request(t.Context(), adminSubmitter, "sid", setGroup); return e }(),
		"batch": func() error {
			_, e := gr.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{grant, setRoles}, "")
			return e
		}(),
	} {
		if !errors.Is(err, ErrAccountsUpdateFailed) {
			t.Errorf("TC-1290-42 %s: %v", name, err)
		}
	}
	if next.n != 0 {
		t.Errorf("TC-1290-42: Next called %d times while degraded", next.n)
	}
	if err := rr.roles.Replace(authz.NewRoleTable(nil)); err != nil {
		t.Fatal(err)
	}
	sweep.PassEnded(t.Context(), 2)
	if err := sweep.Gate(t.Context()); err != nil {
		t.Errorf("TC-1290-42 after recovery: gate %v", err)
	}
	if _, err := gr.Request(t.Context(), adminSubmitter, "sid", setRoles); err != nil || next.n != 1 {
		t.Errorf("TC-1290-42 after recovery: %v, Next %d", err, next.n)
	}
}

// TC-1290-41: POST /api/jobs's path (Runner.SubmitOperatorSpec, which
// handleCreateJob calls with the raw spec) creates a set_group_role job
// under a degraded guard table, and it ends failed at its change step with
// roles_unavailable's sentence: the group keeps operator and the custom
// role. The same route's 400 account_change_route for set_roles, with no
// job, is TC-1020-11's (api/accounts_1020_test.go), unchanged.
func TestChanges_TC1290_41_OperatorSpecStripsNothing(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	g := c.groupWith(t, "G")
	c.setRoles(g, "operator", rA1288)
	if err := c.roles.Replace(authz.BuiltinRoleTable()); err != nil {
		t.Fatal(err)
	}
	r := c.operatorSpec(t, adminSubmitter, KindSetGroupRole, `{"groupId":"`+g+`","roles":["operator"]}`)
	if s := r.step(StepChange); r.job.Status != jobs.StatusFailed || r.job.Error != authz.SentenceRolesUnavailable || s == nil || s.Status != jobs.StepFailed {
		t.Errorf("TC-1290-41: %s %q, step %+v", r.job.Status, r.job.Error, s)
	}
	if got := c.rolesOf(g); !slices.Equal(got, slices.Sorted(slices.Values([]string{"operator", rA1288}))) || len(c.roleWrites()) != 0 {
		t.Errorf("TC-1290-41: group roles %v, writes %v", got, c.roleWrites())
	}
}
