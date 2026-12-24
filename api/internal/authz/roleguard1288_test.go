package authz

import (
	"fmt"
	"testing"
)

// geekdojo/geekdojo-brain#1288: the last administrator rule counts holders
// of the built-in Administrator by its fixed ID, with the new sentence, and
// never a custom role however many operations it carries.

// sentence1288 is the refusal's exact words (roles.md §5).
const sentence1288 = "This would leave nobody with the Administrator role. Give it to someone else first."

// rAll is a custom role carrying every assignable operation.
const rAll = "r-a11a11a11a11"

// tableAll is a table holding rAll.
func tableAll() *RoleTable {
	var all []Operation
	for _, o := range assignableOps.Operations() {
		all = append(all, o.No)
	}
	return NewRoleTable([]RoleDef{{ID: rAll, Name: "Everything", Ops: all}})
}

// onlyThroughG is the world where y is the only enabled Administrator,
// holding it only through group G, and a, the actor, holds rAll only.
func onlyThroughG() *fakeAccounts {
	return newFake(withRoles("a", rAll), complete("y", "")).group("G", "admin", "y")
}

// TC-1288-01: each §5 change that leaves no enabled holder of admin, whose
// only holder holds it through a group, is refused last_admin with the new
// sentence, and nothing is applied. set_roles on that holder to [] leaves
// them holding admin through G, so it takes no Administrator away and is
// applied; set_roles' refusal is TC-1288-02's direct holder.
func TestRoleGuard_TC1288_01_LastAdminThroughAGroup(t *testing.T) {
	f := onlyThroughG()
	own := RoleChange{Target: "y", Op: OpSetRole, Roles: []string{}, Fresh: true}
	n := 0
	if d, err := guardOn(t, f, tableAll()).Change(t.Context(), "a", own, countApply(f, own, &n)); err != nil || n != 1 ||
		len(d.Effects) != 1 || !HoldsAdministrator(d.Effects[0].After) {
		t.Errorf("TC-1288-01 set_roles []: %+v, %v, apply %d; want applied, admin kept through G", d, err, n)
	}
	for _, ch := range []RoleChange{
		{Target: "y", Op: OpSetGroups, Groups: []string{}, Fresh: true},
		{Op: OpSetGroupRole, Group: "G", Roles: []string{"operator"}, Fresh: true},
		{Op: OpDeleteGroup, Group: "G", Fresh: true},
		{Target: "y", Op: OpDisable, Fresh: true},
		{Target: "y", Op: OpDelete, Fresh: true},
	} {
		f := onlyThroughG()
		n := 0
		_, err := guardOn(t, f, tableAll()).Change(t.Context(), "a", ch, countApply(f, ch, &n))
		wantRefusal(t, fmt.Sprintf("TC-1288-01 op %d", ch.Op), err, "last_admin", sentence1288)
		if n != 0 {
			t.Errorf("TC-1288-01 op %d: apply ran %d times", ch.Op, n)
		}
	}
}

// TC-1288-02: the only enabled holder of admin, holding it directly, set to
// [operator] by itself or by another actor, is refused with the new
// sentence and nothing is applied.
func TestRoleGuard_TC1288_02_LastAdminDirect(t *testing.T) {
	for _, actor := range []string{"y", "a"} {
		f := newFake(withRoles("a", rAll), complete("y", "admin"))
		ch := RoleChange{Target: "y", Op: OpSetRole, Roles: []string{"operator"}, Fresh: true}
		n := 0
		_, err := guardOn(t, f, tableAll()).Change(t.Context(), actor, ch, countApply(f, ch, &n))
		wantRefusal(t, "TC-1288-02 by "+actor, err, "last_admin", sentence1288)
		if n != 0 {
			t.Errorf("TC-1288-02 by %s: apply ran", actor)
		}
	}
}

// TC-1288-03: an actor holding no Administrator, only rAll, can't disable
// the only holder (through G) or delete G.
func TestRoleGuard_TC1288_03_NonAdministratorActor(t *testing.T) {
	for _, ch := range []RoleChange{{Target: "y", Op: OpDisable}, {Op: OpDeleteGroup, Group: "G"}} {
		f := onlyThroughG()
		n := 0
		_, err := guardOn(t, f, tableAll()).Change(t.Context(), "a", ch, countApply(f, ch, &n))
		wantRefusal(t, fmt.Sprintf("TC-1288-03 op %d", ch.Op), err, "last_admin", sentence1288)
		if n != 0 {
			t.Errorf("TC-1288-03 op %d: apply ran", ch.Op)
		}
	}
}

// TC-1288-04: b, enabled with rAll, doesn't count as an Administrator; a
// second enabled member of the Administrator group does; a disabled one
// doesn't.
func TestRoleGuard_TC1288_04_WhoCounts(t *testing.T) {
	ch := RoleChange{Target: "a", Op: OpDisable}
	for _, c := range []struct {
		name    string
		members []string
		m       *AccountFacts
		allowed bool
	}{
		{"only a, b holds every operation", []string{"a"}, nil, false},
		{"a second enabled member", []string{"a", "m"}, &AccountFacts{Sub: "m", Username: "m", Enabled: true}, true},
		{"a second, disabled member", []string{"a", "m"}, &AccountFacts{Sub: "m", Username: "m", Enabled: false}, false},
	} {
		accts := []AccountFacts{complete("a", ""), withRoles("b", rAll)}
		if c.m != nil {
			accts = append(accts, *c.m)
		}
		f := newFake(accts...).group("GA", "admin", c.members...)
		var rec recorder
		_, err := guardOn(t, f, tableAll()).Change(t.Context(), "b", ch, rec.apply)
		switch {
		case c.allowed && (err != nil || rec.calls != 1):
			t.Errorf("TC-1288-04 %s: %v, apply %d; want allowed", c.name, err, rec.calls)
		case !c.allowed:
			wantRefusal(t, "TC-1288-04 "+c.name, err, "last_admin", sentence1288)
		}
	}
}

// TC-1288-05: HoldsAdministrator matches the fixed ID admin exactly, never
// a mis-cased name, another built-in role or a custom role.
func TestHoldsAdministrator_TC1288_05(t *testing.T) {
	for _, c := range []struct {
		roles []string
		want  bool
	}{
		{[]string{"admin"}, true},
		{[]string{"viewer", "admin"}, true},
		{[]string{"admin", "r-000000000001"}, true},
		{[]string{}, false},
		{nil, false},
		{[]string{"Admin"}, false},
		{[]string{"administrator"}, false},
		{[]string{"operator"}, false},
		{[]string{rAll}, false},
	} {
		if got := HoldsAdministrator(c.roles); got != c.want {
			t.Errorf("TC-1288-05 %v: %v, want %v", c.roles, got, c.want)
		}
	}
}
