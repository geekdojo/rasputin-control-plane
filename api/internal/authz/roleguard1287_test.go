package authz

import (
	"slices"
	"sync"
	"testing"
)

// geekdojo/geekdojo-brain#1287: several direct roles, groups carrying any
// role, and the guard's one vocabulary through the role table.

const (
	// rAcct carries the Accounts operations an actor needs and none of
	// Operator's; rPriv a privileged operation Operator lacks; rRead read
	// operations only; rOther is an ID no table here holds.
	rAcct  = "r-aaaaaaaaaaaa"
	rPriv  = "r-cccccccccccc"
	rRead  = "r-dddddddddddd"
	rOther = "r-bbbbbbbbbbbb"
)

func opsNamed(names ...string) []Operation {
	out := make([]Operation, 0, len(names))
	for _, n := range names {
		o := OperationNamed(n)
		if o == 0 {
			panic("no operation " + n)
		}
		out = append(out, o)
	}
	return out
}

// table1287 is the custom roles the cases use.
func table1287() *RoleTable {
	return NewRoleTable([]RoleDef{
		{ID: rAcct, Name: "Accounts", Ops: opsNamed("accounts.read", "accounts.set_roles", "accounts.set_groups", "accounts.set_group_role",
			"accounts.disable")},
		{ID: rPriv, Name: "Privileged", Ops: opsNamed("accounts.set_roles")},
		{ID: rRead, Name: "Reader", Ops: opsNamed("jobs.read", "nodes.read")},
	})
}

func guardOn(t *testing.T, f *fakeAccounts, tab *RoleTable) *RoleGuard {
	t.Helper()
	roles, err := NewRoles(tab)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewRoleGuard(f, &sync.Mutex{}, roles)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func withRoles(sub string, roles ...string) AccountFacts {
	return AccountFacts{Sub: sub, Name: sub, Username: sub, Roles: roles, Enabled: true}
}

// TC-1287-10: a role is allowed when the table holds it; an ID it lacks and
// "" are refused unknown_role, and under a degraded table a custom ID is
// too; apply never runs on a refusal. set_roles and set_group_role alike.
func TestRoleGuard_TC1287_10_VocabularyThroughTheTable(t *testing.T) {
	for _, c := range []struct {
		name  string
		tab   *RoleTable
		roles []string
		want  string
	}{
		{"the table's role", table1287(), []string{rRead}, ""},
		{"an ID not in the table", table1287(), []string{rOther}, "unknown_role"},
		{"the empty name", table1287(), []string{""}, "unknown_role"},
		{"a custom ID under a degraded table", BuiltinRoleTable(), []string{rRead}, "unknown_role"},
	} {
		for _, op := range []Op{OpSetRole, OpSetGroupRole} {
			f := newFake(complete("adm", "admin"), complete("bob", "viewer")).group("g", "", "bob")
			g := guardOn(t, f, c.tab)
			ch := RoleChange{Op: op, Roles: c.roles, Fresh: true}
			if op == OpSetRole {
				ch.Target = "bob"
			} else {
				ch.Group = "g"
			}
			var rec recorder
			_, err := g.Change(t.Context(), "adm", ch, rec.apply)
			if refusalCode(err) != c.want || (c.want != "" && rec.calls != 0) {
				t.Errorf("%s, op %d: %v, apply %d", c.name, op, err, rec.calls)
			}
		}
	}
}

// TC-1287-11: the actor's right is read through the table: a custom role
// carrying accounts.set_roles decides; one lacking it is not_permitted, and
// so is the first under a degraded table.
func TestRoleGuard_TC1287_11_ActorsRight(t *testing.T) {
	for _, c := range []struct {
		name  string
		actor string
		tab   *RoleTable
		want  string
	}{
		{"a custom role with the right", rAcct, table1287(), ""},
		{"a custom role without it", rRead, table1287(), "not_permitted"},
		{"the right under a degraded table", rAcct, BuiltinRoleTable(), "not_permitted"},
	} {
		f := newFake(withRoles("act", c.actor), complete("bob", "operator"))
		var rec recorder
		_, err := guardOn(t, f, c.tab).Change(t.Context(), "act", RoleChange{Target: "bob", Op: OpSetRole, Roles: []string{"viewer"}}, rec.apply)
		if refusalCode(err) != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// TC-1287-12: a raise is a set comparison. The expectations are frozen
// literals: Viewer to Operator and Operator to Administrator raise; an
// Administrator gaining Operator, or anyone gaining Viewer, doesn't; a custom
// role with a privileged operation raises and one with read operations only
// doesn't. A raise without a fresh sign-in is refused fresh_signin.
func TestRoleGuard_TC1287_12_RaiseOverSets(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after []string
		raises        bool
	}{
		{"viewer to operator", []string{"viewer"}, []string{"operator"}, true},
		{"operator to admin", []string{"operator"}, []string{"admin"}, true},
		{"admin gains operator", []string{"admin"}, []string{"admin", "operator"}, false},
		{"operator gains viewer", []string{"operator"}, []string{"operator", "viewer"}, false},
		{"viewer gains a privileged custom role", []string{"viewer"}, []string{"viewer", rPriv}, true},
		{"viewer gains a read-only custom role", []string{"viewer"}, []string{"viewer", rRead}, false},
	} {
		f := newFake(complete("adm", "admin"), withRoles("bob", c.before...), complete("other", "admin"))
		g := guardOn(t, f, table1287())
		var rec recorder
		d, err := g.Change(t.Context(), "adm", RoleChange{Target: "bob", Op: OpSetRole, Roles: c.after, Fresh: true}, rec.apply)
		if err != nil || d.Raises != c.raises {
			t.Errorf("%s: raises %v (%v), want %v", c.name, d.Raises, err, c.raises)
		}
		_, err = g.Change(t.Context(), "adm", RoleChange{Target: "bob", Op: OpSetRole, Roles: c.after}, rec.apply)
		if refused := refusalCode(err) == CodeFreshSignIn; refused != c.raises {
			t.Errorf("%s without a fresh sign-in: %v", c.name, err)
		}
	}
}

// TC-1287-15: a change that gives its actor an operation they don't hold is
// refused own_gain, by every path, and apply never runs: set_roles on
// oneself applied and designated, set_groups joining a group with a role,
// set_group_role on a group of one's own, and grant_waiting, which the
// guard decides as set_roles on oneself at a fresh sign-in.
func TestRoleGuard_TC1287_15_OwnGain(t *testing.T) {
	pending := withRoles("act", rAcct)
	pending.RequiredActionPending = true
	for _, c := range []struct {
		name  string
		actor AccountFacts
		ch    RoleChange
	}{
		{"set_roles on oneself", withRoles("act", rAcct), RoleChange{Target: "act", Op: OpSetRole, Roles: []string{rAcct, "operator"}}},
		{"set_roles on oneself, designated", pending, RoleChange{Target: "act", Op: OpSetRole, Roles: []string{rAcct, "operator"}, Fresh: true}},
		{"set_groups joining a group with a role", withRoles("act", rAcct), RoleChange{Target: "act", Op: OpSetGroups, Groups: []string{"ops"}}},
		{"set_group_role on one's own group", withRoles("act", rAcct), RoleChange{Op: OpSetGroupRole, Group: "mine", Roles: []string{"operator"}}},
		{"grant_waiting on oneself", pending, RoleChange{Target: "act", Op: OpSetRole, Roles: []string{"operator"}, Fresh: true}},
	} {
		f := newFake(c.actor, complete("adm", "admin")).group("ops", "operator").group("mine", "", "act")
		var rec recorder
		_, err := guardOn(t, f, table1287()).Change(t.Context(), "act", c.ch, rec.apply)
		var r *Refusal
		if refusalCode(err) != CodeOwnGain || rec.calls != 0 {
			t.Errorf("%s: %v, apply %d", c.name, err, rec.calls)
			continue
		}
		r = err.(*Refusal)
		if r.Sentence != "You can't give yourself access. Ask another administrator." {
			t.Errorf("%s: sentence %q", c.name, r.Sentence)
		}
	}
}

// TC-1287-16: the paths own_gain allows. Removing one of one's own roles,
// an Administrator adding viewer to themselves, and setting a group's role
// where the actor isn't a member are allowed; disabling oneself is refused
// own_account_disable, not own_gain.
func TestRoleGuard_TC1287_16_AllowedPaths(t *testing.T) {
	for _, c := range []struct {
		name, by string
		ch       RoleChange
		want     string
	}{
		{"removing one's own role", "act", RoleChange{Target: "act", Op: OpSetRole, Roles: []string{rAcct}}, ""},
		{"an administrator adding viewer", "adm", RoleChange{Target: "adm", Op: OpSetRole, Roles: []string{"admin", "viewer"}}, ""},
		{"another group's role", "act", RoleChange{Op: OpSetGroupRole, Group: "theirs", Roles: []string{"operator"}, Fresh: true}, ""},
		{"disabling oneself", "act", RoleChange{Target: "act", Op: OpDisable}, "own_account_disable"},
	} {
		f := newFake(withRoles("act", rAcct, "viewer"), complete("adm", "admin"), complete("adm2", "admin"), complete("bob", "viewer")).
			group("theirs", "", "bob")
		var rec recorder
		_, err := guardOn(t, f, table1287()).Change(t.Context(), c.by, c.ch, rec.apply)
		if refusalCode(err) != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// TC-1287-18: a custom role never counts as Administrator. The last
// enabled Administrator, who also holds a custom role carrying every
// assignable operation, is refused last_admin for set_roles [that role].
func TestRoleGuard_TC1287_18_LastAdminWithCustomRoles(t *testing.T) {
	var all []Operation
	for _, o := range assignableOps.Operations() {
		all = append(all, o.No)
	}
	tab := NewRoleTable([]RoleDef{{ID: rAcct, Name: "Everything", Ops: all}})
	f := newFake(withRoles("adm", "admin", rAcct))
	var rec recorder
	_, err := guardOn(t, f, tab).Change(t.Context(), "adm", RoleChange{Target: "adm", Op: OpSetRole, Roles: []string{rAcct}, Fresh: true}, rec.apply)
	if refusalCode(err) != "last_admin" || rec.calls != 0 {
		t.Errorf("%v, apply %d", err, rec.calls)
	}
}

// TC-1287-19: effects are read through the table's Held: a role a group
// carries that the table lacks appears in neither side.
func TestRoleGuard_TC1287_19_EffectsThroughHeld(t *testing.T) {
	tab := NewRoleTable([]RoleDef{{ID: rAcct, Name: "A", Ops: opsNamed("jobs.read")}})
	f := newFake(complete("adm", "admin"), withRoles("bob", "viewer", rAcct)).groupRoles("g", []string{rOther}, "bob")
	var rec recorder
	d, err := guardOn(t, f, tab).Change(t.Context(), "adm", RoleChange{Target: "bob", Op: OpSetGroups}, rec.apply)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{rAcct, "viewer"}
	if len(d.Effects) != 1 || !slices.Equal(d.Effects[0].Before, want) || !slices.Equal(d.Effects[0].After, want) {
		t.Errorf("effects %+v, want before and after %v", d.Effects, want)
	}
}

// TC-1287-20 (the guard's part): a designated set_roles carries the own
// roles the new set keeps, and the one effect of applying them at once; when
// the new set keeps every own role there is nothing to apply.
func TestRoleGuard_TC1287_20_KeepThenDesignate(t *testing.T) {
	const rOld = "r-eeeeeeeeeeee"
	tab := NewRoleTable([]RoleDef{
		{ID: rPriv, Name: "Privileged", Ops: opsNamed("accounts.set_roles")},
		{ID: rOld, Name: "Old", Ops: opsNamed("jobs.read")},
	})
	for _, c := range []struct {
		name    string
		own     []string
		keep    []string
		applied []Effect
	}{
		{"an own role dropped", []string{"viewer", rOld}, []string{"viewer"},
			[]Effect{{Sub: "bob", Before: []string{rOld, "viewer"}, After: []string{"viewer"}}}},
		{"every own role kept", []string{"viewer"}, []string{"viewer"}, nil},
	} {
		bob := withRoles("bob", c.own...)
		bob.RequiredActionPending = true
		f := newFake(complete("adm", "admin"), bob)
		var rec recorder
		d, err := guardOn(t, f, tab).Change(t.Context(), "adm",
			RoleChange{Target: "bob", Op: OpSetRole, Roles: []string{"viewer", rPriv}, Fresh: true}, rec.apply)
		if err != nil || d.Kind != Designate {
			t.Fatalf("%s: %+v %v, want Designate", c.name, d, err)
		}
		if !slices.Equal(d.Keep, c.keep) || len(d.Applied) != len(c.applied) {
			t.Errorf("%s: keep %v applied %+v, want %v %+v", c.name, d.Keep, d.Applied, c.keep, c.applied)
			continue
		}
		for i, e := range c.applied {
			if d.Applied[i].Sub != e.Sub || !slices.Equal(d.Applied[i].Before, e.Before) || !slices.Equal(d.Applied[i].After, e.After) {
				t.Errorf("%s: applied %+v, want %+v", c.name, d.Applied[i], e)
			}
		}
	}
}

// TC-1287-26 (the authz part): BuiltinCover reads only the built-in IDs, so
// a custom role's operations never name a built-in role.
func TestBuiltinCover_TC1287_26(t *testing.T) {
	for _, c := range []struct {
		roles []string
		want  string
	}{
		{[]string{"operator", rRead}, "operator"},
		{[]string{"viewer", "operator"}, "operator"},
		{[]string{rRead}, ""},
		{[]string{"admin", "viewer"}, "admin"},
		{nil, ""},
	} {
		if got := BuiltinCover(c.roles); got != c.want {
			t.Errorf("BuiltinCover(%v) = %q, want %q", c.roles, got, c.want)
		}
	}
}
