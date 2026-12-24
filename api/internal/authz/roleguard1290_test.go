package authz

import (
	"reflect"
	"testing"
)

// geekdojo/geekdojo-brain#1290: a person's or a group's roles are written
// whole, so the guard refuses those writes while the role table is degraded;
// and the role table names roles for display (Named) and describes the
// built-in ones.

// rHelp1290 is the custom role "Helpers" the cases use.
const rHelp1290 = "r-129012901290"

func table1290() *RoleTable {
	return NewRoleTable([]RoleDef{{ID: rHelp1290, Name: "Helpers", Description: "Day-to-day help", Ops: opsNamed("node.reboot", "alerts.read")}})
}

// rewrites1290 are the role-mapping writes (a) to (d) of TC-1290-38, each on
// a fresh fake.
func rewrites1290() []struct {
	name string
	f    *fakeAccounts
	ch   RoleChange
} {
	return []struct {
		name string
		f    *fakeAccounts
		ch   RoleChange
	}{
		{"(a) set_roles viewer on admin+custom", newFake(complete("adm", "admin"), withRoles("bob", "admin", rHelp1290)),
			RoleChange{Op: OpSetRole, Target: "bob", Roles: []string{"viewer"}, Fresh: true}},
		{"(b) set_roles none", newFake(complete("adm", "admin"), withRoles("bob", "admin", rHelp1290)),
			RoleChange{Op: OpSetRole, Target: "bob", Roles: []string{}, Fresh: true}},
		{"(c) set_group_role operator on operator+custom", newFake(complete("adm", "admin"), complete("bob", "")).groupRoles("g", []string{"operator", rHelp1290}, "bob"),
			RoleChange{Op: OpSetGroupRole, Group: "g", Roles: []string{"operator"}, Fresh: true}},
		{"(d) a raise without a fresh sign-in", newFake(complete("adm", "admin"), complete("bob", "viewer")),
			RoleChange{Op: OpSetRole, Target: "bob", Roles: []string{"admin"}, Fresh: false}},
	}
}

// TC-1290-38: on a degraded table each rewrite is refused roles_unavailable
// with its sentence, before effects and the raise, and apply never runs; the
// actor's right and unknown_role still come first.
func TestRoleGuard_TC1290_38_DegradedRefusesRewrites(t *testing.T) {
	for _, c := range rewrites1290() {
		var rec recorder
		_, err := guardOn(t, c.f, BuiltinRoleTable()).Change(t.Context(), "adm", c.ch, rec.apply)
		wantRefusal(t, "TC-1290-38 "+c.name, err, CodeRolesUnavailable, SentenceRolesUnavailable)
		if rec.calls != 0 {
			t.Errorf("TC-1290-38 %s: apply ran %d times", c.name, rec.calls)
		}
	}
	// Ordering: an actor lacking accounts.set_roles is not_permitted first.
	var rec recorder
	f := newFake(complete("op", "operator"), withRoles("bob", "admin", rHelp1290))
	_, err := guardOn(t, f, BuiltinRoleTable()).Change(t.Context(), "op", RoleChange{Op: OpSetRole, Target: "bob", Roles: []string{"viewer"}, Fresh: true}, rec.apply)
	if refusalCode(err) != "not_permitted" || rec.calls != 0 {
		t.Errorf("TC-1290-38 actor without the right: %v, apply %d", err, rec.calls)
	}
	// Ordering: a custom role in the set is still unknown_role (TC-1287-10).
	f = newFake(complete("adm", "admin"), complete("bob", "viewer"))
	_, err = guardOn(t, f, BuiltinRoleTable()).Change(t.Context(), "adm", RoleChange{Op: OpSetRole, Target: "bob", Roles: []string{rHelp1290}, Fresh: true}, rec.apply)
	if refusalCode(err) != "unknown_role" || rec.calls != 0 {
		t.Errorf("TC-1290-38 custom role in the set: %v, apply %d", err, rec.calls)
	}
}

// TC-1290-39: on a whole table the same rewrites (a) to (c) apply once; on a
// degraded table the other ops answer as on a whole one (never
// roles_unavailable), and define_role still answers roles_unavailable
// through decideRole.
func TestRoleGuard_TC1290_39_RefusalChangesNothingElse(t *testing.T) {
	for _, c := range rewrites1290()[:3] {
		var rec recorder
		d, err := guardOn(t, c.f, table1290()).Change(t.Context(), "adm", c.ch, rec.apply)
		if err != nil || rec.calls != 1 || d.Kind != Apply {
			t.Errorf("TC-1290-39 whole %s: %v, kind %v, apply %d", c.name, err, d.Kind, rec.calls)
		}
	}
	others := []RoleChange{
		{Op: OpSetGroups, Target: "bob", Groups: []string{"g"}, Fresh: true},
		{Op: OpDeleteGroup, Group: "g", Fresh: true},
		{Op: OpDisable, Target: "bob", Fresh: true},
		{Op: OpDelete, Target: "bob", Fresh: true},
	}
	answer := func(tab *RoleTable, ch RoleChange) (Kind, string, int) {
		f := newFake(complete("adm", "admin"), complete("bob", "viewer")).group("g", "operator")
		var rec recorder
		d, err := guardOn(t, f, tab).Change(t.Context(), "adm", ch, rec.apply)
		return d.Kind, refusalCode(err), rec.calls
	}
	for _, ch := range others {
		dk, dc, dn := answer(BuiltinRoleTable(), ch)
		wk, wc, wn := answer(NewRoleTable(nil), ch)
		if dc == CodeRolesUnavailable || dk != wk || dc != wc || dn != wn {
			t.Errorf("TC-1290-39 op %d degraded (%v, %q, %d), whole (%v, %q, %d)", ch.Op, dk, dc, dn, wk, wc, wn)
		}
	}
	f := newFake(complete("adm", "admin"))
	var rec recorder
	_, err := guardOn(t, f, BuiltinRoleTable()).Change(t.Context(), "adm",
		RoleChange{Op: OpDefineRole, Fresh: true, Ops: opsNamed("alerts.read")}, rec.apply)
	if refusalCode(err) != CodeRolesUnavailable || rec.calls != 0 {
		t.Errorf("TC-1290-39 define_role degraded: %v, apply %d", err, rec.calls)
	}
}

// TC-1290-27: Named is {ID, Name} in Roles order, unknown IDs left out, the
// built-in names only on a nil table, and empty, never nil, for no IDs.
func TestRoleTable_TC1290_27_Named(t *testing.T) {
	tab := NewRoleTable([]RoleDef{
		{ID: "r-bbbbbbbbbbbb", Name: "Zeta"}, {ID: rHelp1290, Name: "Helpers"},
	})
	ids := []string{"r-bbbbbbbbbbbb", "viewer", "r-gone00000000", rHelp1290, "admin"}
	want := []RoleName{{"admin", "Administrator"}, {"viewer", "Viewer"}, {rHelp1290, "Helpers"}, {"r-bbbbbbbbbbbb", "Zeta"}}
	if got := tab.Named(ids); !reflect.DeepEqual(got, want) {
		t.Errorf("TC-1290-27 Named = %v, want %v", got, want)
	}
	var none *RoleTable
	if got := none.Named(ids); !reflect.DeepEqual(got, []RoleName{{"admin", "Administrator"}, {"viewer", "Viewer"}}) {
		t.Errorf("TC-1290-27 nil table Named = %v", got)
	}
	if got := BuiltinRoleTable().Named([]string{rHelp1290, "operator"}); !reflect.DeepEqual(got, []RoleName{{"operator", "Operator"}}) {
		t.Errorf("TC-1290-27 degraded Named = %v", got)
	}
	for _, in := range [][]string{nil, {}} {
		if got := tab.Named(in); got == nil || len(got) != 0 {
			t.Errorf("TC-1290-27 Named(%#v) = %#v, want an empty non-nil slice", in, got)
		}
		if got := none.Named(in); got == nil || len(got) != 0 {
			t.Errorf("TC-1290-27 nil table Named(%#v) = %#v", in, got)
		}
	}
}

// TC-1290-35: Roles gives the built-in roles their descriptions on a nil
// table and on a loaded one; a custom role keeps its stored description.
func TestRoleTable_TC1290_35_BuiltinDescriptions(t *testing.T) {
	want := map[string]string{
		"admin":    "Changes anything, including accounts.",
		"operator": "Deploys and updates catalog apps, sets their secrets and runs system updates; sees the rest.",
		"viewer":   "Sees the cluster, changes nothing.",
	}
	var none *RoleTable
	for name, tab := range map[string]*RoleTable{"nil": none, "loaded": table1290(), "degraded": BuiltinRoleTable()} {
		for _, v := range tab.Roles() {
			if v.BuiltIn && v.Description != want[v.ID] {
				t.Errorf("TC-1290-35 %s %s: %q, want %q", name, v.ID, v.Description, want[v.ID])
			}
			if v.ID == rHelp1290 && v.Description != "Day-to-day help" {
				t.Errorf("TC-1290-35 %s custom: %q", name, v.Description)
			}
		}
	}
}
