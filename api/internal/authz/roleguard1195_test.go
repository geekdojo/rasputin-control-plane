package authz

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

// Roles on groups 2 (geekdojo/geekdojo-brain#1195): a group carries zero to
// many console roles; a person holds every role their own and their groups
// give, and access is the union of the bundles (D30).

// setsWorld is a, b administrators; m, own viewer, and n, no own role,
// both in G, which carries operator and viewer.
func setsWorld() *fakeAccounts {
	f := newFake(complete("a", "admin"), complete("b", "admin"), complete("m", "viewer"), complete("n", ""))
	f.groupRoles("G", []string{"operator", "viewer"}, "m", "n")
	return f
}

// TC-1195-01: Decision.Effects holds one entry per affected account, its
// HeldRoles before and after, members whose set doesn't change included; a
// refused change is a *Refusal and a zero Decision.
func TestTC1195_01_DecisionEffects(t *testing.T) {
	ov, v := []string{"operator", "viewer"}, []string{"viewer"}
	for _, c := range []struct {
		name string
		ch   RoleChange
		want []Effect
	}{
		{"set_roles", RoleChange{Target: "m", Op: OpSetRole, Role: "operator", Fresh: true},
			[]Effect{{Sub: "m", Before: ov, After: ov}}},
		{"set_groups", RoleChange{Target: "n", Op: OpSetGroups, Groups: []string{}},
			[]Effect{{Sub: "n", Before: ov, After: []string{}}}},
		{"set_group_role add", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"admin", "operator", "viewer"}, Fresh: true},
			[]Effect{{Sub: "m", Before: ov, After: []string{"admin", "operator", "viewer"}}, {Sub: "n", Before: ov, After: []string{"admin", "operator", "viewer"}}}},
		{"set_group_role remove one of two", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: v},
			[]Effect{{Sub: "m", Before: ov, After: v}, {Sub: "n", Before: ov, After: v}}},
		{"set_group_role replace", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"operator"}},
			[]Effect{{Sub: "m", Before: ov, After: ov}, {Sub: "n", Before: ov, After: []string{"operator"}}}},
		{"set_group_role clear", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{}},
			[]Effect{{Sub: "m", Before: ov, After: v}, {Sub: "n", Before: ov, After: []string{}}}},
		{"delete_group", RoleChange{Op: OpDeleteGroup, Group: "G"},
			[]Effect{{Sub: "m", Before: ov, After: v}, {Sub: "n", Before: ov, After: []string{}}}},
	} {
		var rec recorder
		d, err := guard(t, setsWorld()).Change(t.Context(), "a", c.ch, rec.apply)
		if err != nil || d.Kind != Apply {
			t.Fatalf("TC-1195-01 %s: %+v, %v", c.name, d, err)
		}
		if !reflect.DeepEqual(d.Effects, c.want) || !reflect.DeepEqual(rec.got.Effects, c.want) {
			t.Errorf("TC-1195-01 %s: effects %+v (apply saw %+v), want %+v", c.name, d.Effects, rec.got.Effects, c.want)
		}
	}
	var rec recorder
	d, err := guard(t, setsWorld()).Change(t.Context(), "a", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"auditor"}}, rec.apply)
	var r *Refusal
	if !errors.As(err, &r) || !zeroDecision(d) || rec.calls != 0 {
		t.Errorf("TC-1195-01 refused: %+v, %v, apply %d", d, err, rec.calls)
	}
}

// TC-1195-02: only an iam administrator may run accounts.set_group_role;
// an unknown or mis-cased role in the set is unknown_role before anything
// is applied; an empty set and a repeated preset are accepted; a group
// change naming a person's one Role is refused (F-1195-14).
func TestTC1195_02_KindAndUnknownRole(t *testing.T) {
	p := newPolicy(t, &fakeApps{})
	spec := []byte(`{"groupId":"G","roles":["viewer"]}`)
	if err := p.Authorize(t.Context(), "accounts.set_group_role", spec, adminSub); err != nil {
		t.Errorf("TC-1195-02 the administrator: %v", err)
	}
	for name, by := range map[string]Submitter{"operator": operatorSub, "viewer": viewerSub, "repair": repairSub} {
		if err := p.Authorize(t.Context(), "accounts.set_group_role", spec, by); err == nil {
			t.Errorf("TC-1195-02 %s was allowed", name)
		}
	}
	for _, roles := range [][]string{{"operator", "auditor"}, {"Admin"}} {
		var rec recorder
		_, err := guard(t, setsWorld()).Change(t.Context(), "a", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: roles, Fresh: true}, rec.apply)
		wantRefusal(t, "TC-1195-02", err, "unknown_role", "That role doesn't exist.")
		if rec.calls != 0 {
			t.Errorf("TC-1195-02 %v: apply ran", roles)
		}
	}
	for _, roles := range [][]string{{}, {"viewer", "viewer"}} {
		var rec recorder
		if d, err := guard(t, setsWorld()).Change(t.Context(), "a", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: roles}, rec.apply); err != nil ||
			d.Kind != Apply || rec.calls != 1 {
			t.Errorf("TC-1195-02 %v: %+v, %v, apply %d", roles, d, err, rec.calls)
		}
	}
	var rec recorder
	_, err := guard(t, setsWorld()).Change(t.Context(), "a", RoleChange{Op: OpSetGroupRole, Group: "G", Role: "operator", Fresh: true}, rec.apply)
	wantRefusal(t, "TC-1195-02 Role on a group", err, "unknown_change", "That change isn't supported.")
	if rec.calls != 0 {
		t.Error("TC-1195-02 Role on a group: apply ran")
	}
}

// subsets is every subset of the preset roles, in a fixed order.
func subsets() [][]string {
	var out [][]string
	for mask := range 1 << len(RoleNames()) {
		var s []string
		for i, r := range RoleNames() {
			if mask&(1<<i) != 0 {
				s = append(s, r)
			}
		}
		out = append(out, s)
	}
	return out
}

// TC-1195-27: HeldRoles over every own role and up to two groups, each
// carrying any subset of the presets, is the sorted union without
// duplicates, computed here independently; For over it equals For over
// TopRole of the same roles, because the preset bundles nest. Unknown and
// mis-cased names are dropped, and nil groups give the own role only.
func TestTC1195_27_HeldRoles(t *testing.T) {
	union := func(sets ...[]string) []string {
		seen := map[string]bool{}
		out := []string{}
		for _, s := range sets {
			for _, r := range s {
				if !seen[r] {
					seen[r] = true
					out = append(out, r)
				}
			}
		}
		slices.Sort(out)
		return out
	}
	n := 0
	for _, own := range []string{"", "viewer", "operator", "admin"} {
		o := roleList(own)
		if got := HeldRoles(o, nil); !slices.Equal(got, union(o)) {
			t.Errorf("TC-1195-27 own %q, nil groups: %v", own, got)
		}
		for _, g1 := range subsets() {
			for _, g2 := range append(subsets(), nil) {
				groups := []GroupFacts{{ID: "g1", Roles: g1}}
				if g2 != nil {
					groups = append(groups, GroupFacts{ID: "g2", Roles: g2})
				}
				got := HeldRoles(o, groups)
				if want := union(o, g1, g2); !slices.Equal(got, want) {
					t.Errorf("TC-1195-27 own %q, %v %v: %v, want %v", own, g1, g2, got, want)
				}
				top, _ := TopRole(got)
				if For(Subject{Sub: "x", Roles: got}) != For(Subject{Sub: "x", Roles: roleList(string(top))}) {
					t.Errorf("TC-1195-27 own %q, %v %v: For differs from the top role's", own, g1, g2)
				}
				n++
			}
		}
	}
	if n != 4*8*9 {
		t.Errorf("TC-1195-27: %d combinations", n)
	}
	if got := HeldRoles([]string{"auditor", "Admin"}, []GroupFacts{{ID: "g", Roles: []string{"VIEWER", "operator", "auditor"}}}); !slices.Equal(got, []string{"operator"}) {
		t.Errorf("TC-1195-27 odd names: %v", got)
	}
}

// TC-1195-28: raisesRoles is a gained privileged role that also gains a
// capability; RaisesPrivilege's set_roles case agrees with the guard's own
// judgement for every preset own role and every group set.
func TestTC1195_28_RaisesRoles(t *testing.T) {
	for _, c := range []struct {
		before, after []string
		want          bool
	}{
		{[]string{}, []string{"operator"}, true},
		{[]string{"viewer"}, []string{"operator", "viewer"}, true},
		{[]string{"operator"}, []string{"admin", "operator"}, true},
		{[]string{}, []string{"admin"}, true},
		{[]string{}, []string{"viewer"}, false},
		{[]string{"admin"}, []string{"admin", "operator"}, false},
		{[]string{"admin"}, []string{"operator"}, false},
		{[]string{"operator", "viewer"}, []string{"viewer"}, false},
		{[]string{}, []string{}, false},
	} {
		if got := raisesRoles(c.before, c.after); got != c.want {
			t.Errorf("TC-1195-28 %v to %v: %v, want %v", c.before, c.after, got, c.want)
		}
	}
	for _, own := range []string{"", "viewer", "operator", "admin"} {
		for _, gr := range subsets() {
			for _, to := range []string{"", "viewer", "operator", "admin"} {
				f := newFake(complete("a", "admin"), complete("z", "admin"), complete("t", own))
				f.groupRoles("G", gr, "t")
				facts, err := f.Facts(t.Context(), "t")
				if err != nil {
					t.Fatal(err)
				}
				var rec recorder
				d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "t", Op: OpSetRole, Role: to, Fresh: true}, rec.apply)
				if err != nil {
					t.Fatalf("TC-1195-28 own %q, G %v, to %q: %v", own, gr, to, err)
				}
				if got := RaisesPrivilege(facts, RoleChange{Op: OpSetRole, Role: to}); got != d.Raises {
					t.Errorf("TC-1195-28 own %q, G %v, to %q: RaisesPrivilege %v, the guard %v", own, gr, to, got, d.Raises)
				}
			}
		}
	}
}
