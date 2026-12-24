package authz

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
)

// geekdojo/geekdojo-brain#1289: the custom roles' kinds and the guard's
// rules for adding, duplicating, editing and deleting a role.

const (
	// r1289 is the role the cases edit and delete, carrying jobs.read and
	// accounts.read; rEditor1289 carries accounts.edit_role and nothing a
	// case adds; rDefine1289 and rDelete1289 carry only their kind's
	// operation.
	r1289       = "r-128900000001"
	rEditor1289 = "r-128900000002"
	rDefine1289 = "r-128900000003"
	rDelete1289 = "r-128900000004"
	rDup1289    = "r-128900000005"
)

// table1289 is the cases' roles. rDup1289 is stored with 4000, a number
// this release doesn't know, and 138, which no role may carry.
func table1289() *RoleTable {
	return NewRoleTable([]RoleDef{
		{ID: r1289, Name: "Helpers", Ops: opsNamed("jobs.read", "accounts.read")},
		{ID: rEditor1289, Name: "Role editors", Ops: opsNamed("accounts.edit_role", "nodes.read")},
		{ID: rDefine1289, Name: "Role makers", Ops: opsNamed("accounts.define_role")},
		{ID: rDelete1289, Name: "Role removers", Ops: opsNamed("accounts.delete_role")},
		{ID: rDup1289, Name: "Odd", Ops: append(opsNamed("metrics.read"), 4000, 138)},
	})
}

// holderReads counts RoleHolders reads.
type holderReads struct {
	*fakeAccounts
	n int
}

func (h *holderReads) RoleHolders(ctx context.Context, id string) (RoleHolding, error) {
	h.n++
	return h.fakeAccounts.RoleHolders(ctx, id)
}

// decideCounting runs ch through g for actor, counting apply's runs.
func decideCounting(t *testing.T, g *RoleGuard, actor string, ch RoleChange) (Decision, int, error) {
	t.Helper()
	n := 0
	d, err := g.Change(t.Context(), actor, ch, func(context.Context, Decision) error { n++; return nil })
	return d, n, err
}

func refusalSentence(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Sentence
	}
	return ""
}

func refNos(refs []OperationRef) []Operation {
	out := []Operation{}
	for _, r := range refs {
		out = append(out, r.No)
	}
	return out
}

// TC-1289-01: the three kinds are control kinds whose operation is their
// own name; a Viewer and an Operator are refused all three, an
// Administrator allowed all three, and an account holding only a custom
// role with accounts.edit_role allowed edit and refused define and delete.
func TestKinds_TC1289_01(t *testing.T) {
	kinds := []string{"accounts.define_role", "accounts.edit_role", "accounts.delete_role"}
	for _, k := range kinds {
		if r, ok := kindTable[k]; !ok || r.shape != control || KindOperation(k) != OperationNamed(k) || KindOperation(k) == 0 {
			t.Errorf("%s: in table %v, shape %v, operation %d", k, ok, r.shape, KindOperation(k))
		}
	}
	p := newPolicy(t, &fakeApps{})
	tab := table1289()
	editor := Person(Subject{Sub: "s-editor", Roles: []string{rEditor1289}, Table: tab})
	spec := []byte(`{"roleId":"` + r1289 + `"}`)
	for _, k := range kinds {
		for name, by := range map[string]Submitter{"viewer": viewerSub, "operator": operatorSub} {
			if got := code(p.Authorize(t.Context(), k, spec, by)); got != CodeNotPermitted {
				t.Errorf("%s by %s: %q, want not_permitted", k, name, got)
			}
		}
		if err := p.Authorize(t.Context(), k, spec, adminSub); err != nil {
			t.Errorf("%s by admin: %v", k, err)
		}
		want := CodeNotPermitted
		if k == "accounts.edit_role" {
			want = ""
		}
		if got := code(p.Authorize(t.Context(), k, spec, editor)); got != want {
			t.Errorf("%s by the custom role's holder: %q, want %q", k, got, want)
		}
	}
}

// TC-1289-02: each role op is refused not_permitted, with apply never run,
// for an actor lacking its operation, and passes the right check for an
// actor holding only it; an op missing from changeOps is refused; the ops'
// values are pinned (ARCH-ID).
func TestRoleOps_TC1289_02(t *testing.T) {
	for op, want := range map[Op]Op{OpDefineRole: 10, OpEditRole: 11, OpDeleteRole: 12} {
		if op != want {
			t.Errorf("op %d, want %d", op, want)
		}
	}
	only := map[Op]string{OpDefineRole: rDefine1289, OpEditRole: rEditor1289, OpDeleteRole: rDelete1289}
	changes := map[Op]RoleChange{
		OpDefineRole: {Op: OpDefineRole, RoleID: "r-1289000000aa", Ops: []Operation{}},
		OpEditRole:   {Op: OpEditRole, RoleID: r1289, Ops: opsNamed("jobs.read")},
		OpDeleteRole: {Op: OpDeleteRole, RoleID: r1289},
	}
	for op, ch := range changes {
		f := newFake(withRoles("lacks", "operator"), withRoles("holds", only[op]))
		f.holders = map[string]RoleHolding{}
		g := guardOn(t, f, table1289())
		if _, n, err := decideCounting(t, g, "lacks", ch); refusalCode(err) != CodeNotPermitted || n != 0 {
			t.Errorf("op %d by an Operator: %v, apply ran %d", op, err, n)
		}
		if _, _, err := decideCounting(t, g, "holds", ch); refusalCode(err) == CodeNotPermitted {
			t.Errorf("op %d by a holder of only its operation: %v", op, err)
		}
	}
	saved := maps.Clone(changeOps)
	t.Cleanup(func() { changeOps = saved })
	delete(changeOps, OpEditRole)
	g := guardOn(t, newFake(withRoles("adm", "admin")), table1289())
	if _, n, err := decideCounting(t, g, "adm", changes[OpEditRole]); refusalCode(err) != CodeNotPermitted || n != 0 {
		t.Errorf("an Op missing from changeOps: %v, apply ran %d", err, n)
	}
}

// TC-1289-03: under a degraded table each role op is refused
// roles_unavailable with its sentence, and no holder is read.
func TestRoleOps_TC1289_03_Degraded(t *testing.T) {
	for _, ch := range []RoleChange{
		{Op: OpDefineRole, Ops: []Operation{}},
		{Op: OpEditRole, RoleID: r1289, Ops: []Operation{}},
		{Op: OpDeleteRole, RoleID: r1289},
	} {
		h := &holderReads{fakeAccounts: newFake(withRoles("adm", "admin"))}
		roles, err := NewRoles(BuiltinRoleTable())
		if err != nil {
			t.Fatal(err)
		}
		g, err := NewRoleGuard(h, &noLock{}, roles)
		if err != nil {
			t.Fatal(err)
		}
		_, n, err := decideCounting(t, g, "adm", ch)
		if refusalCode(err) != CodeRolesUnavailable || refusalSentence(err) != "Rasputin can't read the roles right now, so nothing was changed. Try again." ||
			n != 0 || h.n != 0 {
			t.Errorf("op %d: %v, apply %d, holder reads %d", ch.Op, err, n, h.n)
		}
		if _, err := g.Raises(t.Context(), RoleChange{Op: OpEditRole, RoleID: r1289, Ops: []Operation{}}); refusalCode(err) != CodeRolesUnavailable {
			t.Errorf("Raises under a degraded table: %v", err)
		}
	}
}

// noLock is a lock for a guard no case runs concurrently.
type noLock struct{}

func (noLock) Lock()   {}
func (noLock) Unlock() {}

// TC-1289-04 (the guard's half): an operation that isn't live and
// assignable is refused unknown_operation on define and edit, and every
// assignable operation is accepted.
func TestRoleOps_TC1289_04_Vocabulary(t *testing.T) {
	f := newFake(withRoles("adm", "admin"))
	f.holders = map[string]RoleHolding{}
	g := guardOn(t, f, table1289())
	for _, o := range []Operation{0, 24, 136, 138, 129, 4000, 65535} {
		for _, ch := range []RoleChange{{Op: OpDefineRole, Ops: []Operation{o}}, {Op: OpEditRole, RoleID: r1289, Ops: []Operation{o}}} {
			if _, n, err := decideCounting(t, g, "adm", ch); refusalCode(err) != CodeUnknownOperation ||
				refusalSentence(err) != "One of the chosen operations can't be given to a role, so nothing was changed." || n != 0 {
				t.Errorf("op %d with %d: %v, apply %d", ch.Op, o, err, n)
			}
		}
	}
	all := assignableOps.Operations()
	d, _, err := decideCounting(t, g, "adm", RoleChange{Op: OpDefineRole, Ops: refNos(all)})
	if err != nil || len(d.RoleAfter) != len(all) {
		t.Errorf("every assignable operation: %v, %d after", err, len(d.RoleAfter))
	}
}

// TC-1289-05 (the guard's half): a define with both operations and a
// source, or neither, is role_spec; an unknown source is unknown_role; a
// present empty set defines a role with no operations.
func TestRoleOps_TC1289_05_Spec(t *testing.T) {
	g := guardOn(t, newFake(withRoles("adm", "admin")), table1289())
	for name, c := range map[string]struct {
		ch   RoleChange
		code string
	}{
		"both":           {RoleChange{Op: OpDefineRole, Ops: []Operation{}, Source: "viewer"}, CodeRoleSpec},
		"neither":        {RoleChange{Op: OpDefineRole}, CodeRoleSpec},
		"unknown source": {RoleChange{Op: OpDefineRole, Source: "r-ffffffffffff"}, "unknown_role"},
		"edit with none": {RoleChange{Op: OpEditRole, RoleID: r1289}, CodeRoleSpec},
	} {
		if _, n, err := decideCounting(t, g, "adm", c.ch); refusalCode(err) != c.code || n != 0 {
			t.Errorf("%s: %v, want %s, apply %d", name, err, c.code, n)
		}
	}
	d, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpDefineRole, Ops: []Operation{}})
	if err != nil || n != 1 || d.Kind != Apply || len(d.RoleAfter) != 0 || d.RoleAfter == nil {
		t.Errorf("an empty set: %+v, %v, apply %d", d, err, n)
	}
}

// TC-1289-06 (the guard's half): an edit or a delete of a built-in role is
// refused builtin_role with its sentence, and apply never runs.
func TestRoleOps_TC1289_06_Builtin(t *testing.T) {
	g := guardOn(t, newFake(withRoles("adm", "admin")), table1289())
	for _, id := range RoleNames() {
		for _, ch := range []RoleChange{{Op: OpEditRole, RoleID: id, Ops: []Operation{}}, {Op: OpDeleteRole, RoleID: id}} {
			if _, n, err := decideCounting(t, g, "adm", ch); refusalCode(err) != CodeBuiltinRole || n != 0 ||
				refusalSentence(err) != "Built-in roles keep the operations Rasputin gives them. Duplicate this role to change it." {
				t.Errorf("op %d on %s: %v, apply %d", ch.Op, id, err, n)
			}
		}
	}
}

// TC-1289-08 (the guard's half): a duplicate of each built-in role carries
// exactly its operations; of a custom role, only its live, assignable ones.
func TestRoleOps_TC1289_08_Duplicate(t *testing.T) {
	g := guardOn(t, newFake(withRoles("adm", "admin")), table1289())
	tab := table1289()
	for _, src := range append(RoleNames(), rDup1289) {
		d, _, err := decideCounting(t, g, "adm", RoleChange{Op: OpDefineRole, Source: src})
		if err != nil || !slices.Equal(d.RoleAfter, tab.Gives([]string{src}).Operations()) {
			t.Errorf("duplicate of %s: %v, %v", src, err, d.RoleAfter)
		}
	}
	d, _, _ := decideCounting(t, g, "adm", RoleChange{Op: OpDefineRole, Source: rDup1289})
	if !slices.Equal(refNos(d.RoleAfter), opsNamed("metrics.read")) {
		t.Errorf("the custom copy holds %v, want metrics.read only", d.RoleAfter)
	}
}

// world1289 is TC-1289-13's: A holds r1289 directly; B through group G and
// Operator directly; C only through a waiting designation; adm is an
// administrator holding none of it.
func world1289() *fakeAccounts {
	f := newFake(withRoles("adm", "admin"), withRoles("A", r1289), withRoles("B", "operator"), withRoles("C", "viewer"))
	f.groupRoles("G", []string{r1289}, "B")
	f.holders = map[string]RoleHolding{r1289: {Direct: []string{"A"}, Groups: []GroupFacts{{ID: "G", Roles: []string{r1289}, Members: []string{"B"}}},
		Designated: map[string][]string{"C": {r1289, "viewer"}}}}
	return f
}

// TC-1289-13: an edit's effects are every current holder once, the direct
// holder and the group's member and not the waiting designation, each with
// its other roles' operations plus the role's set before and after.
func TestRoleEdit_TC1289_13_Effects(t *testing.T) {
	tab := table1289()
	g := guardOn(t, world1289(), tab)
	z := opsNamed("accounts.disable")
	d, _, err := decideCounting(t, g, "adm", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: z, Fresh: true})
	if err != nil {
		t.Fatal(err)
	}
	var subs []string
	for _, e := range d.Effects {
		subs = append(subs, e.Sub)
	}
	if !slices.Equal(subs, []string{"A", "B"}) {
		t.Fatalf("effects %v, want A and B", subs)
	}
	newSet := opSet(z)
	for _, e := range d.Effects {
		others := map[string][]string{"A": nil, "B": {"operator"}}[e.Sub]
		before := tab.Gives(append(slices.Clone(others), r1289)).Operations()
		after := tab.Gives(others).union(newSet).Operations()
		if !slices.Equal(e.OpsBefore, before) || !slices.Equal(e.OpsAfter, after) {
			t.Errorf("%s: before %v after %v", e.Sub, refNos(e.OpsBefore), refNos(e.OpsAfter))
		}
	}
	if b := d.Effects[1]; !slices.Contains(refNos(b.OpsAfter), OperationNamed("jobs.read")) {
		t.Errorf("B lost jobs.read, which Operator gives it: %v", refNos(b.OpsAfter))
	}
	if !slices.Equal(refNos(d.RoleBefore), opsNamed("jobs.read", "accounts.read")) || !slices.Equal(refNos(d.RoleAfter), z) {
		t.Errorf("role before %v after %v", d.RoleBefore, d.RoleAfter)
	}
}

// TC-1289-14 (F-1289-07): an actor holding the role directly, through a
// group, through their own waiting designation, or through a group only
// the record carries, is refused own_gain adding an operation they don't
// hold; adding one they hold through another role is allowed. An
// Administrator holding the role may add any operation to it (Bryce,
// 2026-12-24).
func TestRoleEdit_TC1289_14_OwnGain(t *testing.T) {
	add := opsNamed("jobs.read", "accounts.read", "accounts.disable")
	for name, set := range map[string]func(f *fakeAccounts){
		"directly": func(f *fakeAccounts) {
			f.facts["E"] = withRoles("E", rEditor1289, r1289)
			f.holders[r1289] = RoleHolding{Direct: []string{"E"}}
		},
		"through a group": func(f *fakeAccounts) {
			f.groupRoles("G", []string{r1289}, "E")
			f.holders[r1289] = RoleHolding{Groups: []GroupFacts{{ID: "G", Members: []string{"E"}}}}
		},
		"through a waiting designation": func(f *fakeAccounts) {
			f.holders[r1289] = RoleHolding{Designated: map[string][]string{"E": {r1289}}}
		},
		"through a group only the record carries": func(f *fakeAccounts) {
			f.groupRoles("G", nil, "E")
			f.holders[r1289] = RoleHolding{Groups: []GroupFacts{{ID: "G", Roles: []string{r1289}, Members: []string{"E"}}}}
		},
	} {
		f := newFake(withRoles("E", rEditor1289))
		f.holders = map[string]RoleHolding{}
		set(f)
		g := guardOn(t, f, table1289())
		_, n, err := decideCounting(t, g, "E", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: add, Fresh: true})
		if refusalCode(err) != CodeOwnGain || refusalSentence(err) != "You can't give yourself access. Ask another administrator." || n != 0 {
			t.Errorf("%s: %v, apply %d", name, err, n)
		}
		// nodes.read is the editor role's own.
		if _, n, err := decideCounting(t, g, "E", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: opsNamed("jobs.read", "nodes.read"), Fresh: true}); err != nil || n != 1 {
			t.Errorf("%s, adding an operation held already: %v, apply %d", name, err, n)
		}
	}
	// An Administrator holding the role adds an operation to it: allowed,
	// and with no other holder it raises nobody.
	f := newFake(withRoles("adm", "admin", r1289))
	f.holders = map[string]RoleHolding{r1289: {Direct: []string{"adm"}}}
	g := guardOn(t, f, table1289())
	d, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: add})
	if err != nil || n != 1 || d.Raises {
		t.Errorf("an Administrator holding the role: %+v, %v, apply %d", d, err, n)
	}
}

// TC-1289-15: an actor removing operations from a role they hold is
// allowed with no fresh mark, and holds fewer at their next request; the
// only administrator holding the role and Administrator may empty it, and
// the enabled administrators are not read.
func TestRoleEdit_TC1289_15_Removal(t *testing.T) {
	f := newFake(withRoles("E", rEditor1289, r1289))
	f.holders = map[string]RoleHolding{r1289: {Direct: []string{"E"}}}
	g := guardOn(t, f, table1289())
	keep := opsNamed("jobs.read")
	if d, n, err := decideCounting(t, g, "E", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: keep}); err != nil || n != 1 || d.Raises {
		t.Fatalf("a removal: %+v, %v, apply %d", d, err, n)
	}
	after := NewRoleTable([]RoleDef{{ID: r1289, Ops: keep}, {ID: rEditor1289, Ops: opsNamed("accounts.edit_role", "nodes.read")}})
	if For(Subject{Sub: "E", Roles: []string{rEditor1289, r1289}, Table: after}).HasOp(OperationNamed("accounts.read")) {
		t.Error("the removed operation is still held through the swapped table")
	}
	f = newFake(withRoles("adm", "admin", r1289))
	f.holders = map[string]RoleHolding{r1289: {Direct: []string{"adm"}}}
	f.adminErr = errors.New("the enabled administrators were read")
	g = guardOn(t, f, table1289())
	if _, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: []Operation{}}); err != nil || n != 1 {
		t.Errorf("emptying the only administrator's role: %v, apply %d", err, n)
	}
}

// TC-1289-16: an edit adding a privileged operation to a held role is
// refused fresh_signin without the mark and applied with it; adding only a
// read needs none; Raises answers as decide does; a holder with a required
// action pending gets Apply, not Designate.
func TestRoleEdit_TC1289_16_Raise(t *testing.T) {
	f := newFake(withRoles("adm", "admin"), AccountFacts{Sub: "P", Roles: []string{r1289}, Enabled: true, RequiredActionPending: true})
	f.holders = map[string]RoleHolding{r1289: {Direct: []string{"P"}}}
	g := guardOn(t, f, table1289())
	priv := RoleChange{Op: OpEditRole, RoleID: r1289, Ops: opsNamed("jobs.read", "accounts.read", "accounts.disable")}
	read := RoleChange{Op: OpEditRole, RoleID: r1289, Ops: opsNamed("jobs.read", "accounts.read", "nodes.read")}
	_, n, err := decideCounting(t, g, "adm", priv)
	if refusalCode(err) != CodeFreshSignIn || n != 0 ||
		refusalSentence(err) != "Adding these operations needs you to sign in again first. Start it again from Accounts." {
		t.Errorf("a raise without the mark: %v, apply %d", err, n)
	}
	fresh := priv
	fresh.Fresh = true
	if d, _, err := decideCounting(t, g, "adm", fresh); err != nil || d.Kind != Apply || !d.Raises {
		t.Errorf("a raise with the mark: %+v, %v", d, err)
	}
	if d, _, err := decideCounting(t, g, "adm", read); err != nil || d.Kind != Apply || d.Raises {
		t.Errorf("adding a read: %+v, %v", d, err)
	}
	for ch, want := range map[*RoleChange]bool{&priv: true, &read: false} {
		if got, err := g.Raises(t.Context(), *ch); err != nil || got != want {
			t.Errorf("Raises(%v) = %v, %v, want %v", refNos(opSet(ch.Ops).Operations()), got, err, want)
		}
	}
}

// TC-1289-19: an edit of a role not in the table is no_role; a rename,
// to its own name or another, changes no holder's operations.
func TestRoleEdit_TC1289_19(t *testing.T) {
	g := guardOn(t, world1289(), table1289())
	if _, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpEditRole, RoleID: "r-ffffffffffff", Ops: []Operation{}}); refusalCode(err) != CodeNoRole ||
		refusalSentence(err) != "That role no longer exists." || n != 0 {
		t.Errorf("an absent role: %v, apply %d", err, n)
	}
	d, _, err := decideCounting(t, g, "adm", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: opsNamed("accounts.read", "jobs.read")})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range d.Effects {
		if !slices.Equal(e.OpsBefore, e.OpsAfter) {
			t.Errorf("a rename changed %s's operations", e.Sub)
		}
	}
}

// TC-1289-20 (the guard's half): a delete of a role held directly, by a
// group at the identity service or only in the record, by a group with no
// members, or by a designation, is refused role_held with the sentence
// that names nobody.
func TestRoleDelete_TC1289_20_Held(t *testing.T) {
	for name, h := range map[string]RoleHolding{
		"directly":          {Direct: []string{"A"}},
		"by a group":        {Groups: []GroupFacts{{ID: "G", Roles: []string{r1289}, Members: []string{"A"}}}},
		"by an empty group": {Groups: []GroupFacts{{ID: "G"}}},
		"by a designation":  {Designated: map[string][]string{"A": {r1289}}},
	} {
		f := newFake(withRoles("adm", "admin"))
		f.holders = map[string]RoleHolding{r1289: h}
		g := guardOn(t, f, table1289())
		_, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpDeleteRole, RoleID: r1289})
		if refusalCode(err) != CodeRoleHeld || refusalSentence(err) != SentenceRoleHeld || n != 0 {
			t.Errorf("%s: %v, apply %d", name, err, n)
		}
	}
	if SentenceRoleHeld != "People or groups still hold this role, or are waiting to be given it. Remove it from them first." {
		t.Errorf("sentence %q", SentenceRoleHeld)
	}
}

// TC-1289-21 (the guard's half): an unheld role's delete is applied with
// its operations before; a retry of one gone is applied and affects
// nobody; an absent ID without the custom shape is no_role.
func TestRoleDelete_TC1289_21(t *testing.T) {
	f := newFake(withRoles("adm", "admin"))
	f.holders = map[string]RoleHolding{}
	g := guardOn(t, f, table1289())
	d, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpDeleteRole, RoleID: r1289})
	if err != nil || n != 1 || !slices.Equal(refNos(d.RoleBefore), opsNamed("jobs.read", "accounts.read")) || len(d.RoleAfter) != 0 {
		t.Errorf("an unheld role: %+v, %v", d, err)
	}
	if d, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpDeleteRole, RoleID: "r-ffffffffffff"}); err != nil || n != 1 || len(d.Effects) != 0 {
		t.Errorf("a role gone: %+v, %v", d, err)
	}
	if _, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpDeleteRole, RoleID: "helpers"}); refusalCode(err) != CodeNoRole || n != 0 {
		t.Errorf("an ID without the custom shape: %v", err)
	}
}

// TC-1289-23 (the guard's half): a holder read that fails refuses an edit
// and a delete as a failed read, never as allowed.
func TestRoleOps_TC1289_23_ReadFails(t *testing.T) {
	f := newFake(withRoles("adm", "admin"))
	f.holdersErr = errors.New("no records")
	g := guardOn(t, f, table1289())
	for _, ch := range []RoleChange{{Op: OpEditRole, RoleID: r1289, Ops: []Operation{}}, {Op: OpDeleteRole, RoleID: r1289}} {
		_, n, err := decideCounting(t, g, "adm", ch)
		var r *Refusal
		if err == nil || errors.As(err, &r) || n != 0 {
			t.Errorf("op %d: %v, apply %d, want a failed read", ch.Op, err, n)
		}
	}
	f.holdersErr = nil
	f.facts["A"] = withRoles("A", r1289)
	f.sourcesErr["A"] = errors.New("boom")
	f.holders = map[string]RoleHolding{r1289: {Direct: []string{"A"}}}
	if _, n, err := decideCounting(t, g, "adm", RoleChange{Op: OpEditRole, RoleID: r1289, Ops: []Operation{}}); err == nil || n != 0 {
		t.Errorf("a holder's sources fail: %v, apply %d", err, n)
	}
}
