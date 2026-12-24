package authz

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Roles on groups 1 (geekdojo/geekdojo-brain#1194): the guard judges each
// affected account's effective console role, before and after.

const lastAdminSentence = "This would leave nobody with the Administrator role. Give it to someone else first."

// countApply is an apply func that counts its calls and writes the change
// to f, so later reads see it.
func countApply(f *fakeAccounts, ch RoleChange, n *int) func(context.Context, Decision) error {
	return func(_ context.Context, d Decision) error {
		*n++
		f.write(ch, d)
		return nil
	}
}

func roleList(r string) []string {
	if r == "" {
		return nil
	}
	return []string{r}
}

// TC-1194-01, rewritten for HeldRoles (TC-1195-27 covers every
// combination): the union of the own role and the groups' roles, each
// once, sorted.
func TestTC1194_01_HeldRoles(t *testing.T) {
	g := func(id, r string) GroupFacts { return GroupFacts{ID: id, Roles: roleList(r)} }
	for _, c := range []struct {
		own    string
		groups []GroupFacts
		want   []string
	}{
		{"", nil, []string{}},
		{"viewer", []GroupFacts{g("g1", "admin")}, []string{"admin", "viewer"}},
		{"operator", []GroupFacts{g("g1", "operator"), g("g2", "")}, []string{"operator"}},
	} {
		if got := HeldRoles(roleList(c.own), c.groups); !slices.Equal(got, c.want) {
			t.Errorf("TC-1194-01 own %q, groups %+v: %v, want %v", c.own, c.groups, got, c.want)
		}
	}
}

// TC-1194-02: an unknown, mis-cased or empty name counts as none.
func TestTC1194_02_HeldRolesOddInputs(t *testing.T) {
	for _, c := range []struct {
		own    []string
		groups []GroupFacts
		want   []string
	}{
		{[]string{"owner"}, nil, []string{}},
		{[]string{"Admin"}, []GroupFacts{{ID: "g", Roles: []string{"viewer"}}}, []string{"viewer"}},
		{[]string{}, []GroupFacts{{ID: "g", Roles: []string{}}}, []string{}},
		{nil, []GroupFacts{{ID: "g", Roles: []string{"ADMIN", "operator"}}}, []string{"operator"}},
	} {
		if got := HeldRoles(c.own, c.groups); !slices.Equal(got, c.want) {
			t.Errorf("TC-1194-02 %v %+v: %v, want %v", c.own, c.groups, got, c.want)
		}
	}
}

// yThroughG is the world where Y is the only enabled administrator, holding
// admin only through G; A is an actor that holds admin and is not counted
// (its own administrators read is overridden), V is a viewer group.
func yThroughG() *fakeAccounts {
	f := newFake(complete("a", "admin"), complete("y", ""))
	f.group("G", "admin", "y").group("V", "viewer")
	f.admins = []string{"y"}
	return f
}

// TC-1194-03: set_groups that takes Y out of G, or swaps G for a viewer
// group, is refused last_admin and Y's groups are unchanged.
func TestTC1194_03_LastAdminSetGroups(t *testing.T) {
	for _, groups := range [][]string{{}, {"V"}} {
		f := yThroughG()
		ch := RoleChange{Target: "y", Op: OpSetGroups, Groups: groups, Fresh: true}
		n := 0
		_, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
		wantRefusal(t, "TC-1194-03", err, "last_admin", lastAdminSentence)
		if src, _ := f.RoleSources(t.Context(), "y"); n != 0 || len(src.Groups) != 1 || src.Groups[0].ID != "G" {
			t.Errorf("TC-1194-03 %v: apply %d, y's groups %+v", groups, n, src.Groups)
		}
	}
}

// TC-1194-04: G's role set to operator or cleared is refused last_admin;
// set to admin, which changes nothing, it is applied.
func TestTC1194_04_LastAdminSetGroupRole(t *testing.T) {
	for _, role := range []string{"operator", ""} {
		f := yThroughG()
		ch := RoleChange{Op: OpSetGroupRole, Group: "G", Roles: roleList(role), Fresh: true}
		n := 0
		_, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
		wantRefusal(t, "TC-1194-04 "+role, err, "last_admin", lastAdminSentence)
		if n != 0 {
			t.Errorf("TC-1194-04 %q: apply ran", role)
		}
	}
	f := yThroughG()
	ch := RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"admin"}}
	n := 0
	if d, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n)); err != nil || d.Kind != Apply || n != 1 {
		t.Errorf("TC-1194-04 admin to admin: %+v, %v, apply %d", d, err, n)
	}
}

// TC-1194-05 (the guard's half): deleting G is refused last_admin.
func TestTC1194_05_LastAdminDeleteGroup(t *testing.T) {
	f := yThroughG()
	ch := RoleChange{Op: OpDeleteGroup, Group: "G"}
	n := 0
	_, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
	wantRefusal(t, "TC-1194-05", err, "last_admin", lastAdminSentence)
	if _, gerr := f.Group(t.Context(), "G"); n != 0 || gerr != nil {
		t.Errorf("TC-1194-05: apply %d, G %v", n, gerr)
	}
}

// TC-1194-06: Y, admin only through G, can't be disabled or deleted while
// the administrators are {Y}; with X a direct administrator too, both apply.
func TestTC1194_06_LastAdminDisableDelete(t *testing.T) {
	for _, op := range []Op{OpDisable, OpDelete} {
		f := yThroughG()
		ch := RoleChange{Target: "y", Op: op}
		n := 0
		_, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
		wantRefusal(t, "TC-1194-06", err, "last_admin", lastAdminSentence)
		if n != 0 {
			t.Errorf("TC-1194-06 op %d: apply ran", op)
		}
		f = yThroughG()
		f.facts["x"] = complete("x", "admin")
		f.admins = []string{"x", "y"}
		n = 0
		if d, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n)); err != nil || d.Kind != Apply || n != 1 {
			t.Errorf("TC-1194-06 op %d with x: %+v, %v, apply %d", op, d, err, n)
		}
	}
}

// TC-1194-07: X, the only administrator, holding admin directly and through
// G, is counted once: dropping the direct role or leaving G is applied, a
// disable is refused.
func TestTC1194_07_CountedOnce(t *testing.T) {
	world := func() *fakeAccounts {
		f := newFake(complete("x", "admin"))
		f.group("G", "admin", "x")
		return f
	}
	f := world()
	if admins, _ := f.EnabledAdmins(t.Context()); !slices.Equal(admins, []string{"x"}) {
		t.Fatalf("TC-1194-07: administrators %v, want [x]", admins)
	}
	for _, ch := range []RoleChange{{Target: "x", Op: OpSetRole, Roles: nil}, {Target: "x", Op: OpSetGroups, Groups: []string{}}} {
		f := world()
		n := 0
		if d, err := guard(t, f).Change(t.Context(), "x", ch, countApply(f, ch, &n)); err != nil || d.Kind != Apply || n != 1 {
			t.Errorf("TC-1194-07 op %d: %+v, %v, apply %d", ch.Op, d, err, n)
		}
	}
	f = world()
	f.facts["a"] = complete("a", "")
	f.group("I", "admin", "a")
	f.admins = []string{"x"}
	ch := RoleChange{Target: "x", Op: OpDisable}
	n := 0
	_, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
	wantRefusal(t, "TC-1194-07 disable", err, "last_admin", lastAdminSentence)
	if n != 0 {
		t.Error("TC-1194-07 disable: apply ran")
	}
}

// TC-1194-08: Y, the only administrator through G and viewer directly,
// drops their own role: applied, with no raise and no fresh sign-in.
func TestTC1194_08_KeptThroughGroup(t *testing.T) {
	f := newFake(complete("y", "viewer"))
	f.group("G", "admin", "y")
	ch := RoleChange{Target: "y", Op: OpSetRole, Roles: nil}
	n := 0
	d, err := guard(t, f).Change(t.Context(), "y", ch, countApply(f, ch, &n))
	if err != nil || d.Kind != Apply || d.Raises || n != 1 {
		t.Errorf("TC-1194-08: %+v, %v, apply %d", d, err, n)
	}
}

// TC-1194-09: X lowers their own role step by step while Z remains: each is
// applied, and own_role no longer exists.
func TestTC1194_09_LowerOwnRole(t *testing.T) {
	f := newFake(complete("x", "admin"), complete("z", "admin"))
	g := guard(t, f)
	for _, role := range []string{"operator", "viewer", ""} {
		ch := RoleChange{Target: "x", Op: OpSetRole, Roles: roleList(role)}
		n := 0
		d, err := g.Change(t.Context(), "x", ch, countApply(f, ch, &n))
		var r *Refusal
		if errors.As(err, &r) && r.Code == "own_role" {
			t.Errorf("TC-1194-09 %q: refused own_role", role)
		}
		if err != nil || d.Kind != Apply || n != 1 {
			t.Errorf("TC-1194-09 %q: %+v, %v, apply %d", role, d, err, n)
		}
		// X is given admin back, so the next step is an administrator's.
		f.facts["x"] = complete("x", "admin")
	}
	if _, ok := ownRefusals[OpSetRole]; ok {
		t.Error("TC-1194-09: OpSetRole still has an own refusal")
	}
	for _, r := range ownRefusals {
		if r.Code == "own_role" {
			t.Error("TC-1194-09: the code own_role still exists")
		}
	}
}

// TC-1194-10: the only administrator can't drop their own admin role.
func TestTC1194_10_LastAdminOwnRole(t *testing.T) {
	for _, role := range []string{"operator", ""} {
		f := newFake(complete("x", "admin"))
		ch := RoleChange{Target: "x", Op: OpSetRole, Roles: roleList(role)}
		n := 0
		_, err := guard(t, f).Change(t.Context(), "x", ch, countApply(f, ch, &n))
		wantRefusal(t, "TC-1194-10 "+role, err, "last_admin", lastAdminSentence)
		if got, _ := f.Facts(t.Context(), "x"); n != 0 || !slices.Equal(got.Roles, []string{"admin"}) {
			t.Errorf("TC-1194-10 %q: apply %d, roles %v", role, n, got.Roles)
		}
	}
}

// TC-1194-11: X, admin through G with Z an administrator too, makes each of
// the four changes to their own role without a fresh sign-in: each applied
// with Raises false; then joining a viewer group is applied.
func TestTC1194_11_OwnChangesThroughGroups(t *testing.T) {
	world := func() *fakeAccounts {
		f := newFake(complete("x", "admin"), complete("z", "admin"))
		f.group("G", "admin", "x").group("V", "viewer")
		return f
	}
	for _, ch := range []RoleChange{
		{Target: "x", Op: OpSetRole, Roles: []string{"viewer"}},
		{Target: "x", Op: OpSetGroups, Groups: []string{}},
		{Op: OpSetGroupRole, Group: "G", Roles: []string{"operator"}},
		{Op: OpDeleteGroup, Group: "G"},
	} {
		f := world()
		n := 0
		d, err := guard(t, f).Change(t.Context(), "x", ch, countApply(f, ch, &n))
		if err != nil || d.Kind != Apply || d.Raises || n != 1 {
			t.Errorf("TC-1194-11 op %d: %+v, %v, apply %d", ch.Op, d, err, n)
		}
	}
	f := world()
	ch := RoleChange{Target: "x", Op: OpSetGroups, Groups: []string{"G", "V"}}
	n := 0
	if d, err := guard(t, f).Change(t.Context(), "x", ch, countApply(f, ch, &n)); err != nil || d.Kind != Apply || d.Raises || n != 1 {
		t.Errorf("TC-1194-11 joining V: %+v, %v, apply %d", d, err, n)
	}
}

// TC-1194-12: the other refusals of one's own changes stand, before any
// target read.
func TestTC1194_12_OtherOwnRefusals(t *testing.T) {
	for _, c := range []struct {
		ch             RoleChange
		code, sentence string
	}{
		{RoleChange{Op: OpDisable}, "own_account_disable", "You can't disable your own account."},
		{RoleChange{Op: OpDelete}, "own_account_delete", "You can't delete your own account."},
		{RoleChange{Op: OpSetAppAccess, AppRole: AppRoleUser}, "own_app_access", "You can't change your own app access."},
		{RoleChange{Op: OpSetNetwork, Network: []string{NetworkJoin}}, "own_network", "You can't change your own network access."},
		{RoleChange{Op: OpRemoveSecondSteps}, "own_second_steps", "You can't remove your own second steps here."},
	} {
		rl := &readLog{fakeAccounts: newFake(complete("a", "admin"), complete("b", "admin"))}
		g, err := NewRoleGuard(rl, &sync.Mutex{}, builtinTables())
		if err != nil {
			t.Fatal(err)
		}
		c.ch.Target = "a"
		var rec recorder
		_, err = g.Change(t.Context(), "a", c.ch, rec.apply)
		wantRefusal(t, "TC-1194-12", err, c.code, c.sentence)
		if reads := rl.all(); len(reads) != 0 || rec.calls != 0 {
			t.Errorf("TC-1194-12 %s: reads %v, apply %d", c.code, reads, rec.calls)
		}
	}
}

// TC-1194-13: a group's role raised to operator needs a fresh sign-in; with
// it, it is applied with Raises, never designated; viewer needs none.
func TestTC1194_13_FreshForGroupRole(t *testing.T) {
	world := func() *fakeAccounts {
		m := complete("m", "")
		m.RequiredActionPending = true
		f := newFake(complete("a", "admin"), m)
		f.group("G", "", "m")
		return f
	}
	f := world()
	ch := RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"operator"}}
	n := 0
	_, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
	wantRefusal(t, "TC-1194-13", err, CodeFreshSignIn, "Giving a privileged role needs you to sign in again first. Start it again from Accounts.")
	if n != 0 {
		t.Error("TC-1194-13: apply ran without a fresh sign-in")
	}
	ch.Fresh = true
	if d, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n)); err != nil || d.Kind != Apply || !d.Raises || n != 1 {
		t.Errorf("TC-1194-13 fresh: %+v, %v, apply %d", d, err, n)
	}
	f = world()
	ch = RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"viewer"}}
	n = 0
	if d, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n)); err != nil || d.Kind != Apply || d.Raises || n != 1 {
		t.Errorf("TC-1194-13 viewer: %+v, %v, apply %d", d, err, n)
	}
}

// fourGroups is a no-role M, an operator P, and groups A (admin), O
// (operator), V (viewer) and N (no role).
func fourGroups() *fakeAccounts {
	f := newFake(complete("a", "admin"), complete("m", ""), complete("p", "operator"))
	f.group("A", "admin").group("O", "operator").group("V", "viewer").group("N", "")
	return f
}

// joinRows are TC-1194-14's rows: who joins which group, and whether it
// raises.
var joinRows = []struct {
	target, group string
	raises        bool
}{
	{"m", "A", true}, {"m", "O", true}, {"m", "V", false}, {"m", "N", false}, {"p", "O", false},
}

// TC-1194-14: joining an admin or operator group raises and needs a fresh
// sign-in; a viewer or no-role group, or a group that doesn't raise the
// effective role, needs none.
func TestTC1194_14_FreshForJoining(t *testing.T) {
	for _, r := range joinRows {
		f := fourGroups()
		ch := RoleChange{Target: r.target, Op: OpSetGroups, Groups: []string{r.group}}
		n := 0
		d, err := guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
		if r.raises {
			wantRefusal(t, "TC-1194-14 "+r.group, err, CodeFreshSignIn, "Giving a privileged role needs you to sign in again first. Start it again from Accounts.")
			ch.Fresh = true
			d, err = guard(t, f).Change(t.Context(), "a", ch, countApply(f, ch, &n))
		}
		if err != nil || d.Kind != Apply || d.Raises != r.raises || n != 1 {
			t.Errorf("TC-1194-14 %s joins %s: %+v, %v, apply %d", r.target, r.group, d, err, n)
		}
	}
}

// TC-1194-15: Raises answers as the guard does, with no actor read, while
// the guard's lock is held.
func TestTC1194_15_RaisesMatchesTheGuard(t *testing.T) {
	type row struct {
		f  *fakeAccounts
		ch RoleChange
	}
	var rows []row
	for _, r := range joinRows {
		rows = append(rows, row{fourGroups(), RoleChange{Target: r.target, Op: OpSetGroups, Groups: []string{r.group}, Fresh: true}})
	}
	for _, role := range []string{"operator", "viewer"} {
		f := newFake(complete("a", "admin"), complete("m", ""))
		f.group("G", "", "m")
		rows = append(rows, row{f, RoleChange{Op: OpSetGroupRole, Group: "G", Roles: roleList(role), Fresh: true}})
	}
	// TC-1195-28: adding operator to a viewer group, and viewer to an
	// operator group (geekdojo/geekdojo-brain#1195).
	for _, from := range []string{"viewer", "operator"} {
		f := newFake(complete("a", "admin"), complete("m", ""))
		f.group("G", from, "m")
		rows = append(rows, row{f, RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"operator", "viewer"}, Fresh: true}})
	}
	for _, r := range rows {
		d, err := guard(t, r.f).Change(t.Context(), "a", r.ch, (&recorder{}).apply)
		if err != nil {
			t.Fatalf("TC-1194-15 %+v: %v", r.ch, err)
		}
		rl := &readLog{fakeAccounts: r.f}
		lock := &sync.Mutex{}
		g, err := NewRoleGuard(rl, lock, builtinTables())
		if err != nil {
			t.Fatal(err)
		}
		lock.Lock()
		type answer struct {
			up  bool
			err error
		}
		done := make(chan answer, 1)
		go func() {
			up, err := g.Raises(t.Context(), r.ch)
			done <- answer{up, err}
		}()
		select {
		case a := <-done:
			if a.err != nil || a.up != d.Raises {
				t.Errorf("TC-1194-15 %+v: Raises %v, %v; the guard said %v", r.ch, a.up, a.err, d.Raises)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("TC-1194-15 %+v: Raises blocked on the guard's lock", r.ch)
		}
		lock.Unlock()
		if slices.Contains(rl.all(), "a") {
			t.Errorf("TC-1194-15 %+v: the actor was read: %v", r.ch, rl.all())
		}
	}
	if _, err := guard(t, newFake()).Raises(t.Context(), RoleChange{Op: OpSetNetwork}); err == nil {
		t.Error("TC-1194-15: Raises answered for an op it doesn't judge")
	}
}

// TC-1194-16: X lowers their own role while Y, admin through G, leaves G,
// at once: one applied, one last_admin, one administrator remains.
func TestTC1194_16_Concurrency(t *testing.T) {
	for i := range 200 {
		f := newFake(complete("x", "admin"), complete("y", ""))
		f.group("G", "admin", "y")
		g := guard(t, f)
		var (
			wg      sync.WaitGroup
			start   = make(chan struct{})
			results [2]error
			kinds   [2]Kind
		)
		for j, ch := range []RoleChange{{Target: "x", Op: OpSetRole, Roles: []string{"viewer"}}, {Target: "y", Op: OpSetGroups, Groups: []string{}}} {
			wg.Go(func() {
				<-start
				d, err := g.Change(context.Background(), ch.Target, ch, func(_ context.Context, d Decision) error {
					f.write(ch, d)
					return nil
				})
				kinds[j], results[j] = d.Kind, err
			})
		}
		close(start)
		wg.Wait()
		applied, refused := 0, 0
		for j := range 2 {
			var r *Refusal
			switch {
			case results[j] == nil && kinds[j] == Apply:
				applied++
			case errors.As(results[j], &r) && r.Code == "last_admin":
				refused++
			default:
				t.Errorf("TC-1194-16 #%d: goroutine %d got %v, %v", i, j, kinds[j], results[j])
			}
		}
		admins, _ := f.EnabledAdmins(context.Background())
		if applied != 1 || refused != 1 || len(admins) != 1 {
			t.Fatalf("TC-1194-16 #%d: %d applied, %d last_admin, administrators %v; want 1, 1, one", i, applied, refused, admins)
		}
	}
}

// TC-1194-17 (the guard's half): missing groups and accounts.
func TestTC1194_17_MissingGroupsAndAccounts(t *testing.T) {
	f := newFake(complete("a", "admin"), complete("t", "viewer"))
	f.group("G", "operator", "t", "gone")
	g := guard(t, f)
	var rec recorder
	_, err := g.Change(t.Context(), "a", RoleChange{Target: "t", Op: OpSetGroups, Groups: []string{"G", "none"}, Fresh: true}, rec.apply)
	wantRefusal(t, "TC-1194-17 set_groups", err, "unknown_group", "One of the chosen groups doesn't exist, so nothing was changed.")
	_, err = g.Change(t.Context(), "a", RoleChange{Op: OpSetGroupRole, Group: "none", Roles: []string{"viewer"}}, rec.apply)
	wantRefusal(t, "TC-1194-17 set_group_role", err, "no_group", "That group no longer exists.")
	if rec.calls != 0 {
		t.Errorf("TC-1194-17: apply ran %d times on a refusal", rec.calls)
	}
	if d, err := g.Change(t.Context(), "a", RoleChange{Op: OpDeleteGroup, Group: "none"}, rec.apply); err != nil || d.Kind != Apply || rec.calls != 1 {
		t.Errorf("TC-1194-17 delete_group of a missing group: %+v, %v", d, err)
	}
	// G's member "gone" no longer exists: skipped, not a failure.
	if d, err := g.Change(t.Context(), "a", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: []string{"viewer"}}, rec.apply); err != nil || d.Kind != Apply {
		t.Errorf("TC-1194-17 a vanished member: %+v, %v", d, err)
	}
	_, err = g.Change(t.Context(), "a", RoleChange{Target: "gone", Op: OpDelete}, rec.apply)
	wantRefusal(t, "TC-1194-17 delete", err, "no_account", "That account no longer exists.")
}

// TC-1194-18: a failed read, for every console op, is a wrapped error,
// never a Refusal or a Decision, and apply never runs.
func TestTC1194_18_ReadsFailClosed(t *testing.T) {
	boom := errors.New("identity service down")
	full := errors.New("a full page")
	world := func() *fakeAccounts {
		f := newFake(complete("a", "admin"), complete("t", "viewer"))
		f.group("G", "admin", "t").group("H", "viewer")
		return f
	}
	ops := []RoleChange{
		{Target: "t", Op: OpSetRole, Roles: nil},
		{Target: "t", Op: OpSetGroups, Groups: []string{"H"}},
		{Op: OpSetGroupRole, Group: "G", Roles: []string{"viewer"}},
		{Op: OpDeleteGroup, Group: "G"},
		{Target: "t", Op: OpDisable},
		{Target: "t", Op: OpDelete},
	}
	faults := map[string]func(*fakeAccounts){
		"actor":          func(f *fakeAccounts) { f.factsErr["a"] = boom },
		"sources:t":      func(f *fakeAccounts) { f.sourcesErr["t"] = boom },
		"group:G":        func(f *fakeAccounts) { f.groupErr["G"] = boom },
		"group:H":        func(f *fakeAccounts) { f.groupErr["H"] = boom },
		"admins":         func(f *fakeAccounts) { f.adminErr = boom },
		"admins full":    func(f *fakeAccounts) { f.adminErr = full },
		"members full G": func(f *fakeAccounts) { f.groupErr["G"] = full },
	}
	reached := map[string]bool{}
	for _, ch := range ops {
		rl := &readLog{fakeAccounts: world()}
		g, _ := NewRoleGuard(rl, &sync.Mutex{}, builtinTables())
		if _, err := g.Change(t.Context(), "a", ch, (&recorder{}).apply); err != nil {
			t.Fatalf("TC-1194-18 op %d with no fault: %v", ch.Op, err)
		}
		reads := rl.all()
		for name, fault := range faults {
			read, cause := strings.TrimSuffix(strings.TrimSuffix(name, " full G"), " full"), boom
			switch name {
			case "actor":
				read = "a"
			case "admins full":
				cause = full
			case "members full G":
				read, cause = "group:G", full
			}
			if !slices.Contains(reads, read) {
				continue
			}
			reached[name] = true
			f := world()
			fault(f)
			var rec recorder
			d, err := guard(t, f).Change(t.Context(), "a", ch, rec.apply)
			var r *Refusal
			if !errors.Is(err, cause) || !strings.HasPrefix(err.Error(), "authz: role change: read facts:") || errors.As(err, &r) ||
				!zeroDecision(d) || rec.calls != 0 {
				t.Errorf("TC-1194-18 op %d, %s: %+v, %v, apply %d", ch.Op, name, d, err, rec.calls)
			}
		}
	}
	for name := range faults {
		if !reached[name] {
			t.Errorf("TC-1194-18: no op reached the %s read", name)
		}
	}
}

// TC-1194-19: the actor is checked first for the new ops, before any
// target or group fact; an unknown op is still unknown_change.
func TestTC1194_19_ActorFirst(t *testing.T) {
	disabled := complete("a", "admin")
	disabled.Enabled = false
	for name, actor := range map[string]*AccountFacts{
		"disabled": &disabled, "no iam": {Sub: "a", Roles: []string{"operator"}, Enabled: true}, "missing": nil,
	} {
		for _, ch := range []RoleChange{
			{Target: "t", Op: OpSetGroups, Groups: []string{"G"}},
			{Op: OpSetGroupRole, Group: "G", Roles: []string{"viewer"}},
			{Op: OpDeleteGroup, Group: "G"},
		} {
			f := newFake(complete("t", "viewer"))
			f.group("G", "admin", "t")
			if actor != nil {
				f.facts["a"] = *actor
			}
			rl := &readLog{fakeAccounts: f}
			g, _ := NewRoleGuard(rl, &sync.Mutex{}, builtinTables())
			var rec recorder
			_, err := g.Change(t.Context(), "a", ch, rec.apply)
			wantRefusal(t, "TC-1194-19 "+name, err, "not_permitted", "Only an administrator can change roles.")
			if reads := rl.all(); !slices.Equal(reads, []string{"a"}) || rec.calls != 0 {
				t.Errorf("TC-1194-19 %s op %d: reads %v, apply %d", name, ch.Op, reads, rec.calls)
			}
		}
	}
	_, err := guard(t, newFake(complete("a", "admin"))).Change(t.Context(), "a", RoleChange{Op: Op(99), Group: "G"}, (&recorder{}).apply)
	wantRefusal(t, "TC-1194-19 unknown op", err, "unknown_change", "That change isn't supported.")
}

// TC-1194-20: an unknown or mis-cased group role is refused before any
// group fact is read.
func TestTC1194_20_UnknownGroupRole(t *testing.T) {
	for _, role := range []string{"owner", "Admin"} {
		f := newFake(complete("a", "admin"))
		f.group("G", "", "a")
		rl := &readLog{fakeAccounts: f}
		g, _ := NewRoleGuard(rl, &sync.Mutex{}, builtinTables())
		var rec recorder
		_, err := g.Change(t.Context(), "a", RoleChange{Op: OpSetGroupRole, Group: "G", Roles: roleList(role), Fresh: true}, rec.apply)
		wantRefusal(t, "TC-1194-20 "+role, err, "unknown_role", "That role doesn't exist.")
		if reads := rl.all(); !slices.Equal(reads, []string{"a"}) || rec.calls != 0 {
			t.Errorf("TC-1194-20 %s: reads %v, apply %d", role, reads, rec.calls)
		}
	}
}

// TC-1194-21: the kind table takes an administrator's own set_roles, and
// refuses everyone else's; grant_waiting on one's own account still gets
// own_account.
func TestTC1194_21_KindTableOwnSetRoles(t *testing.T) {
	p := newPolicy(t, &fakeApps{})
	own := func(sub string) []byte { return []byte(`{"accountId":"` + sub + `","roles":["viewer"]}`) }
	if err := p.Authorize(t.Context(), "accounts.set_roles", own("s-admin"), adminSub); err != nil {
		t.Errorf("TC-1194-21 an administrator's own set_roles: %v", err)
	}
	for name, c := range map[string]struct {
		by  Submitter
		sub string
	}{
		"viewer": {viewerSub, "s-A"}, "operator": {operatorSub, "s-op"}, "no role": {noRoleSub, "s-none"}, "bridge": {bridgeSub, "s-A"},
	} {
		if got := code(p.Authorize(t.Context(), "accounts.set_roles", own(c.sub), c.by)); got != CodeNotPermitted {
			t.Errorf("TC-1194-21 %s's own set_roles: %q, want %s", name, got, CodeNotPermitted)
		}
	}
	if got := code(p.Authorize(t.Context(), "accounts.set_roles", []byte(`{"roles":["viewer"]}`), adminSub)); got != CodeNoTarget {
		t.Errorf("TC-1194-21 no accountId: %q, want %s", got, CodeNoTarget)
	}
	if got := code(p.Authorize(t.Context(), "accounts.grant_waiting", []byte(`{"accountId":"s-admin"}`), adminSub)); got != CodeOwnAccount {
		t.Errorf("TC-1194-21 own grant_waiting: %q, want %s", got, CodeOwnAccount)
	}
}
