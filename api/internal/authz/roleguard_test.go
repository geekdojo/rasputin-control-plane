package authz

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeAccounts is an in-memory RoleAccounts. Its own mutex makes it safe
// under -race; the guard's lock is what serializes decisions. An account's
// facts' Roles are its own (direct) roles; Facts answers them with its
// groups' roles added, as the identity service's composite read does.
type fakeAccounts struct {
	mu       sync.Mutex
	facts    map[string]AccountFacts
	factsErr map[string]error
	adminErr error
	// admins, when set, overrides the enabled administrators read.
	admins []string
	// groups are the groups by id; sourcesErr and groupErr fail a read.
	groups     map[string]*GroupFacts
	sourcesErr map[string]error
	groupErr   map[string]error
	// holders are each role's holders, and holdersErr fails their read
	// (geekdojo/geekdojo-brain#1289).
	holders    map[string]RoleHolding
	holdersErr error
}

func newFake(accounts ...AccountFacts) *fakeAccounts {
	f := &fakeAccounts{facts: map[string]AccountFacts{}, factsErr: map[string]error{}, groups: map[string]*GroupFacts{},
		sourcesErr: map[string]error{}, groupErr: map[string]error{}}
	for _, a := range accounts {
		f.facts[a.Sub] = a
	}
	return f
}

// group adds group id with role ("" for none) and members.
func (f *fakeAccounts) group(id, role string, members ...string) *fakeAccounts {
	g := &GroupFacts{ID: id, Members: members}
	if role != "" {
		g.Roles = []string{role}
	}
	f.groups[id] = g
	return f
}

// groupRoles adds group id carrying roles (any number) and members.
func (f *fakeAccounts) groupRoles(id string, roles []string, members ...string) *fakeAccounts {
	f.groups[id] = &GroupFacts{ID: id, Roles: slices.Clone(roles), Members: members}
	return f
}

// groupsOf is sub's groups, sorted by id. The caller holds mu.
func (f *fakeAccounts) groupsOf(sub string) []GroupFacts {
	var out []GroupFacts
	for _, g := range f.groups {
		if slices.Contains(g.Members, sub) {
			out = append(out, GroupFacts{ID: g.ID, Roles: slices.Clone(g.Roles)})
		}
	}
	slices.SortFunc(out, func(a, b GroupFacts) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func (f *fakeAccounts) Facts(_ context.Context, sub string) (AccountFacts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.factsErr[sub]; err != nil {
		return AccountFacts{}, err
	}
	a, ok := f.facts[sub]
	if !ok {
		return AccountFacts{}, ErrNoAccount
	}
	a.Roles = slices.Clone(a.Roles)
	for _, g := range f.groupsOf(sub) {
		a.Roles = append(a.Roles, g.Roles...)
	}
	return a, nil
}

func (f *fakeAccounts) RoleSources(_ context.Context, sub string) (Sources, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.sourcesErr[sub]; err != nil {
		return Sources{}, err
	}
	a, ok := f.facts[sub]
	if !ok {
		return Sources{}, ErrNoAccount
	}
	return Sources{Own: slices.Clone(a.Roles), Groups: f.groupsOf(sub)}, nil
}

func (f *fakeAccounts) Group(_ context.Context, id string) (GroupFacts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.groupErr[id]; err != nil {
		return GroupFacts{}, err
	}
	g, ok := f.groups[id]
	if !ok {
		return GroupFacts{}, ErrNoGroup
	}
	return GroupFacts{ID: g.ID, Roles: slices.Clone(g.Roles), Members: slices.Clone(g.Members)}, nil
}

func (f *fakeAccounts) EnabledAdmins(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.adminErr != nil {
		return nil, f.adminErr
	}
	if f.admins != nil {
		return slices.Clone(f.admins), nil
	}
	var out []string
	for sub, a := range f.facts {
		if a.Enabled && slices.Contains(HeldRoles(a.Roles, f.groupsOf(sub)), "admin") {
			out = append(out, sub)
		}
	}
	return out, nil
}

// RoleHolders is the role's recorded holders (geekdojo/geekdojo-brain#1289).
func (f *fakeAccounts) RoleHolders(_ context.Context, id string) (RoleHolding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.holdersErr != nil {
		return RoleHolding{}, f.holdersErr
	}
	return f.holders[id], nil
}

// write applies d for ch, so the next read sees it.
func (f *fakeAccounts) write(ch RoleChange, d Decision) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch ch.Op {
	case OpSetGroups:
		for _, g := range f.groups {
			g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == ch.Target })
			if slices.Contains(ch.Groups, g.ID) {
				g.Members = append(g.Members, ch.Target)
			}
		}
		return
	case OpSetGroupRole:
		f.groups[ch.Group].Roles = slices.Clone(ch.Roles)
		return
	case OpDeleteGroup:
		delete(f.groups, ch.Group)
		return
	}
	a := f.facts[ch.Target]
	switch {
	case ch.Op == OpDelete:
		delete(f.facts, ch.Target)
		return
	case ch.Op == OpDisable:
		a.Enabled = false
	case d.Kind == Apply:
		a.Roles = slices.Clone(d.Roles)
	}
	f.facts[ch.Target] = a
}

func complete(sub, role string) AccountFacts {
	var roles []string
	if role != "" {
		roles = []string{role}
	}
	return AccountFacts{Sub: sub, Name: sub, Username: sub, Roles: roles, Enabled: true}
}

// builtinTables is a role table holding the built-in roles only, complete.
func builtinTables() *Roles {
	r, err := NewRoles(NewRoleTable(nil))
	if err != nil {
		panic(err)
	}
	return r
}

func guard(t *testing.T, f *fakeAccounts) *RoleGuard {
	t.Helper()
	g, err := NewRoleGuard(f, &sync.Mutex{}, builtinTables())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// recorder is an apply func that counts its calls and keeps the last
// Decision.
type recorder struct {
	calls int
	got   Decision
	err   error
}

func (r *recorder) apply(_ context.Context, d Decision) error {
	r.calls++
	r.got = d
	return r.err
}

func wantRefusal(t *testing.T, id string, err error, code, sentence string) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("%s: err = %v, want a *Refusal %s", id, err, code)
	}
	if r.Code != code || r.Sentence != sentence {
		t.Errorf("%s: refusal %q %q, want %q %q", id, r.Code, r.Sentence, code, sentence)
	}
	if strings.Contains(r.Error(), r.Sentence) || !strings.Contains(r.Error(), code) {
		t.Errorf("%s: Error() = %q, want the code and not the sentence", id, r.Error())
	}
}

// TC-1000-03 (revised by TC-1194-09, Bryce 2026-12-20): an administrator
// may change their own role while a second administrator is present.
func TestTC1000_03_OwnRole(t *testing.T) {
	f := newFake(complete("a", "admin"), complete("b", "admin"))
	var rec recorder
	d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "a", Op: OpSetRole, Roles: []string{"operator"}}, func(ctx context.Context, d Decision) error {
		f.write(RoleChange{Target: "a", Op: OpSetRole}, d)
		return rec.apply(ctx, d)
	})
	if err != nil || d.Kind != Apply || d.Raises || rec.calls != 1 {
		t.Errorf("TC-1000-03: %+v, %v, apply %d, want Apply", d, err, rec.calls)
	}
	if got, _ := f.Facts(t.Context(), "a"); !slices.Equal(got.Roles, []string{"operator"}) {
		t.Errorf("TC-1000-03: a's roles %v", got.Roles)
	}
}

// TC-1000-17: self-targeted disable and delete each get their own code
// and sentence, never the role-change one.
func TestTC1000_17_OwnAccountDisableDelete(t *testing.T) {
	g := guard(t, newFake(complete("a", "admin"), complete("b", "admin")))
	for _, c := range []struct {
		op             Op
		code, sentence string
	}{
		{OpDisable, "own_account_disable", "You can't disable your own account."},
		{OpDelete, "own_account_delete", "You can't delete your own account."},
	} {
		var rec recorder
		_, err := g.Change(t.Context(), "a", RoleChange{Target: "a", Op: c.op}, rec.apply)
		wantRefusal(t, "TC-1000-17 "+c.code, err, c.code, c.sentence)
		if rec.calls != 0 {
			t.Errorf("TC-1000-17 %s: apply called", c.code)
		}
	}
}

// TC-1000-12: only an enabled administrator changes roles; an unknown role
// is refused; an unknown change, a missing target. apply never runs.
func TestTC1000_12_GuardRefusals(t *testing.T) {
	disabled := complete("disabled-admin", "admin")
	disabled.Enabled = false
	f := newFake(complete("admin", "admin"), complete("admin2", "admin"), complete("operator", "operator"),
		complete("viewer", "viewer"), complete("none", ""), disabled, complete("target", "viewer"))
	g := guard(t, f)
	const notPermitted = "Only an administrator can change roles."
	for _, c := range []struct {
		name, actor    string
		ch             RoleChange
		code, sentence string
	}{
		{"operator", "operator", RoleChange{Target: "target", Op: OpSetRole, Roles: []string{"viewer"}}, "not_permitted", notPermitted},
		{"viewer", "viewer", RoleChange{Target: "target", Op: OpSetRole, Roles: nil}, "not_permitted", notPermitted},
		{"role-less", "none", RoleChange{Target: "target", Op: OpDisable}, "not_permitted", notPermitted},
		{"disabled admin", "disabled-admin", RoleChange{Target: "target", Op: OpSetRole, Roles: []string{"viewer"}}, "not_permitted", notPermitted},
		{"missing actor", "gone", RoleChange{Target: "target", Op: OpDelete}, "not_permitted", notPermitted},
		{"unknown role", "admin", RoleChange{Target: "target", Op: OpSetRole, Roles: []string{"owner"}}, "unknown_role", "That role doesn't exist."},
		{"mis-cased role", "admin", RoleChange{Target: "target", Op: OpSetRole, Roles: []string{"Admin"}}, "unknown_role", "That role doesn't exist."},
		{"missing target", "admin", RoleChange{Target: "gone", Op: OpSetRole, Roles: []string{"viewer"}}, "no_account", "That account no longer exists."},
		{"zero op", "admin", RoleChange{Target: "target"}, "unknown_change", "That change isn't supported."},
		{"unknown op", "admin", RoleChange{Target: "target", Op: Op(42)}, "unknown_change", "That change isn't supported."},
		{"unknown op on self", "admin", RoleChange{Target: "admin", Op: Op(42)}, "unknown_change", "That change isn't supported."},
	} {
		var rec recorder
		d, err := g.Change(t.Context(), c.actor, c.ch, rec.apply)
		wantRefusal(t, "TC-1000-12 "+c.name, err, c.code, c.sentence)
		if rec.calls != 0 || !zeroDecision(d) {
			t.Errorf("TC-1000-12 %s: apply called %d times, decision %+v", c.name, rec.calls, d)
		}
	}
}

// TC-1000-13: the last enabled administrator cannot be demoted, disabled or
// deleted; with two enabled administrators the same changes apply.
func TestTC1000_13_LastAdmin(t *testing.T) {
	changes := []RoleChange{
		{Target: "t", Op: OpSetRole, Roles: []string{"operator"}},
		{Target: "t", Op: OpSetRole, Roles: []string{"viewer"}},
		{Target: "t", Op: OpSetRole, Roles: nil},
		{Target: "t", Op: OpDisable},
		{Target: "t", Op: OpDelete},
	}
	for _, admins := range [][]string{{"t"}, {"t", "a"}} {
		for _, ch := range changes {
			off := complete("off", "admin")
			off.Enabled = false
			f := newFake(complete("t", "admin"), complete("a", "admin"), off)
			// The actor's demotion is simulated away: it is not counted.
			f.admins = admins
			var rec recorder
			d, err := guard(t, f).Change(t.Context(), "a", ch, rec.apply)
			if len(admins) == 1 {
				wantRefusal(t, "TC-1000-13", err, "last_admin", "This would leave nobody with the Administrator role. Give it to someone else first.")
				if rec.calls != 0 {
					t.Errorf("TC-1000-13 %+v: apply called", ch)
				}
				continue
			}
			if err != nil || d.Kind != Apply || rec.calls != 1 || !sameDecision(rec.got, d) {
				t.Errorf("TC-1000-13 %+v with two admins: %+v, %v, apply %d, want Apply", ch, d, err, rec.calls)
			}
		}
	}
	// Setting admin on the last administrator removes nothing.
	one := []string{"t"}
	f := newFake(complete("t", "admin"), complete("a", "admin"))
	f.admins = one
	if d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "t", Op: OpSetRole, Roles: []string{"admin"}}, (&recorder{}).apply); err != nil || d.Kind != Apply {
		t.Errorf("TC-1000-13 admin to admin: %+v, %v, want Apply", d, err)
	}
	// A disabled administrator is not the last one being removed.
	off := complete("t", "admin")
	off.Enabled = false
	f = newFake(off, complete("a", "admin"))
	f.admins = one
	if d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "t", Op: OpDelete}, (&recorder{}).apply); err != nil || d.Kind != Apply {
		t.Errorf("TC-1000-13 deleting a disabled admin: %+v, %v, want Apply", d, err)
	}
}

// TC-1000-04: an operator grant to an account with neither a second step
// nor codes is a designation with the issue's sentence, and apply gets it.
func TestTC1000_04_DesignationSentence(t *testing.T) {
	// Revised by TC-1167-31: the only wait is a pending required action.
	maya := AccountFacts{Sub: "maya", Name: "Maya", Username: "maya", Enabled: true, RequiredActionPending: true}
	f := newFake(complete("a", "admin"), maya)
	var rec recorder
	d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "maya", Op: OpSetRole, Roles: []string{"operator"}, Fresh: true}, rec.apply)
	want := Decision{Kind: Designate, Roles: []string{"operator"}, Raises: true,
		Sentence: "This role starts after Maya finishes setting up their account at the next sign-in.",
		Unnamed:  "This role starts after this person finishes setting up their account at the next sign-in."}
	if err != nil || !sameDecision(d, want) {
		t.Fatalf("TC-1000-04: %+v, %v, want %+v", d, err, want)
	}
	if rec.calls != 1 || !sameDecision(rec.got, want) {
		t.Errorf("TC-1000-04: apply got %+v (%d calls), want the Designate decision", rec.got, rec.calls)
	}
	// The guard writes nothing: the role stays as it was until apply does.
	if got, _ := f.Facts(t.Context(), "maya"); len(got.Roles) != 0 {
		t.Errorf("TC-1000-04: Maya's roles are %v", got.Roles)
	}
}

// TC-1000-15 (revised by TC-1167-31): every designation variant,
// designate only on a raise and only while a required action is pending,
// and DesignationComplete's truth table. Holding no second step and no
// recovery codes never delays a role.
func TestTC1000_15_DesignationVariants(t *testing.T) {
	base := func(role string, pending bool) AccountFacts {
		f := AccountFacts{Sub: "t", Username: "maya", Enabled: true, RequiredActionPending: pending}
		if role != "" {
			f.Roles = []string{role}
		}
		return f
	}
	const waits = "This role starts after maya finishes setting up their account at the next sign-in."
	for _, c := range []struct {
		name     string
		target   AccountFacts
		role     string
		kind     Kind
		sentence string
	}{
		{"action pending", base("", true), "operator", Designate, waits},
		{"action pending, to admin", base("", true), "admin", Designate, waits},
		{"nothing pending, nothing held", base("", false), "operator", Apply, ""},
		{"operator to admin, nothing pending, nothing held", base("operator", false), "admin", Apply, ""},
		{"viewer grant, action pending", base("", true), "viewer", Apply, ""},
		{"admin to operator, nothing held", base("admin", false), "operator", Apply, ""},
		{"admin to viewer, nothing held", base("admin", false), "viewer", Apply, ""},
		{"operator to viewer, nothing held", base("operator", false), "viewer", Apply, ""},
		{"operator to operator, nothing held", base("operator", false), "operator", Apply, ""},
	} {
		f := newFake(complete("a", "admin"), complete("b", "admin"), c.target)
		var rec recorder
		d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "t", Op: OpSetRole, Roles: roleList(c.role), Fresh: true}, rec.apply)
		raises := c.kind == Designate || strings.HasPrefix(c.name, "nothing pending") || strings.HasPrefix(c.name, "operator to admin")
		want := Decision{Kind: c.kind, Roles: roleList(c.role), Sentence: c.sentence, Raises: raises,
			Unnamed: strings.Replace(c.sentence, "maya", "this person", 1)}
		if err != nil || !sameDecision(d, want) || !sameDecision(rec.got, want) {
			t.Errorf("TC-1000-15 %s: %+v, %v (apply got %+v), want %+v", c.name, d, err, rec.got, want)
		}
	}
	for _, pending := range []bool{false, true} {
		if got := DesignationComplete(AccountFacts{RequiredActionPending: pending}); got != !pending {
			t.Errorf("TC-1000-15 DesignationComplete(pending %v) = %v", pending, got)
		}
	}
	// With no display name and no sign-in name the sentence still reads.
	if got := designationSentence(AccountFacts{}); got != "This role starts after this person finishes setting up their account at the next sign-in." {
		t.Errorf("TC-1000-15 nameless sentence = %q", got)
	}
}

// TC-1167-31: AccountFacts carries the require-a-second-step setting; a
// target with nothing pending and no second step gets a privileged change
// applied at a fresh sign-in; removing an administrator's second steps is
// not a last-administrator change.
func TestTC1167_31_NoSecondStepWait(t *testing.T) {
	_ = AccountFacts{RequireMFA: true}
	for _, ch := range []RoleChange{
		{Op: OpSetRole, Roles: []string{"admin"}}, {Op: OpSetAppAccess, AppRole: AppRoleAdmin},
	} {
		f := newFake(complete("a", "admin"), AccountFacts{Sub: "t", Username: "maya", Enabled: true})
		ch.Target, ch.Fresh = "t", true
		var rec recorder
		d, err := guard(t, f).Change(t.Context(), "a", ch, rec.apply)
		if err != nil || d.Kind != Apply || !d.Raises || rec.calls != 1 {
			t.Errorf("op %d: %+v, %v, want Apply", ch.Op, d, err)
		}
	}
	if slices.Contains(roleOps, OpRemoveSecondSteps) {
		t.Error("OpRemoveSecondSteps is judged by console role")
	}
	f := newFake(complete("a", "admin"), complete("t", "admin"))
	f.admins = []string{"t"}
	var rec recorder
	if d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "t", Op: OpRemoveSecondSteps, Fresh: true}, rec.apply); err != nil || rec.calls != 1 {
		t.Errorf("removing the only other admin's second steps: %+v, %v", d, err)
	}
}

// TC-1000-16: the guard's failure paths.
func TestTC1000_16_FailurePaths(t *testing.T) {
	boom := errors.New("identity service down")
	ch := RoleChange{Target: "t", Op: OpSetRole, Roles: []string{"viewer"}}
	for name, setup := range map[string]func(*fakeAccounts){
		"actor facts":    func(f *fakeAccounts) { f.factsErr["a"] = boom },
		"target facts":   func(f *fakeAccounts) { f.factsErr["t"] = boom },
		"enabled admins": func(f *fakeAccounts) { f.adminErr = boom },
	} {
		f := newFake(complete("a", "admin"), complete("t", "admin"))
		setup(f)
		var rec recorder
		d, err := guard(t, f).Change(t.Context(), "a", ch, rec.apply)
		if !errors.Is(err, boom) || !strings.HasPrefix(err.Error(), "authz: role change:") {
			t.Errorf("TC-1000-16 %s: err = %v, want it wrapped", name, err)
		}
		var r *Refusal
		if errors.As(err, &r) || !zeroDecision(d) || rec.calls != 0 {
			t.Errorf("TC-1000-16 %s: refusal %v, decision %+v, apply %d", name, r, d, rec.calls)
		}
	}
	rec := recorder{err: boom}
	d, err := guard(t, newFake(complete("a", "admin"), complete("t", "viewer"))).Change(t.Context(), "a", ch, rec.apply)
	if !errors.Is(err, boom) || !strings.HasPrefix(err.Error(), "authz: role change: apply:") || !zeroDecision(d) || rec.calls != 1 {
		t.Errorf("TC-1000-16 apply error: %+v, %v, apply %d", d, err, rec.calls)
	}
	if _, err := guard(t, newFake()).Change(t.Context(), "a", ch, nil); err == nil {
		t.Error("TC-1000-16 a nil apply was accepted")
	}
	if g, err := NewRoleGuard(nil, &sync.Mutex{}, builtinTables()); err == nil || g != nil {
		t.Errorf("TC-1000-16 NewRoleGuard(nil accounts) = %v, %v", g, err)
	}
	if g, err := NewRoleGuard(newFake(), nil, builtinTables()); err == nil || g != nil {
		t.Errorf("TC-1000-16 NewRoleGuard(nil lock) = %v, %v", g, err)
	}
	if g, err := NewRoleGuard(newFake(), &sync.Mutex{}, nil); err == nil || g != nil {
		t.Errorf("TC-1000-16 NewRoleGuard(nil roles) = %v, %v", g, err)
	}
}

// lockCounter is a sync.Locker that records that the guard took it.
type lockCounter struct {
	sync.Mutex
	locks int
}

func (l *lockCounter) Lock() { l.Mutex.Lock(); l.locks++ }

// The guard holds the injected lock, not one of its own (F-1000-05), and
// holds it while apply runs.
func TestRoleGuardHoldsTheInjectedLock(t *testing.T) {
	l := &lockCounter{}
	g, err := NewRoleGuard(newFake(complete("a", "admin"), complete("t", "viewer")), l, builtinTables())
	if err != nil {
		t.Fatal(err)
	}
	held := false
	_, err = g.Change(t.Context(), "a", RoleChange{Target: "t", Op: OpSetRole, Roles: []string{"viewer"}}, func(context.Context, Decision) error {
		held = !l.TryLock()
		return nil
	})
	if err != nil || l.locks != 1 || !held {
		t.Errorf("locks %d, held during apply %v, err %v", l.locks, held, err)
	}
	if !l.TryLock() {
		t.Error("the lock is still held after Change")
	}
}

// TC-1000-14 (as the plan amends it, F-1000-04): two administrators acting
// on each other at once. Under the lock the loser re-reads its own facts,
// finds itself demoted, disabled or deleted, and is refused not_permitted.
// Every iteration has one Apply and one not_permitted refusal, and one
// enabled administrator remains. Run under go test -race.
func TestTC1000_14_GuardsUnderConcurrency(t *testing.T) {
	pairs := []struct {
		name string
		aOnB RoleChange
		bOnA RoleChange
	}{
		{name: "demote each other", aOnB: RoleChange{Target: "b", Op: OpSetRole, Roles: []string{"operator"}}, bOnA: RoleChange{Target: "a", Op: OpSetRole, Roles: []string{"operator"}}},
		{name: "disable and delete", aOnB: RoleChange{Target: "b", Op: OpDisable}, bOnA: RoleChange{Target: "a", Op: OpDelete}},
	}
	for _, p := range pairs {
		for i := range 200 {
			f := newFake(complete("a", "admin"), complete("b", "admin"))
			g := guard(t, f)
			var (
				wg      sync.WaitGroup
				start   = make(chan struct{})
				results [2]error
				kinds   [2]Kind
			)
			for j, c := range []struct {
				actor string
				ch    RoleChange
			}{{"a", p.aOnB}, {"b", p.bOnA}} {
				wg.Go(func() {
					<-start
					d, err := g.Change(context.Background(), c.actor, c.ch, func(_ context.Context, d Decision) error {
						f.write(c.ch, d)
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
				case errors.As(results[j], &r) && r.Code == "not_permitted":
					refused++
				default:
					t.Errorf("TC-1000-14 %s #%d: goroutine %d got %v, %v", p.name, i, j, kinds[j], results[j])
				}
			}
			admins, _ := f.EnabledAdmins(context.Background())
			if n := len(admins); applied != 1 || refused != 1 || n != 1 {
				t.Fatalf("TC-1000-14 %s #%d: %d applied, %d refused not_permitted, %d enabled admins; want 1, 1, 1", p.name, i, applied, refused, len(admins))
			}
		}
	}
}

// zeroDecision reports whether d is the zero Decision, Effects included.
func zeroDecision(d Decision) bool { return reflect.DeepEqual(d, Decision{}) }

// sameDecision reports whether a and b decide the same, their Effects
// aside: TC-1195-01 asserts the Effects.
func sameDecision(a, b Decision) bool {
	if !slices.Equal(a.Keep, b.Keep) {
		return false
	}
	a.Effects, b.Effects, a.Keep, b.Keep = nil, nil, nil, nil
	return reflect.DeepEqual(a, b)
}
