package authz

import (
	"slices"
	"sync"
	"testing"
)

// One's own network access (Bryce, 2026-12-24; geekdojo/geekdojo-brain#1054):
// an administrator may change it, a grant they lack needs a fresh sign-in,
// removing one needs none, and a self-gain is never designated.

const sentenceFresh1054 = "Giving a privileged role needs you to sign in again first. Start it again from Accounts."

// own1054 is the actor a, an administrator holding grants, beside another
// administrator b.
func own1054(grants ...string) *fakeAccounts {
	a := complete("a", "admin")
	a.Network = grants
	return newFake(a, complete("b", "admin"))
}

// gains1054 are the own network changes that add a grant a lacks; they
// name only join and gear-read (overlap with #1292).
var gains1054 = []struct {
	name     string
	held, to []string
}{
	{"none to join", nil, []string{NetworkJoin}},
	{"join to join and gear-read", []string{NetworkJoin}, []string{NetworkJoin, NetworkGearRead}},
	{"join to gear-read", []string{NetworkJoin}, []string{NetworkGearRead}},
}

// TC-1054-33: a gain on one's own account without a fresh sign-in is
// refused fresh_signin with its sentence, and apply never runs.
func TestTC1054_33_OwnGainNeedsFresh(t *testing.T) {
	for _, g := range gains1054 {
		var rec recorder
		_, err := guard(t, own1054(g.held...)).Change(t.Context(), "a",
			RoleChange{Target: "a", Op: OpSetNetwork, Network: g.to}, rec.apply)
		wantRefusal(t, "TC-1054-33 "+g.name, err, CodeFreshSignIn, sentenceFresh1054)
		if rec.calls != 0 {
			t.Errorf("TC-1054-33 %s: apply ran %d times", g.name, rec.calls)
		}
	}
}

// TC-1054-34: with the fresh sign-in the same gains apply with Raises, once;
// an actor with a required action pending is applied, never designated.
func TestTC1054_34_OwnGainWithFreshApplies(t *testing.T) {
	for _, g := range gains1054 {
		var rec recorder
		d, err := guard(t, own1054(g.held...)).Change(t.Context(), "a",
			RoleChange{Target: "a", Op: OpSetNetwork, Network: g.to, Fresh: true}, rec.apply)
		if err != nil || d.Kind != Apply || !d.Raises || rec.calls != 1 {
			t.Errorf("TC-1054-34 %s: %+v, %v, apply %d, want Apply with Raises once", g.name, d, err, rec.calls)
		}
	}
	f := own1054()
	a := f.facts["a"]
	a.RequiredActionPending = true
	f.facts["a"] = a
	var rec recorder
	d, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "a", Op: OpSetNetwork, Network: []string{NetworkJoin}, Fresh: true}, rec.apply)
	if err != nil || d.Kind != Apply || rec.calls != 1 || rec.got.Kind != Apply {
		t.Errorf("TC-1054-34 pending actor: %+v, %v, apply %d (%+v), want Apply, not Designate", d, err, rec.calls, rec.got)
	}
}

// TC-1054-35: removing one's own grants needs no fresh sign-in, also for
// the only enabled administrator, whose last-administrator guard is not
// engaged.
func TestTC1054_35_OwnRemovalNeedsNoFresh(t *testing.T) {
	both := []string{NetworkJoin, NetworkGearRead}
	for _, c := range []struct {
		name     string
		held, to []string
		sole     bool
	}{
		{"join and gear-read to join", both, []string{NetworkJoin}, false},
		{"join and gear-read to none", both, nil, false},
		{"gear-read to none", []string{NetworkGearRead}, nil, false},
		{"the only administrator, join and gear-read to none", both, nil, true},
	} {
		f := own1054(c.held...)
		if c.sole {
			f.admins = []string{"a"}
		}
		rl := &readLog{fakeAccounts: f}
		g, err := NewRoleGuard(rl, &sync.Mutex{}, builtinTables())
		if err != nil {
			t.Fatal(err)
		}
		var rec recorder
		d, err := g.Change(t.Context(), "a", RoleChange{Target: "a", Op: OpSetNetwork, Network: c.to}, rec.apply)
		if err != nil || d.Kind != Apply || d.Raises || rec.calls != 1 {
			t.Errorf("TC-1054-35 %s: %+v, %v, apply %d, want Apply without Raises once", c.name, d, err, rec.calls)
		}
		if slices.Contains(rl.all(), "admins") {
			t.Errorf("TC-1054-35 %s: the administrators were read: %v", c.name, rl.all())
		}
	}
}

// TC-1054-37: for another account nothing changes: a non-privileged grant
// needs no fresh sign-in, and a privileged raise to an account with a
// required action pending is designated (the designable argument).
func TestTC1054_37_OthersUnchanged(t *testing.T) {
	var rec recorder
	d, err := guard(t, newFake(complete("a", "admin"), complete("t", ""))).Change(t.Context(), "a",
		RoleChange{Target: "t", Op: OpSetNetwork, Network: []string{NetworkJoin}}, rec.apply)
	if err != nil || d.Kind != Apply || d.Raises || rec.calls != 1 {
		t.Errorf("TC-1054-37 join for another: %+v, %v, apply %d, want Apply with no fresh sign-in", d, err, rec.calls)
	}
	pending := AccountFacts{Sub: "t", Username: "maya", Enabled: true, RequiredActionPending: true}
	rec = recorder{}
	d, err = guard(t, newFake(complete("a", "admin"), pending)).Change(t.Context(), "a",
		RoleChange{Target: "t", Op: OpSetAppAccess, AppRole: AppRoleAdmin, Fresh: true}, rec.apply)
	const waits = "This role starts after maya finishes setting up their account at the next sign-in."
	if err != nil || d.Kind != Designate || d.Sentence != waits || rec.calls != 1 {
		t.Errorf("TC-1054-37 app admin for a pending account: %+v, %v, apply %d, want Designate %q", d, err, rec.calls, waits)
	}
}

// TC-1054-38: RaisesPrivilege's own rows, one definition of a raise for the
// request and the guard (ARCH-DRY, F-994-06). The rows with own false keep
// TC-994-11's values; the guard's Raises equals the own value.
func TestTC1054_38_RaisesPrivilegeOwn(t *testing.T) {
	both := []string{NetworkJoin, NetworkGearRead}
	for _, r := range []struct {
		name     string
		held, to []string
		own      bool
		raises   bool
	}{
		{"own none to join", nil, []string{NetworkJoin}, true, true},
		{"own join to join and gear-read", []string{NetworkJoin}, both, true, true},
		{"own join to gear-read", []string{NetworkJoin}, []string{NetworkGearRead}, true, true},
		{"own join and gear-read to join", both, []string{NetworkJoin}, true, false},
		{"own join and gear-read to none", both, nil, true, false},
		{"own join to join", []string{NetworkJoin}, []string{NetworkJoin}, true, false},
		{"another's none to join", nil, []string{NetworkJoin}, false, false},
		{"another's join to join and gear-read", []string{NetworkJoin}, both, false, false},
	} {
		f := complete("a", "admin")
		f.Network = r.held
		ch := RoleChange{Op: OpSetNetwork, Network: r.to}
		if got := RaisesPrivilege(f, ch, r.own); got != r.raises {
			t.Errorf("TC-1054-38 %s: raises = %v, want %v", r.name, got, r.raises)
		}
		if !r.own {
			continue
		}
		ch.Target, ch.Fresh = "a", true
		d, err := guard(t, own1054(r.held...)).Change(t.Context(), "a", ch, (&recorder{}).apply)
		if err != nil || d.Raises != r.raises {
			t.Errorf("TC-1054-38 %s: the guard's %+v, %v, want Raises %v", r.name, d, err, r.raises)
		}
	}
	// PrivilegedLevels and HoldsPrivilege count no join or gear-read.
	f := complete("t", "")
	f.Network = both
	if HoldsPrivilege(f) {
		t.Errorf("TC-1054-38 join and gear-read are counted as privileged: %+v", PrivilegedLevels(f))
	}
}
