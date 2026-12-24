package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// geekdojo/geekdojo-brain#1288: the accounts rules read operations, and the
// last administrator counts holders of the built-in Administrator.

const (
	// rConf1288 carries accounts.confirm_email; rNo1288 a read operation
	// only; rAll1288 every assignable operation; rEmpty1288 none;
	// rStray1288 is a console client role no table holds.
	rConf1288  = "r-c0f1c0f1c0f1"
	rNo1288    = "r-0000000000a0"
	rAll1288   = "r-a11a11a11a11"
	rEmpty1288 = "r-00000000000e"
	rStray1288 = "r-0000000000ff"
	// rA1288 and rB1288 are TC-1288-19's and TC-1288-20's custom roles.
	rA1288 = "r-aaaa00001288"
	rB1288 = "r-bbbb00001288"
)

func ops1288(names ...string) []authz.Operation {
	out := make([]authz.Operation, 0, len(names))
	for _, n := range names {
		out = append(out, authz.OperationNamed(n))
	}
	return out
}

// table1288 is the custom roles the cases use.
func table1288() *authz.RoleTable {
	var all []authz.Operation
	for _, o := range authz.BuiltinRoleTable().Roles()[0].Operations {
		all = append(all, o.No)
	}
	return authz.NewRoleTable([]authz.RoleDef{
		{ID: rConf1288, Name: "Confirmers", Ops: ops1288("accounts.confirm_email")},
		{ID: rNo1288, Name: "Readers", Ops: ops1288("jobs.read")},
		{ID: rAll1288, Name: "Everything", Ops: all},
		{ID: rEmpty1288, Name: "Nothing"},
		{ID: rA1288, Name: "Helpers", Ops: ops1288("nodes.read", "accounts.read")},
		{ID: rB1288, Name: "Backup", Ops: ops1288("backup.read")},
	})
}

// use1288 puts table1288 in the guard's table, the confirmation table and
// the console client.
func (c *changeHarness) use1288(t *testing.T) {
	t.Helper()
	for _, r := range []*authz.Roles{c.roles, c.ctable} {
		if err := r.Replace(table1288()); err != nil {
			t.Fatal(err)
		}
	}
	c.kc.mu.Lock()
	c.kc.clientRoles = []string{rConf1288, rNo1288, rAll1288, rEmpty1288, rStray1288, rA1288, rB1288}
	c.kc.mu.Unlock()
}

// groupIn adds group id carrying roles, with members, to the fake.
func (h *harness) groupIn(id string, roles []string, members ...string) {
	h.kc.mu.Lock()
	defer h.kc.mu.Unlock()
	d := &h.kc.defs
	if d.members == nil {
		d.members = map[string][]string{}
	}
	if d.roles == nil {
		d.roles = map[string][]string{}
	}
	d.groups = append(d.groups, Group{ID: id, Name: "Group " + id})
	d.roles[id] = slices.Clone(roles)
	for _, m := range members {
		d.members[m] = append(d.members[m], id)
	}
}

// done adds a complete, enabled account sub holding console roles directly.
func (h *harness) done(sub, email string, console ...string) {
	h.kc.add(person{sub: sub, name: sub, email: email, enabled: true, console: console, roles: console,
		directAdmin: slices.Contains(console, "admin"), actions: []any{}})
}

// emailConfirmed is whether sub's email is confirmed in the fake.
func (h *harness) emailConfirmed(sub string) bool { return h.attr(sub, "rasputin_email") != "" }

// TC-1288-06: Administrators lists the direct holder and the members of a
// group carrying admin, each once, and never the member of a group carrying
// a custom role with every operation.
func TestUsers_TC1288_06_Administrators(t *testing.T) {
	h := newHarness(t)
	h.kc.clientRoles = []string{rAll1288}
	h.done("D", "d@example.invalid", "admin")
	h.done("M", "m@example.invalid")
	h.done("C", "c@example.invalid")
	h.groupIn("GA", []string{"admin"}, "D", "M")
	h.groupIn("GC", []string{rAll1288}, "C")
	got, err := h.users.Administrators(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, a := range got {
		ids = append(ids, a.ID)
	}
	if slices.Sort(ids); !slices.Equal(ids, []string{"D", "M"}) {
		t.Errorf("TC-1288-06: Administrators %v, want [D M]", ids)
	}
}

// TC-1288-07: the repair targets hold M, who holds admin only through a
// group, and not C, who holds only a custom role with every operation.
func TestRepairResets_TC1288_07_Targets(t *testing.T) {
	h := newRepairHarness(t)
	h.use1288(t)
	h.done("M", "m@example.invalid")
	h.done("C", "c@example.invalid", rAll1288)
	h.groupIn("GA", []string{"admin"}, "M")
	got, err := h.resets(t, h.runner, h.checker).Targets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, x := range got {
		ids[x.ID] = true
	}
	if !ids["M"] || ids["C"] {
		t.Errorf("TC-1288-07: targets %v, want M and not C", got)
	}
}

// TC-1288-09: on a role_change, the moved rows are kept for an account
// holding admin through a group, and removed for one holding a custom role
// with every operation, or operator; a failed composite read fails the step
// and removes nothing.
func TestRevoker_TC1288_09_MovedRows(t *testing.T) {
	h := newHarness(t)
	h.kc.clientRoles = []string{rAll1288}
	h.done("ga", "ga@example.invalid")
	h.groupIn("GA", []string{"admin"}, "ga")
	h.done("all", "all@example.invalid", rAll1288)
	h.done("op", "op@example.invalid", "operator")
	moved := func() int { return len(h.log.only("moved")) }
	for sub, want := range map[string]string{"ga": outcomeNotNeeded, "all": outcomeRemoved, "op": outcomeRemoved} {
		n := moved()
		out, err := h.rev.movedRows(t.Context(), nil, Spec{AccountID: sub, Kind: RoleChange})
		removed := moved() - n
		if err != nil || out["outcome"] != want || (want == outcomeNotNeeded) != (removed == 0) {
			t.Errorf("TC-1288-09 %s: %v, %v, removed %d; want %s", sub, out, err, removed, want)
		}
	}
	h.kc.fail = failing(http.MethodGet, "/users/ga/role-mappings/clients/"+consoleUUID+"/composite", 1)
	n := moved()
	_, err := h.rev.movedRows(t.Context(), nil, Spec{AccountID: "ga", Kind: RoleChange})
	var se *StepError
	if !errors.As(err, &se) || se.Step != StepMovedRows || se.Sentence != sentenceMovedRows || moved() != n {
		t.Errorf("TC-1288-09 a failed read: %v, removed %d", err, moved()-n)
	}
}

// confirmCases is TC-1288-10's role matrix and whether each confirms.
var confirmCases = []struct {
	roles []string
	want  bool
}{
	{[]string{"admin"}, true},
	{[]string{"admin", "viewer"}, true},
	{[]string{"operator"}, false},
	{[]string{"viewer"}, false},
	{[]string{rConf1288}, true},
	{[]string{rNo1288}, false},
}

// degrade1288 runs f with the confirmation table degraded and the guard's
// healthy, then puts table1288 back.
func (c *changeHarness) degrade1288(t *testing.T, f func()) {
	t.Helper()
	if err := c.ctable.Replace(authz.BuiltinRoleTable()); err != nil {
		t.Fatal(err)
	}
	f()
	if err := c.ctable.Replace(table1288()); err != nil {
		t.Fatal(err)
	}
}

// TC-1288-10: set_roles applied confirms the email for the sets that give
// accounts.confirm_email (admin, a custom role carrying it on a healthy
// table), and for no other; a designated set confirms none; an account with
// no email is applied all the same (ErrNoEmail).
func TestChanges_TC1288_10_SetRolesConfirms(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	setRoles := func(sub string, roles []string) result {
		t.Helper()
		return c.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: sub, Roles: roles}, true, "")
	}
	cases := append(slices.Clone(confirmCases), struct {
		roles []string
		want  bool
	}{[]string{}, false})
	for i, k := range cases {
		sub := fmt.Sprintf("sr%d", i)
		c.done(sub, sub+"@example.invalid", "viewer")
		r := setRoles(sub, k.roles)
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeApplied || c.emailConfirmed(sub) != k.want {
			t.Errorf("TC-1288-10 %v: %s %q, confirmed %v, want %v", k.roles, r.job.Status, r.job.Error, c.emailConfirmed(sub), k.want)
		}
	}
	c.degrade1288(t, func() {
		c.done("deg", "deg@example.invalid")
		if r := setRoles("deg", []string{rConf1288}); r.job.Status != jobs.StatusSucceeded || c.emailConfirmed("deg") {
			t.Errorf("TC-1288-10 degraded: %s %q, confirmed %v", r.job.Status, r.job.Error, c.emailConfirmed("deg"))
		}
	})
	for i, roles := range [][]string{{"admin"}, {rConf1288}} {
		sub := fmt.Sprintf("des%d", i)
		c.kc.add(person{sub: sub, name: sub, email: sub + "@example.invalid", enabled: true})
		if r := setRoles(sub, roles); r.outcome(t, StepChange) != outcomeDesignated || c.emailConfirmed(sub) {
			t.Errorf("TC-1288-10 designated %v: %q, confirmed %v", roles, r.outcome(t, StepChange), c.emailConfirmed(sub))
		}
	}
	c.done("nomail", "")
	if r := setRoles("nomail", []string{"admin"}); r.job.Status != jobs.StatusSucceeded {
		t.Errorf("TC-1288-10 no email: %s %q", r.job.Status, r.job.Error)
	}
}

// TC-1288-11: the designated-role grant confirms the email by the same
// matrix (an empty set is no designation). The first account's give, over
// no table, confirms: TC-1167's firstadmin_test.go asserts its
// set-rasputin_email write (TC-1288-11 noted there).
func TestGranter_TC1288_11_GrantConfirms(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	grant := func(sub string, roles []string) result {
		t.Helper()
		c.done(sub, sub+"@example.invalid")
		if err := c.designations.ChooseRoles(t.Context(), sub, roles); err != nil {
			t.Fatal(err)
		}
		return c.grant(t, sub)
	}
	for i, k := range confirmCases {
		sub := fmt.Sprintf("gr%d", i)
		r := grant(sub, k.roles)
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepGrantRole) != outcomeGranted || c.emailConfirmed(sub) != k.want {
			t.Errorf("TC-1288-11 %v: %s %q %q, confirmed %v, want %v", k.roles, r.job.Status, r.job.Error,
				r.outcome(t, StepGrantRole), c.emailConfirmed(sub), k.want)
		}
	}
	c.degrade1288(t, func() {
		if r := grant("deg", []string{rConf1288}); r.job.Status != jobs.StatusSucceeded || c.emailConfirmed("deg") {
			t.Errorf("TC-1288-11 degraded: %s %q, confirmed %v", r.job.Status, r.job.Error, c.emailConfirmed("deg"))
		}
	})
}

// TC-1288-12: grant_waiting confirms the email by the same matrix; a row
// with no roles confirms nothing.
func TestChanges_TC1288_12_GrantWaitingConfirms(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	grant := func(sub string, roles []string) result {
		t.Helper()
		c.done(sub, sub+"@example.invalid")
		x := Designation{Sub: sub, ConsoleRole: authz.BuiltinCover(roles), Roles: roles, Reason: ReasonWaiting}
		if len(roles) == 0 {
			x.AppRole = AppUser
		}
		if err := c.designations.Designate(t.Context(), x); err != nil {
			t.Fatal(err)
		}
		return c.grantWaiting(t, sub, true)
	}
	cases := append(slices.Clone(confirmCases), struct {
		roles []string
		want  bool
	}{nil, false})
	for i, k := range cases {
		sub := fmt.Sprintf("gw%d", i)
		if r := grant(sub, k.roles); r.job.Status != jobs.StatusSucceeded || c.emailConfirmed(sub) != k.want {
			t.Errorf("TC-1288-12 %v: %s %q, confirmed %v, want %v", k.roles, r.job.Status, r.job.Error, c.emailConfirmed(sub), k.want)
		}
	}
	c.degrade1288(t, func() {
		if r := grant("deg", []string{rConf1288}); r.job.Status != jobs.StatusSucceeded || c.emailConfirmed("deg") {
			t.Errorf("TC-1288-12 degraded: %s %q, confirmed %v", r.job.Status, r.job.Error, c.emailConfirmed("deg"))
		}
	})
}

// TC-1288-13: set_email sets the address confirmed for composite roles that
// give accounts.confirm_email (admin through a group only, a custom role
// carrying it) and unconfirmed otherwise, the outcome saying which; a
// failed composite read fails the step and sets nothing.
func TestChanges_TC1288_13_SetEmailConfirms(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	c.done("ga", "ga@example.invalid")
	c.groupIn("GA", []string{"admin"}, "ga")
	for sub, roles := range map[string][]string{"op": {"operator"}, "vw": {"viewer"}, "none": nil, "cc": {rConf1288}, "cn": {rNo1288}} {
		c.done(sub, sub+"@example.invalid", roles...)
	}
	for sub, want := range map[string]bool{"ga": true, "op": false, "vw": false, "none": false, "cc": true, "cn": false} {
		addr := "new-" + sub + "@example.invalid"
		r := c.run(t, adminSubmitter, KindSetEmail, AccountSpec{AccountID: sub}, false, addr)
		if r.job.Status != jobs.StatusSucceeded || r.out(StepChange)["confirmed"] != want || c.emailConfirmed(sub) != want {
			t.Errorf("TC-1288-13 %s: %s %q, outcome %v, confirmed %v; want %v", sub, r.job.Status, r.job.Error, r.out(StepChange),
				c.emailConfirmed(sub), want)
		}
	}
	c.kc.fail = failing(http.MethodGet, "/users/cc/role-mappings/clients/"+consoleUUID+"/composite", 1)
	n := len(c.log.only("set-email"))
	if r := c.run(t, adminSubmitter, KindSetEmail, AccountSpec{AccountID: "cc"}, false, "later@example.invalid"); r.job.Status != jobs.StatusFailed ||
		len(c.log.only("set-email")) != n {
		t.Errorf("TC-1288-13 a failed read: %s, set-email writes %d", r.job.Status, len(c.log.only("set-email"))-n)
	}
}

// acks1288 is the group acknowledgement over roles, a record listing
// nothing, and the role table tab.
func acks1288(t *testing.T, roles map[string][]string, tab *authz.RoleTable) *Acks {
	t.Helper()
	var tables authz.RoleTables
	if tab != nil {
		r, err := authz.NewRoles(tab)
		if err != nil {
			t.Fatal(err)
		}
		tables = r
	}
	a, err := NewAcks(AcksDeps{Facts: &factsCheck{}, Apps: NoAppSignIns{}, GroupRoles: &groupRolesFake{roles: roles},
		GroupAppRows: &mapRecord{rows: map[string][]string{}}, Roles: tables})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func confirmGroup(t *testing.T, a *Acks, gid, token string) (*Confirmation, error) {
	t.Helper()
	return a.Confirm(context.Background(), KindSetGroupApps, []byte(`{"groupId":"`+gid+`","clients":["ext-a"]}`), token)
}

// TC-1288-14: on the live table, the built-in roles give the previous
// release's exact sentences, and its token, so a token issued before the
// update is still accepted; viewer or no role gives none.
func TestGroupAppAcks_TC1288_14_BuiltinUnchanged(t *testing.T) {
	roles := map[string][]string{"ga": {"admin"}, "go": {"operator"}, "gb": {"admin", "operator"}, "gv": {"viewer"}, "gn": {}}
	a := acks1288(t, roles, table1288())
	const tail = " in Rasputin. This app will also receive the group's name. Some apps give administrator rights from group names."
	for gid, c := range map[string]struct {
		sentence   string
		privileged []string
	}{
		"ga": {"People in this group get the Administrator role" + tail, []string{"admin"}},
		"go": {"People in this group get the Operator role" + tail, []string{"operator"}},
		"gb": {"People in this group get the Administrator and Operator roles" + tail, []string{"admin", "operator"}},
	} {
		old := stateToken(append(append([]string{KindSetGroupApps, gid}, c.privileged...), "ext-a")...)
		got, err := confirmGroup(t, a, gid, "")
		if err != nil || got == nil || got.Sentence != c.sentence || got.Token != old {
			t.Errorf("TC-1288-14 %s: %+v, %v", gid, got, err)
		}
		if again, err := confirmGroup(t, a, gid, old); err != nil || again != nil {
			t.Errorf("TC-1288-14 %s: the previous release's token: %+v, %v", gid, again, err)
		}
	}
	for _, gid := range []string{"gv", "gn"} {
		if got, err := confirmGroup(t, a, gid, ""); err != nil || got != nil {
			t.Errorf("TC-1288-14 %s: %+v, %v; want none", gid, got, err)
		}
	}
}

// TC-1288-15: a privileged custom role is named by its display name, after
// the built-in roles; a read-only one, or one the table lacks, gives none;
// under a degraded table a custom role is an ErrIdentityUnavailable error,
// and admin alone gives today's sentence.
func TestGroupAppAcks_TC1288_15_CustomRoles(t *testing.T) {
	const tail = " in Rasputin. This app will also receive the group's name. Some apps give administrator rights from group names."
	roles := map[string][]string{"gh": {rA1288}, "gah": {"admin", rA1288}, "gr": {rB1288}, "gx": {rStray1288}}
	a := acks1288(t, roles, table1288())
	for gid, want := range map[string]string{
		"gh":  "People in this group get the Helpers role" + tail,
		"gah": "People in this group get the Administrator and Helpers roles" + tail,
	} {
		if got, err := confirmGroup(t, a, gid, ""); err != nil || got == nil || got.Sentence != want {
			t.Errorf("TC-1288-15 %s: %+v, %v", gid, got, err)
		}
	}
	for _, gid := range []string{"gr", "gx"} {
		if got, err := confirmGroup(t, a, gid, ""); err != nil || got != nil {
			t.Errorf("TC-1288-15 %s: %+v, %v; want none", gid, got, err)
		}
	}
	roles["gadm"] = []string{"admin"}
	deg := acks1288(t, roles, authz.BuiltinRoleTable())
	if got, err := confirmGroup(t, deg, "gh", ""); !errors.Is(err, ErrIdentityUnavailable) || got != nil {
		t.Errorf("TC-1288-15 degraded custom role: %+v, %v", got, err)
	}
	if got, err := confirmGroup(t, deg, "gadm", ""); err != nil || got == nil || got.Sentence != "People in this group get the Administrator role"+tail {
		t.Errorf("TC-1288-15 degraded admin: %+v, %v", got, err)
	}
}

// waitingWorld is TC-1288-16's accounts: enabled, no app access, no
// designation unless named. It returns the subjects expected waiting.
func waitingWorld(t *testing.T, c *changeHarness) map[string]bool {
	t.Helper()
	c.kc.mu.Lock()
	c.kc.users = map[string]*kcUser{}
	c.kc.mu.Unlock()
	c.done("a", "a@example.invalid", rEmpty1288)
	c.done("b", "b@example.invalid")
	c.groupIn("GE", []string{rEmpty1288}, "b")
	for _, r := range authz.RoleNames() {
		c.done("c-"+r, "c-"+r+"@example.invalid", r)
		c.done("d-"+r, "d-"+r+"@example.invalid")
		c.groupIn("G-"+r, []string{r}, "d-"+r)
	}
	c.done("e", "e@example.invalid")
	c.done("f", "f@example.invalid")
	if err := c.designations.Designate(t.Context(), Designation{Sub: "f", AppRole: AppUser, Reason: ReasonWaiting}); err != nil {
		t.Fatal(err)
	}
	c.done("g", "g@example.invalid", rStray1288)
	c.kc.add(person{sub: "off", name: "off", email: "off@example.invalid", enabled: false, actions: []any{}})
	return map[string]bool{"e": true, "f": true}
}

// TC-1288-16: holding any role, built-in or custom, own or through a group,
// a role the table lacks included, means not waiting; no role means waiting,
// a waiting designation too; a disabled account never waits.
func TestWaiting_TC1288_16_AnyRole(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	want := waitingWorld(t, c)
	w, err := NewWaiting(c.users, c.designations)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.Count(t.Context()); err != nil || n != len(want) {
		t.Errorf("TC-1288-16: Count %d, %v; want %d", n, err, len(want))
	}
	holders, err := c.users.ConsoleRoleHolders(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"a", "b", "c-admin", "c-operator", "c-viewer", "d-admin", "d-operator", "d-viewer", "g"} {
		if !holders[sub] {
			t.Errorf("TC-1288-16 %s: not a role holder", sub)
		}
	}
	for _, sub := range []string{"e", "f", "off"} {
		if holders[sub] {
			t.Errorf("TC-1288-16 %s: a role holder", sub)
		}
	}
}

// TC-1288-17: the people read's waiting agrees with Count's, on the
// TC-1288-16 accounts.
func TestDirectory_TC1288_17_WaitingAgrees(t *testing.T) {
	c := newChangeHarness(t)
	c.use1288(t)
	want := waitingWorld(t, c)
	d, err := NewDirectory(DirectoryDeps{Users: unlockedUsers{c.users}, Designations: c.designations, Roles: c.roles})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := d.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		if r.Waiting {
			got[r.ID] = true
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("TC-1288-17: the rows waiting %v, want %v", got, want)
	}
}

// TC-1288-18: OwnRolesByAccount errors on a failed roles read, a failed
// holders read, a full page and a holder with no id; the people read is
// then a *ReadError "roles" with no rows, and Count and Full error.
func TestUsers_TC1288_18_OwnRolesFailClosed(t *testing.T) {
	c := newChangeHarness(t)
	for what, fail := range map[string]func(string, string) error{
		"the console client's roles": failing(http.MethodGet, "/clients/"+consoleUUID+"/roles?briefRepresentation=true", 1),
		"a role's holders":           failing(http.MethodGet, "/clients/"+consoleUUID+"/roles/operator/users?briefRepresentation=true&first=0&max=1000", 1),
	} {
		c.kc.fail = fail
		if got, err := c.users.OwnRolesByAccount(t.Context()); err == nil {
			t.Errorf("TC-1288-18 %s failing: %v, want an error", what, got)
		}
	}
	c.kc.fail = nil
	c.kc.fullPage = true
	if got, err := c.users.OwnRolesByAccount(t.Context()); err == nil {
		t.Errorf("TC-1288-18 a full page: %v, want an error", got)
	}
	d, err := NewDirectory(DirectoryDeps{Users: unlockedUsers{c.users}, Designations: c.designations})
	if err != nil {
		t.Fatal(err)
	}
	var re *ReadError
	if rows, err := d.List(t.Context()); !errors.As(err, &re) || re.Cause != "roles" || rows != nil {
		t.Errorf("TC-1288-18 Directory.List: %v, %v", rows, err)
	}
	w, err := NewWaiting(c.users, c.designations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Count(t.Context()); err == nil {
		t.Error("TC-1288-18: Count over a full page did not error")
	}
	if _, err := w.Full(t.Context()); err == nil {
		t.Error("TC-1288-18: Full over a full page did not error")
	}
	adm := &pathAdmin{answers: map[string]any{
		"/admin/realms/rasputin/clients?clientId=":    []map[string]string{{"id": "c"}},
		"/admin/realms/rasputin/clients/c/roles?":     []map[string]string{{"name": "viewer"}},
		"/admin/realms/rasputin/clients/c/roles/view": []map[string]any{{"username": "no-id"}},
	}}
	u, err := NewUsers(UsersDeps{Admin: adm, Realm: realm, ConsoleClient: consoleClient})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := u.OwnRolesByAccount(t.Context()); err == nil {
		t.Errorf("TC-1288-18 a holder with no id: %v, want an error", got)
	}
}

// TC-1288-19: a person's row carries their own counted roles, the built-in
// cover as role and ownRole, the held roles, where each group role comes
// from, and the operations those roles give, self ones included; under a
// degraded table the custom roles drop out and the person still doesn't
// wait (F-1288-02: roleFrom reads the table too).
func TestDirectory_TC1288_19_PersonRow(t *testing.T) {
	u := &dirUsers{
		people: []Listed{{ID: "p", Person: Person{Username: "p", Enabled: true}}, {ID: "q", Person: Person{Username: "q", Enabled: true}}},
		roles:  map[string][]string{"p": {"operator", "viewer", rA1288}},
		groups: map[string][]string{"p": {"G"}}, rgroups: []Group{{ID: "G", Name: "Gee", Roles: []string{rB1288}}},
		credCalls: map[string]int{},
	}
	row := func(tab *authz.RoleTable) (map[string]json.RawMessage, PersonRow) {
		t.Helper()
		r, err := authz.NewRoles(tab)
		if err != nil {
			t.Fatal(err)
		}
		d, err := NewDirectory(DirectoryDeps{Users: u, Designations: listDes{}, Roles: r})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := d.List(t.Context())
		if err != nil || len(rows) != 2 {
			t.Fatalf("rows %v, %v", rows, err)
		}
		b, _ := json.Marshal(rows[0])
		var m map[string]json.RawMessage
		_ = json.Unmarshal(b, &m)
		if q, _ := json.Marshal(rows[1]); !strings.Contains(string(q), `"ownRoles":[]`) {
			t.Errorf("TC-1288-19 no roles: %s", q)
		}
		return m, rows[0]
	}
	tab := table1288()
	m, p := row(tab)
	held := []string{"operator", rA1288, rB1288, "viewer"}
	wantOps, _ := json.Marshal(authz.For(authz.Subject{Sub: "p", Roles: held, Table: tab}).Operations())
	for field, want := range map[string]string{
		"ownRoles":       `["operator","` + rA1288 + `","viewer"]`,
		"role":           `"operator"`,
		"ownRole":        `"operator"`,
		"effectiveRoles": `["operator","` + rA1288 + `","` + rB1288 + `","viewer"]`,
		"roleFrom":       `{"` + rB1288 + `":["Gee"]}`,
		"operations":     string(wantOps),
		"waiting":        "false",
	} {
		if string(m[field]) != want {
			t.Errorf("TC-1288-19 %s: %s, want %s", field, m[field], want)
		}
	}
	if !slices.ContainsFunc(p.Operations, func(o authz.OperationRef) bool { return o.Name == "me.read" }) ||
		!slices.ContainsFunc(p.Operations, func(o authz.OperationRef) bool { return o.Name == "accounts.read" }) {
		t.Errorf("TC-1288-19: operations %v lack a self operation or rA's", p.Operations)
	}
	m, _ = row(authz.BuiltinRoleTable())
	wantOps, _ = json.Marshal(authz.For(authz.Subject{Sub: "p", Roles: []string{"operator", "viewer"}}).Operations())
	for field, want := range map[string]string{
		"ownRoles":       `["operator","viewer"]`,
		"effectiveRoles": `["operator","viewer"]`,
		"operations":     string(wantOps),
		"waiting":        "false",
	} {
		if string(m[field]) != want {
			t.Errorf("TC-1288-19 degraded %s: %s, want %s", field, m[field], want)
		}
	}
	if _, ok := m["roleFrom"]; ok {
		t.Errorf("TC-1288-19 degraded: roleFrom %s names a role the table lacks", m["roleFrom"])
	}
}

// TC-1288-20: each group row carries what its roles give, read through the
// table, never a self operation; under a degraded table a custom role adds
// nothing.
func TestGroupsView_TC1288_20_Operations(t *testing.T) {
	page := func(tab *authz.RoleTable) GroupsPage {
		t.Helper()
		r, err := authz.NewRoles(tab)
		if err != nil {
			t.Fatal(err)
		}
		d := viewFixture()
		d.Groups = viewGroups{gs: []Group{{ID: "v", Roles: []string{"viewer"}}, {ID: "oa", Roles: []string{"operator", rA1288}}, {ID: "n"}}}
		d.Roles = r
		v, err := NewGroupsView(d)
		if err != nil {
			t.Fatal(err)
		}
		p, err := v.Page(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	builtin := (*authz.RoleTable)(nil)
	names := func(ops []authz.OperationRef) []string {
		out := []string{}
		for _, o := range ops {
			out = append(out, o.Name)
		}
		return out
	}
	healthy := page(table1288())
	if got := names(healthy.Groups[0].Operations); !slices.Equal(got, names(builtin.Gives([]string{"viewer"}).Operations())) {
		t.Errorf("TC-1288-20 viewer: %v", got)
	}
	opPlusA := append(names(builtin.Gives([]string{"operator"}).Operations()), "accounts.read")
	if got := names(healthy.Groups[1].Operations); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(opPlusA))) {
		t.Errorf("TC-1288-20 operator and rA: %v, want operator's and accounts.read", got)
	}
	if b, _ := json.Marshal(healthy.Groups[2]); !strings.Contains(string(b), `"operations":[]`) {
		t.Errorf("TC-1288-20 no roles: %s", b)
	}
	for _, g := range healthy.Groups {
		if slices.Contains(names(g.Operations), "me.read") {
			t.Errorf("TC-1288-20 %s: a self operation", g.ID)
		}
	}
	deg := page(authz.BuiltinRoleTable())
	if got := names(deg.Groups[1].Operations); !slices.Equal(got, names(builtin.Gives([]string{"operator"}).Operations())) {
		t.Errorf("TC-1288-20 degraded: %v", got)
	}
}
