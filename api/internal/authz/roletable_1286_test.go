package authz

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Roles as data (geekdojo/geekdojo-brain#1286): the role table For reads.
// Every assertion is on operations (HasOp and set equality), never the
// Capability bridge.

const customA = "r-0123456789ab"

// TC-1286-01: unknown, zero and retired numbers give nothing, and so do live
// numbers no role may carry (138 repair, 131 jobs.submit, 128 me.read,
// F-1286-13); a known assignable one counts, and the set is exactly self
// plus it.
func TestRoleTable_TC1286_01_UnknownNumbers(t *testing.T) {
	nonAssignable := []Operation{138, 131, 128}
	for _, o := range nonAssignable {
		if !live(o) || assignableOps.HasOp(o) {
			t.Fatalf("operation %d: live %v assignable %v, want a live number no role may carry", o, live(o), assignableOps.HasOp(o))
		}
	}
	tab := NewRoleTable([]RoleDef{{ID: customA, Ops: append([]Operation{1, 24, 0, 4000, 65535}, nonAssignable...)}})
	got := For(Subject{Sub: "s", Roles: []string{customA}, Table: tab})
	if !got.HasOp(1) {
		t.Error("operation 1 is not held")
	}
	for _, o := range []Operation{24, 0, 4000, 65535, 138} {
		if got.HasOp(o) {
			t.Errorf("operation %d is held", o)
		}
	}
	if got != selfSet.withOp(1) {
		t.Errorf("set %v, want self plus 1", got.Operations())
	}
	// The role alone, without self, gives exactly 1: none of the
	// non-assignable numbers, self's included, comes from the role.
	if role := tab.set([]string{customA}); role != (Set{}).withOp(1) {
		t.Errorf("the role gives %v, want only 1", role.Operations())
	}
	if got.covers(repairSet) {
		t.Error("the role gives the repair task")
	}
}

// TC-1286-02: a role ID the table lacks, or one of another case or shape,
// gives self only.
func TestRoleTable_TC1286_02_UnknownIDs(t *testing.T) {
	tab := NewRoleTable([]RoleDef{{ID: customA, Ops: []Operation{1, 2}}})
	self := For(Subject{Sub: "s"})
	if self != selfSet {
		t.Fatalf("For with no role = %v, want self", self.Operations())
	}
	for _, id := range []string{"r-ffffffffffff", "Admin", "ADMIN", "admin ", "Administrator", "r-0123456789AB", "r-123", "", "gear-admin"} {
		if got := For(Subject{Sub: "s", Roles: []string{id}, Table: tab}); got != self {
			t.Errorf("%q: %v, want self only", id, got.Operations())
		}
	}
}

// TC-1286-03: stored rows named for the built-in roles, or of another
// shape, change nothing and are not listed; a well-formed custom role is.
func TestRoleTable_TC1286_03_BuiltinsNotOverridden(t *testing.T) {
	var ops []Operation
	for o := Operation(83); o <= 114; o++ {
		ops = append(ops, o)
	}
	tab := NewRoleTable([]RoleDef{{ID: "admin", Ops: []Operation{1}}, {ID: "operator", Ops: ops}, {ID: "viewer", Ops: []Operation{40}},
		{ID: "x-bad", Ops: []Operation{40}}, {ID: customA, Name: "Helpers", Ops: []Operation{1}}})
	for _, r := range RoleNames() {
		if got, want := For(Subject{Sub: "s", Roles: []string{r}, Table: tab}), For(Subject{Sub: "s", Roles: []string{r}}); got != want {
			t.Errorf("%s: %v, want the code's %v", r, got.Operations(), want.Operations())
		}
	}
	views := tab.Roles()
	var ids []string
	for _, v := range views {
		ids = append(ids, v.ID)
		if v.BuiltIn && !slices.Equal(v.Operations, roleSets[Role(v.ID)].Operations()) {
			t.Errorf("%s lists %v, want its code operations", v.ID, v.Operations)
		}
	}
	if !slices.Equal(ids, []string{"admin", "operator", "viewer", customA}) {
		t.Errorf("Roles() IDs %v", ids)
	}
	for _, v := range views[:3] {
		if !v.BuiltIn {
			t.Errorf("%s is not flagged built in", v.ID)
		}
	}
	if views[3].BuiltIn {
		t.Error("the custom role is flagged built in")
	}
}

// TC-1286-04: with no custom role, every table answers exactly what the
// built-in roles answer today, and an empty Sub holds nothing.
func TestRoleTable_TC1286_04_NoCustomRoleUnchanged(t *testing.T) {
	names := RoleNames()
	var combos [][]string
	for mask := 0; mask < 1<<len(names); mask++ {
		var c []string
		for i, n := range names {
			if mask&(1<<i) != 0 {
				c = append(c, n)
			}
		}
		combos = append(combos, c)
	}
	combos = append(combos, []string{""}, []string{"gear-admin"}, []string{"r-000000000000"})
	tables := map[string]*RoleTable{
		"nil": nil, "NewRoleTable(nil)": NewRoleTable(nil), "BuiltinRoleTable": BuiltinRoleTable(),
		"unrelated custom": NewRoleTable([]RoleDef{{ID: "r-999999999999", Ops: []Operation{40, 41}}}),
	}
	for _, roles := range combos {
		want := rolesSet(roles).union(selfSet)
		for name, tab := range tables {
			if got := For(Subject{Sub: "s", Roles: roles, Table: tab}); got != want {
				t.Errorf("%v under %s: %v, want %v", roles, name, got.Operations(), want.Operations())
			}
			if got := For(Subject{Roles: roles, Table: tab}); got != (Set{}) {
				t.Errorf("%v under %s with no Sub: %v, want nothing", roles, name, got.Operations())
			}
		}
	}
}

// opsList is the numbers a set of tasks covers.
func opsList(s Set) []Operation {
	var out []Operation
	for _, r := range s.Operations() {
		out = append(out, r.No)
	}
	return out
}

// TC-1286-05: Replace swaps the whole table: a snapshot keeps its answer,
// concurrent readers each see one whole table, and nil is refused.
func TestRoleTable_TC1286_05_WholeSwap(t *testing.T) {
	const ra, rb = "r-aaaaaaaaaaaa", "r-bbbbbbbbbbbb"
	view := opsList(tasksSet(TaskView))
	a := NewRoleTable([]RoleDef{{ID: ra, Ops: view}})
	b := NewRoleTable([]RoleDef{{ID: ra}, {ID: rb, Ops: view}})
	roles, err := NewRoles(a)
	if err != nil {
		t.Fatal(err)
	}
	s := roles.Current()
	if err := roles.Replace(b); err != nil {
		t.Fatal(err)
	}
	withView := selfSet.union(tasksSet(TaskView))
	if For(Subject{Sub: "x", Roles: []string{ra}, Table: s}) != withView || For(Subject{Sub: "x", Roles: []string{rb}, Table: s}) != selfSet {
		t.Error("the snapshot changed with Replace")
	}
	cur := roles.Current()
	if For(Subject{Sub: "x", Roles: []string{ra}, Table: cur}) != selfSet || For(Subject{Sub: "x", Roles: []string{rb}, Table: cur}) != withView {
		t.Error("Current does not give the new table")
	}
	both := []string{ra, rb}
	wantA, wantB := For(Subject{Sub: "x", Roles: both, Table: a}), For(Subject{Sub: "x", Roles: both, Table: b})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	bad := 0
	for range 16 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				got := For(Subject{Sub: "x", Roles: both, Table: roles.Current()})
				if got != wantA && got != wantB {
					mu.Lock()
					bad++
					mu.Unlock()
				}
			}
		})
	}
	for i := range 10000 {
		next := a
		if i%2 == 1 {
			next = b
		}
		if err := roles.Replace(next); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if bad != 0 {
		t.Errorf("%d reads saw neither table whole", bad)
	}
	if _, err := NewRoles(nil); err == nil {
		t.Error("NewRoles(nil) was accepted")
	}
	before := roles.Current()
	if err := roles.Replace(nil); err == nil || roles.Current() != before {
		t.Errorf("Replace(nil) = %v, current changed %v", err, roles.Current() != before)
	}
	if (*Roles)(nil).Current() != nil {
		t.Error("a nil Roles has a table")
	}
}

// TC-1286-06: Roles() lists the built-in roles first, then the custom
// roles by name, each with only the operations it gives (a custom role, only
// assignable ones); the JSON is pinned.
func TestRoleTable_TC1286_06_RolesView(t *testing.T) {
	tab := NewRoleTable([]RoleDef{
		{ID: "r-000000000001", Name: "Zeta", Description: "Last.", Ops: []Operation{1, 24, 4000, 138, 131, 128}},
		{ID: "r-000000000002", Name: "Alpha", Description: "First.", Ops: []Operation{2}},
	})
	v := tab.Roles()
	if len(v) != 5 {
		t.Fatalf("%d roles", len(v))
	}
	for i, want := range []struct{ id, name string }{{"admin", "Administrator"}, {"operator", "Operator"}, {"viewer", "Viewer"}} {
		if v[i].ID != want.id || v[i].Name != want.name || !v[i].BuiltIn {
			t.Errorf("role %d = %+v, want %s %s built in", i, v[i], want.id, want.name)
		}
		if !slices.Equal(v[i].Operations, roleSets[Role(want.id)].Operations()) ||
			!slices.IsSortedFunc(v[i].Operations, func(a, b OperationRef) int { return int(a.No) - int(b.No) }) {
			t.Errorf("%s operations %v", want.id, v[i].Operations)
		}
	}
	if v[3].Name != "Alpha" || v[3].Description != "First." || v[3].BuiltIn || v[4].Name != "Zeta" || v[4].Description != "Last." || v[4].BuiltIn {
		t.Errorf("custom roles %+v %+v", v[3], v[4])
	}
	if !slices.Equal(v[4].Operations, []OperationRef{{1, "jobs.read"}}) {
		t.Errorf("Zeta's operations %v", v[4].Operations)
	}
	// F-1286-13: Roles() never lists an operation no role may carry, the
	// same rule OperationList flags with Assignable.
	for _, r := range v {
		for _, o := range r.Operations {
			if o.No == 138 || (!r.BuiltIn && !assignableOps.HasOp(o.No)) {
				t.Errorf("role %s lists %d %s, which no role may carry", r.ID, o.No, o.Name)
			}
		}
	}
	b, err := json.Marshal(v[3])
	if err != nil {
		t.Fatal(err)
	}
	const golden = `{"id":"r-000000000002","name":"Alpha","description":"First.","builtIn":false,"operations":[{"no":2,"name":"nodes.read"}]}`
	if string(b) != golden {
		t.Errorf("JSON %s, want %s", b, golden)
	}
	if got := (*RoleTable)(nil).Roles(); len(got) != 3 {
		t.Errorf("a nil table lists %d roles", len(got))
	}
}

// TC-1286-07: the operation and task lists of /api/roles/operations.
func TestOperationList_TC1286_07(t *testing.T) {
	ops := OperationList()
	var live []operationInfo
	for _, op := range operationTable {
		if !op.Retired {
			live = append(live, op)
		}
	}
	if len(ops) != len(live) {
		t.Fatalf("%d operations, want %d", len(ops), len(live))
	}
	for i, op := range live {
		got := ops[i]
		if got.No != op.No || got.Name != op.Name || got.Sentence != op.Sentence || got.Task != op.Task || got.Read != op.Read ||
			got.Self != op.Self || got.Privileged != op.Privileged || got.Assignable != op.Assignable {
			t.Errorf("entry %d = %+v, want %+v", i, got, op)
		}
		if i > 0 && ops[i-1].No >= got.No {
			t.Errorf("entry %d out of number order", i)
		}
		if got.No == 24 || got.No == 136 {
			t.Errorf("the retired %d is listed", got.No)
		}
	}
	tl := TaskList()
	titles := []string{"View", "Apps", "Host-level apps", "Secrets", "Updates", "Nodes", "Firewall", "Private network", "BMC",
		"System", "Accounts", "Identity service", "Network sign-in settings", "Your own account", "Repair"}
	if len(tl) != 15 {
		t.Fatalf("%d tasks", len(tl))
	}
	ids := map[Task]bool{}
	for i, tv := range tl {
		if tv.ID != tasks()[i] || tv.Title != titles[i] {
			t.Errorf("task %d = %+v, want %s %q", i, tv, tasks()[i], titles[i])
		}
		ids[tv.ID] = true
	}
	for _, op := range ops {
		if !ids[op.Task] {
			t.Errorf("operation %d's task %s is not listed", op.No, op.Task)
		}
	}
	b, _ := json.Marshal(ops[0])
	if want := `{"no":1,"name":"jobs.read","sentence":"read jobs, their steps and events; the jobs stream","task":"view","read":true,"self":false,"privileged":false,"assignable":true}`; string(b) != want {
		t.Errorf("operation JSON %s", b)
	}
	if b, _ := json.Marshal(tl[2]); !strings.EqualFold(string(b), `{"id":"apps.host","title":"Host-level apps"}`) {
		t.Errorf("task JSON %s", b)
	}
}
