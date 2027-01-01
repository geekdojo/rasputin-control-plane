package authz

import "testing"

// TC-1228-18: the runner pool's three owner kinds map to operations 142, 143
// and 144, each in the nodes task, Privileged and Assignable, with the kind
// shape control; runner_pool.start is system-only and no role holds it.
func TestTC1228_18_RunnerPoolKindsAndOperations(t *testing.T) {
	want := map[string]opLine{
		"runner_pool.set_members": {142, "runner_pool.set_members", "nodes", false, false, true, true, false},
		"runner_pool.set_network": {143, "runner_pool.set_network", "nodes", false, false, true, true, false},
		"runner_pool.set_limit":   {144, "runner_pool.set_limit", "nodes", false, false, true, true, false},
	}
	for kind, w := range want {
		r, ok := kindTable[kind]
		if !ok || r.shape != control {
			t.Errorf("TC-1228-18 %s = %+v, %v; want shape control", kind, r, ok)
		}
		if got := KindOperation(kind); got != w.No {
			t.Errorf("TC-1228-18 KindOperation(%s) = %d, want %d", kind, got, w.No)
		}
		op := operations[w.No]
		if g := (opLine{op.No, op.Name, op.Task, op.Read, op.Self, op.Privileged, op.Assignable, op.Retired}); g != w {
			t.Errorf("TC-1228-18 operation %d = %+v, want %+v", w.No, g, w)
		}
		if SystemOnly(kind) {
			t.Errorf("TC-1228-18 %s is system-only; an owner submits it", kind)
		}
		if !heldSet("admin").HasOp(w.No) {
			t.Errorf("TC-1228-18 the Administrator does not hold %s", kind)
		}
		for _, r := range []string{"operator", "viewer"} {
			if heldSet(r).HasOp(w.No) {
				t.Errorf("TC-1228-18 the %s role holds %s", r, kind)
			}
		}
	}
	if !Known("runner_pool.start") || !SystemOnly("runner_pool.start") || KindOperation("runner_pool.start") != 0 {
		t.Errorf("TC-1228-18 runner_pool.start: Known %v, SystemOnly %v, operation %d; want true, true, 0",
			Known("runner_pool.start"), SystemOnly("runner_pool.start"), KindOperation("runner_pool.start"))
	}
}
