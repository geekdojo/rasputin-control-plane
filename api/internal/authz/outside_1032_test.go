package authz

import "testing"

// TC-1032-19: rows 140 and 141 are identity, privileged and assignable, the
// largest number is 141, the ack kind is a control kind declaring 141, the
// add, edit and remove kinds declare 117-119, and rows 117-120 are unchanged.
func TestOperations_TC1032_19(t *testing.T) {
	want := map[Operation]opLine{
		117: {117, "identity.clients.add", "identity", false, false, true, true, false},
		118: {118, "identity.clients.edit", "identity", false, false, true, true, false},
		119: {119, "identity.clients.remove", "identity", false, false, true, true, false},
		120: {120, "identity.rotate_signing_key", "identity", false, false, true, true, false},
		140: {140, "identity.clients.read", "identity", false, false, true, true, false},
		141: {141, "identity.acknowledge_reimport", "identity", false, false, true, true, false},
	}
	found := 0
	for _, op := range operationTable {
		if w, ok := want[op.No]; ok {
			found++
			if g := (opLine{op.No, op.Name, op.Task, op.Read, op.Self, op.Privileged, op.Assignable, op.Retired}); g != w {
				t.Errorf("operation %d = %+v, want %+v", op.No, g, w)
			}
		}
	}
	if found != len(want) || lastOperation != 141 {
		t.Errorf("found %d of %d rows; lastOperation %d", found, len(want), lastOperation)
	}
	if r, ok := kindTable["identity.acknowledge_reimport"]; !ok || r.shape != control || KindOperation("identity.acknowledge_reimport") != 141 {
		t.Errorf("identity.acknowledge_reimport = %+v, %v; want control, operation 141", r, ok)
	}
	for k, op := range map[string]Operation{"identity.clients.add": 117, "identity.clients.edit": 118, "identity.clients.remove": 119} {
		if got := KindOperation(k); got != op {
			t.Errorf("KindOperation(%s) = %d, want %d", k, got, op)
		}
	}
	if !For(Subject{Sub: "x", Roles: []string{"admin"}}).HasOp(140) || For(Subject{Sub: "x", Roles: []string{"operator"}}).HasOp(140) ||
		For(Subject{Sub: "x", Roles: []string{"viewer"}}).HasOp(141) {
		t.Error("140 and 141 are not the Administrator's alone among the built-in roles")
	}
}
