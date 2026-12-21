package authz

import "testing"

// TC-322-23 (the table half): PassesAsSelf is true for self, bridge,
// selfOrOthers on one's own account and a kind the table does not know, and
// false for control, repair, app and others shapes.
func TestPassesAsSelf_TC322_23(t *testing.T) {
	alice := Person(Subject{Sub: "alice", Roles: []string{"admin"}})
	bridgeAlice := BridgeGrant("alice")
	own := []byte(`{"accountId":"alice"}`)
	other := []byte(`{"accountId":"bob"}`)
	for _, c := range []struct {
		name string
		kind string
		spec []byte
		by   Submitter
		want bool
	}{
		{"self", "accounts.remove_credential", own, alice, true},
		{"bridge", "accounts.set_first_password", own, bridgeAlice, true},
		{"selfOrOthers on own", "accounts.sign_out", own, alice, true},
		{"selfOrOthers on another", "accounts.sign_out", other, alice, false},
		{"unknown kind", "no.such.kind", own, alice, true},
		{"control", "node.reboot", []byte(`{"nodeId":"c01"}`), alice, false},
		{"repairOnly", "accounts.repair_reset", own, RepairSession(), false},
		{"repairOr", "identity.restart", nil, alice, false},
		{"appTier", "app.stop", []byte(`{"appId":"a1"}`), alice, false},
		{"others", "accounts.disable", other, alice, false},
		{"othersOrOwn", "accounts.set_groups", own, alice, false},
		{"sysOnly", "identity.revoke", nil, alice, true},
	} {
		if got := PassesAsSelf(c.kind, c.spec, c.by); got != c.want {
			t.Errorf("%s: PassesAsSelf = %v, want %v", c.name, got, c.want)
		}
	}
}
