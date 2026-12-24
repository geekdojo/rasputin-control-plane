package authz

import (
	"fmt"
	"slices"
	"testing"
)

// TC-1292-01: gear-admin is an unknown network value, refused with the same
// code and sentence as gear-root; the two remaining grants are not refused.
func TestTC1292_01_GearAdminIsUnknown(t *testing.T) {
	try := func(net []string) error {
		f := newFake(complete("a", "admin"), complete("t", "viewer"))
		var rec recorder
		_, err := guard(t, f).Change(t.Context(), "a", RoleChange{Target: "t", Op: OpSetNetwork, Network: net, Fresh: true}, rec.apply)
		if err != nil && rec.calls != 0 {
			t.Errorf("TC-1292-01 %v: refused but applied", net)
		}
		return err
	}
	const code, sentence = "unknown_network", "That network access doesn't exist."
	wantRefusal(t, "TC-1292-01 gear-root", try([]string{"gear-root"}), code, sentence)
	for _, net := range [][]string{{"gear-admin"}, {NetworkJoin, "gear-admin"}, {NetworkGearRead, "gear-admin"}} {
		wantRefusal(t, fmt.Sprintf("TC-1292-01 %v", net), try(net), code, sentence)
	}
	for _, net := range [][]string{{}, {NetworkJoin}, {NetworkGearRead}, {NetworkJoin, NetworkGearRead}} {
		if err := try(net); err != nil {
			t.Errorf("TC-1292-01 %v refused: %v", net, err)
		}
	}
}

// TC-1292-02: the privilege table's shape after the retirement.
func TestTC1292_02_PrivilegeShape(t *testing.T) {
	if got := NetworkGrants(); !slices.Equal(slices.Sorted(slices.Values(got)), []string{NetworkGearRead, NetworkJoin}) {
		t.Errorf("TC-1292-02 NetworkGrants() = %v, want join and gear-read", got)
	}
	if RetiredNetworkLevel != "gear-admin" {
		t.Errorf("TC-1292-02 RetiredNetworkLevel = %q", RetiredNetworkLevel)
	}
	stored := AccountFacts{Sub: "t", AppRole: AppRoleUser, Network: []string{RetiredNetworkLevel}}
	if l := PrivilegedLevels(stored); !l.Empty() {
		t.Errorf("TC-1292-02 PrivilegedLevels(stored gear-admin) = %+v, want empty", l)
	}
	for _, f := range []AccountFacts{{Sub: "t"}, stored} {
		for _, net := range []string{RetiredNetworkLevel, NetworkGearRead} {
			if RaisesPrivilege(f, RoleChange{Op: OpSetNetwork, Network: []string{net}}, false) {
				t.Errorf("TC-1292-02 RaisesPrivilege(%v, set_network %s) = true", f.Network, net)
			}
		}
	}
}

// TC-1292-23: the retired 136 resolves to nothing at every lookup.
func TestTC1292_23_RetiredOpResolvesToNothing(t *testing.T) {
	if got := OperationNamed("accounts.enrol_gear_code"); got != 0 {
		t.Errorf("OperationNamed = %d, want 0", got)
	}
	if Operation(136).Name() != "" {
		t.Error("Operation(136) has a name")
	}
	if read, self := OperationFlags(136); read || self {
		t.Errorf("OperationFlags(136) = %v, %v", read, self)
	}
	if (Set{}).withOp(136) != (Set{}) {
		t.Error("withOp(136) added a retired number")
	}
	for name, s := range map[string]Set{"none": heldSet(), "bridge": BridgeGrant("a").Capabilities(), "self": selfSet} {
		if s.HasOp(136) {
			t.Errorf("%s holds 136", name)
		}
	}
	ops := OperationList()
	if len(ops) != 139 || slices.ContainsFunc(ops, func(o OperationView) bool { return o.No == 136 }) {
		t.Errorf("OperationList has %d entries or lists 136", len(ops))
	}
}

// TC-1292-25: the retired kind is refused unknown_kind to every submitter,
// at the job runner and at the route floor.
func TestTC1292_25_RetiredKindUnknown(t *testing.T) {
	const kind = "accounts.enrol_gear_code"
	if _, ok := kindTable[kind]; ok || Known(kind) || KindOperation(kind) != 0 {
		t.Fatalf("kindTable still holds %s", kind)
	}
	p := newPolicy(t, &fakeApps{})
	for name, c := range map[string]struct {
		by   Submitter
		spec []byte
	}{
		"role-less own": {noRoleSub, acct("s-none")},
		"admin own":     {adminSub, acct("s-admin")},
		"admin other":   {adminSub, acct("s-A")},
		"bridge own":    {bridgeSub, acct("s-A")},
		"system":        {sysSub, acct("s-A")},
	} {
		gotCode, gotSentence := refusalOf(p.Authorize(t.Context(), kind, c.spec, c.by))
		if gotCode != CodeUnknownKind || gotSentence != "This kind of job isn't recognised." {
			t.Errorf("%s: %q %q, want unknown_kind", name, gotCode, gotSentence)
		}
	}
	for name, by := range map[string]Submitter{"role-less": noRoleSub, "admin": adminSub} {
		if gotCode, _ := refusalOf(by.Capabilities().PermitsKindRoute(kind)); gotCode != CodeUnknownKind {
			t.Errorf("route floor %s: %q, want unknown_kind", name, gotCode)
		}
	}
}
