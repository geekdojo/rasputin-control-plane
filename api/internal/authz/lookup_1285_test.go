package authz

import (
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"
)

// adminWith is an Administrator narrowed by a grant to scopes.
func adminWith(scopes ...string) Set {
	return For(Subject{Sub: "s-admin", Roles: []string{"admin"}, Grant: &Grant{Scopes: scopes}})
}

// TC-1285-02: OperationNamed, Name, Operations, HoldsAssignable and
// OperationFlags.
func TestLookups_TC1285_02(t *testing.T) {
	live := 0
	for _, op := range operationTable {
		if op.Retired {
			continue
		}
		live++
		if got := OperationNamed(op.Name); got != op.No {
			t.Errorf("OperationNamed(%q) = %d, want %d", op.Name, got, op.No)
		}
		if got := op.No.Name(); got != op.Name {
			t.Errorf("Operation(%d).Name() = %q, want %q", op.No, got, op.Name)
		}
	}
	if live != 142 { // #1032 adds 140 and 141; #1292 retires 136; #1228 adds 142 to 144
		t.Errorf("%d live operations, want 142", live)
	}
	// TC-1292-23: the retired 136 resolves to nothing.
	for _, bad := range []string{"", "Node.Reboot", "node.reboot ", "no.such.operation", "app.backchannel_logout", "accounts.enrol_gear_code"} {
		if got := OperationNamed(bad); got != 0 {
			t.Errorf("OperationNamed(%q) = %d, want 0", bad, got)
		}
	}
	if Operation(24).Name() != "" || Operation(136).Name() != "" || Operation(0).Name() != "" || Operation(lastOperation+1).Name() != "" {
		t.Error("a retired, zero or out-of-range operation has a name")
	}
	for _, r := range append(RoleNames(), "") {
		if heldSet(r).HasOp(0) {
			t.Errorf("role %q holds operation 0", r)
		}
	}
	if got := (Set{}).Operations(); got == nil || len(got) != 0 {
		t.Errorf("zero set Operations() = %#v, want empty and non-nil", got)
	}
	all := opsWhere(func(operationInfo) bool { return true }).withOp(24).withOp(136)
	ops := all.Operations()
	if len(ops) != 142 || !slices.IsSortedFunc(ops, func(a, b OperationRef) int { return int(a.No) - int(b.No) }) {
		t.Errorf("every operation lists %d, sorted %v; want 142 by number", len(ops), slices.IsSortedFunc(ops, func(a, b OperationRef) int { return int(a.No) - int(b.No) }))
	}
	for _, o := range ops {
		if o.No == 24 || o.No == 136 || o.Name != operations[o.No].Name {
			t.Errorf("Operations() lists %+v", o)
		}
	}
	for _, r := range RoleNames() {
		if !heldSet(r).HoldsAssignable() {
			t.Errorf("%s holds no assignable operation", r)
		}
	}
	if heldSet().HoldsAssignable() || RepairSession().Capabilities().HoldsAssignable() {
		t.Error("no role or the repair set holds an assignable operation")
	}
	if read, self := OperationFlags(0); read || self {
		t.Error("OperationFlags(0) reports a flag")
	}
	if read, self := OperationFlags(OperationNamed("nodes.read")); !read || self {
		t.Errorf("nodes.read flags = %v, %v; want read only", read, self)
	}
	if read, self := OperationFlags(OperationNamed("me.read")); read || !self {
		t.Errorf("me.read flags = %v, %v; want self only", read, self)
	}
}

// TC-1285-04: every person-submittable kind has its own operation, named
// for the kind; the four non-person shapes and an unknown kind have none.
func TestKindOperation_TC1285_04(t *testing.T) {
	var failing []string
	for k, r := range kindTable {
		o := KindOperation(k)
		switch r.shape {
		case sysOnly, never, repairOnly, bridge:
			if o != 0 {
				failing = append(failing, k+": a non-person kind with an operation")
			}
		default:
			if o == 0 || o.Name() != k {
				failing = append(failing, k+": no operation named for it")
			}
		}
	}
	if KindOperation("no.such.kind") != 0 {
		failing = append(failing, "an unknown kind has an operation")
	}
	slices.Sort(failing)
	for _, f := range failing {
		t.Error(f)
	}
}

// TC-1285-10: appTier needs the kind's operation, and apps.host beside it
// for a custom or host-trusting app (§1.6).
func TestAppTier_TC1285_10(t *testing.T) {
	apps := &fakeApps{facts: map[string]AppFacts{
		"routine": {Tiers: []string{"routine"}}, "custom": {Custom: true}, "host": {Tiers: []string{"host-trusting"}},
		"odd": {Tiers: []string{"no-such-tier"}},
	}}
	p := newPolicy(t, apps)
	person := func(scopes ...string) Submitter {
		return Submitter{kind: kindPerson, caps: adminWith(scopes...), account: "s-admin", createdBy: "s-admin"}
	}
	spec := func(app string) []byte { return []byte(`{"appId":"` + app + `"}`) }
	for _, c := range []struct {
		name string
		by   Submitter
		app  string
		want string
	}{
		{"deploy on routine", person("app.deploy"), "routine", ""},
		{"deploy on custom", person("app.deploy"), "custom", CodeNotPermitted},
		{"deploy on host-trusting", person("app.deploy"), "host", CodeNotPermitted},
		{"deploy+host on host-trusting", person("app.deploy", "apps.host"), "host", ""},
		{"deploy+host on custom", person("app.deploy", "apps.host"), "custom", ""},
		{"host alone on routine", person("apps.host"), "routine", CodeNotPermitted},
		{"host alone on custom", person("apps.host"), "custom", CodeNotPermitted},
		{"host alone on host-trusting", person("apps.host"), "host", CodeNotPermitted},
		{"unknown tier, nothing held", person(), "odd", CodeUnknownTier},
		{"missing app", person("app.deploy"), "gone", CodeNoApp},
	} {
		if got := code(p.Authorize(t.Context(), "app.deploy", spec(c.app), c.by)); got != c.want {
			t.Errorf("TC-1285-10 %s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TC-1285-11: the selfOrOthers and self shapes.
func TestSelfShapes_TC1285_11(t *testing.T) {
	p := newPolicy(t, &fakeApps{})
	none := Person(Subject{Sub: "s-none"})
	admin := Person(Subject{Sub: "s-admin", Roles: []string{"admin"}})
	bridgeBy := BridgeGrant("s-none")
	for _, k := range []string{"accounts.sign_out", "accounts.set_display_name", "accounts.revoke_device_certificate"} {
		if err := p.Authorize(t.Context(), k, acct("s-none"), none); err != nil {
			t.Errorf("%s on one's own account, no role: %v, want allowed", k, err)
		}
		if got := code(p.Authorize(t.Context(), k, acct("s-other"), none)); got != CodeNotPermitted {
			t.Errorf("%s on another account, no role: %q, want not_permitted", k, got)
		}
		if err := p.Authorize(t.Context(), k, acct("s-other"), admin); err != nil {
			t.Errorf("%s on another account, admin: %v, want allowed", k, err)
		}
	}
	for k, r := range kindTable {
		switch r.shape {
		case self:
			if err := p.Authorize(t.Context(), k, acct("s-none"), none); err != nil {
				t.Errorf("self kind %s for oneself, no role: %v, want allowed", k, err)
			}
			if got := code(p.Authorize(t.Context(), k, acct("s-other"), none)); got != CodeNotYourAccount {
				t.Errorf("self kind %s for another, no role: %q, want not_your_account", k, got)
			}
			fallthrough
		case selfOrOthers:
			if got := code(p.Authorize(t.Context(), k, acct("s-none"), bridgeBy)); got != CodeNotPermitted {
				t.Errorf("%s from a bridge grant: %q, want not_permitted", k, got)
			}
		}
	}
}

// TC-1285-13: the guard checks the change's own operation.
func TestChangeOps_TC1285_13(t *testing.T) {
	want := map[Op]string{
		OpSetRole: "accounts.set_roles", OpSetGroups: "accounts.set_groups", OpSetGroupRole: "accounts.set_group_role",
		OpDeleteGroup: "accounts.delete_group", OpDisable: "accounts.disable", OpDelete: "accounts.delete",
		OpSetAppAccess: "accounts.grant_access", OpSetNetwork: "accounts.set_network",
		OpRemoveSecondSteps: "accounts.remove_second_steps",
		// geekdojo/geekdojo-brain#1289 (TC-1289-02): the role definition ops.
		OpDefineRole: "accounts.define_role", OpEditRole: "accounts.edit_role", OpDeleteRole: "accounts.delete_role",
	}
	if len(changeOps) != len(want) {
		t.Errorf("changeOps has %d rows, want %d", len(changeOps), len(want))
	}
	for op, name := range want {
		if got := changeOps[op]; got == 0 || got.Name() != name {
			t.Errorf("changeOps[%d] = %q, want %q", op, got.Name(), name)
		}
	}
	for _, op := range knownOps {
		if _, ok := changeOps[op]; !ok {
			t.Errorf("Op %d is known but has no operation", op)
		}
	}
	fake := newFake(
		AccountFacts{Sub: "a-admin", Enabled: true, Roles: []string{"admin"}},
		AccountFacts{Sub: "a-op", Enabled: true, Roles: []string{"operator"}},
		AccountFacts{Sub: "a-viewer", Enabled: true, Roles: []string{"viewer"}},
		AccountFacts{Sub: "a-none", Enabled: true},
		AccountFacts{Sub: "a-disabled", Roles: []string{"admin"}},
		AccountFacts{Sub: "t", Enabled: true, Roles: []string{"viewer"}},
		AccountFacts{Sub: "a-other-admin", Enabled: true, Roles: []string{"admin"}},
	).group("g", "viewer", "t")
	g, err := NewRoleGuard(fake, &sync.Mutex{}, builtinTables())
	if err != nil {
		t.Fatal(err)
	}
	change := map[Op]RoleChange{
		OpSetRole: {Op: OpSetRole, Target: "t", Roles: []string{"viewer"}}, OpSetGroups: {Op: OpSetGroups, Target: "t", Groups: []string{"g"}},
		OpSetGroupRole: {Op: OpSetGroupRole, Group: "g", Roles: []string{"viewer"}}, OpDeleteGroup: {Op: OpDeleteGroup, Group: "g"},
		OpDisable: {Op: OpDisable, Target: "t"}, OpDelete: {Op: OpDelete, Target: "t"},
		OpSetAppAccess: {Op: OpSetAppAccess, Target: "t", AppRole: AppRoleUser}, OpSetNetwork: {Op: OpSetNetwork, Target: "t"},
		OpRemoveSecondSteps: {Op: OpRemoveSecondSteps, Target: "t"},
		OpDefineRole:        {Op: OpDefineRole, Ops: []Operation{}}, OpEditRole: {Op: OpEditRole, RoleID: "r-000000000001", Ops: []Operation{}},
		OpDeleteRole: {Op: OpDeleteRole, RoleID: "r-000000000001"},
	}
	// Today's answer (496f2170): the actor is authorized when it is enabled
	// and For holds iam, which only an enabled administrator does.
	for _, actor := range []string{"a-admin", "a-op", "a-viewer", "a-none", "a-disabled", "a-unknown"} {
		authorized := actor == "a-admin"
		for _, op := range knownOps {
			_, err := g.decide(t.Context(), actor, change[op])
			if got := refusalCode(err) == "not_permitted"; got == authorized {
				t.Errorf("%s × Op %d: %v, want authorized %v", actor, op, err, authorized)
			}
		}
	}
	saved := maps.Clone(changeOps)
	t.Cleanup(func() { changeOps = saved })
	delete(changeOps, OpDisable)
	if _, err := g.decide(t.Context(), "a-admin", change[OpDisable]); refusalCode(err) != "not_permitted" {
		t.Errorf("an Op missing from changeOps: %v, want not_permitted", err)
	}
	if _, err := g.decide(t.Context(), "a-admin", RoleChange{Op: Op(99), Target: "t"}); refusalCode(err) != "unknown_change" {
		t.Errorf("an unknown Op: %v, want unknown_change", err)
	}
}

// TC-1285-19: grant scopes name operations; an old capability name, an
// unknown or wrong-case name and the empty list give nothing.
func TestGrantScopes_TC1285_19(t *testing.T) {
	if got := adminWith("node.reboot"); got != (Set{}).withOp(40) {
		t.Errorf(`scopes ["node.reboot"] = %v, want exactly node.reboot`, got.Operations())
	}
	for _, scopes := range [][]string{{"nodes"}, {"unknown"}, {"Node.Reboot"}, {}} {
		if got := adminWith(scopes...); got != (Set{}) {
			t.Errorf("scopes %q = %v, want nothing", scopes, got.Operations())
		}
	}
	if got := For(Subject{Sub: "s-none", Grant: &Grant{Scopes: []string{"accounts.read"}}}); got != (Set{}) {
		t.Errorf("a role-less subject granted accounts.read = %v, want nothing", got.Operations())
	}
	if got := For(Subject{Roles: []string{"admin"}, Grant: &Grant{Scopes: []string{"node.reboot"}}}); got != (Set{}) {
		t.Errorf("an empty Sub = %v, want nothing", got.Operations())
	}
}

// refusalCode is a guard refusal's code, "" for nil or another error.
func refusalCode(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}
