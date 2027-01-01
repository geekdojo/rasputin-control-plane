package authz

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// opLine is one line of the literal operation table the tests pin.
type opLine struct {
	No                                     Operation
	Name                                   string
	Task                                   Task
	Read, Self, Privileged, Assignable, Rt bool
}

// pinnedOperations is capabilities.md §1.3, written out by hand, number by
// number. It is never derived from operationTable: it is what the table must
// equal forever (ruling 5).
var pinnedOperations = []opLine{
	{1, "jobs.read", "view", true, false, false, true, false},
	{2, "nodes.read", "view", true, false, false, true, false},
	{3, "metrics.read", "view", true, false, false, true, false},
	{4, "firewall.read", "view", true, false, false, true, false},
	{5, "apps.read", "view", true, false, false, true, false},
	{6, "catalog.read", "view", true, false, false, true, false},
	{7, "updates.read", "view", true, false, false, true, false},
	{8, "backup.read", "view", true, false, false, true, false},
	{9, "mesh.read", "view", true, false, false, true, false},
	{10, "bus.read", "view", true, false, false, true, false},
	{11, "settings.read", "view", true, false, false, true, false},
	{12, "bmc.read", "view", true, false, false, true, false},
	{13, "alerts.read", "view", true, false, false, true, false},
	{14, "obs.read", "view", true, false, false, true, false},
	{15, "app.deploy", "apps", false, false, true, true, false},
	{16, "app.edit", "apps", false, false, true, true, false},
	{17, "app.upgrade", "apps", false, false, true, true, false},
	{18, "app.revert", "apps", false, false, true, true, false},
	{19, "app.stop", "apps", false, false, true, true, false},
	{20, "app.delete", "apps", false, false, true, true, false},
	{21, "backup.restore_app", "apps", false, false, true, true, false},
	{22, "app.sso", "apps", false, false, true, true, false},
	{23, "app.sso_reopen_window", "apps", false, false, true, true, false},
	{24, "app.backchannel_logout", "", false, false, false, false, true},
	{25, "app.set_lan_exposure", "apps", false, false, true, true, false},
	{26, "volumes.reclaim_orphans", "apps", false, false, true, true, false},
	{27, "catalog.refresh", "apps", false, false, true, true, false},
	{28, "catalog.install", "apps", false, false, true, true, false},
	{29, "apps.host", "apps.host", false, false, true, true, false},
	{30, "app.create_custom", "apps.host", false, false, true, true, false},
	{31, "app.set_secret", "secrets", false, false, true, true, false},
	{32, "system.update", "updates", false, false, true, true, false},
	{33, "node.update", "updates", false, false, true, true, false},
	{34, "bundles.upload", "updates", false, false, true, true, false},
	{35, "bundles.delete", "updates", false, false, true, true, false},
	{36, "updates.plan_system", "updates", false, false, true, true, false},
	{37, "updates.check", "updates", false, false, true, true, false},
	{38, "updates.pull", "updates", false, false, true, true, false},
	{39, "diag.ping", "nodes", false, false, true, true, false},
	{40, "node.reboot", "nodes", false, false, true, true, false},
	{41, "node.remove", "nodes", false, false, true, true, false},
	{42, "bus.token_add", "nodes", false, false, true, true, false},
	{43, "bus.token_remove", "nodes", false, false, true, true, false},
	{44, "enroll.set_operator_key", "nodes", false, false, true, true, false},
	{45, "console.set_root_password", "nodes", false, false, true, true, false},
	{46, "console.root_push", "nodes", false, false, true, true, false},
	{47, "firewall.intent_add", "firewall", false, false, true, true, false},
	{48, "firewall.intent_edit", "firewall", false, false, true, true, false},
	{49, "firewall.intent_remove", "firewall", false, false, true, true, false},
	{50, "firewall.apply", "firewall", false, false, true, true, false},
	{51, "firewall.reconcile", "firewall", false, false, true, true, false},
	{52, "firewall.set_active", "firewall", false, false, true, true, false},
	{53, "firewall.dns_forward", "firewall", false, false, true, true, false},
	{54, "setup.set_mode", "firewall", false, false, true, true, false},
	{55, "mesh.keys.read", "mesh", false, false, true, true, false},
	{56, "mesh.key_add", "mesh", false, false, true, true, false},
	{57, "mesh.key_edit", "mesh", false, false, true, true, false},
	{58, "mesh.key_remove", "mesh", false, false, true, true, false},
	{59, "mesh.route_add", "mesh", false, false, true, true, false},
	{60, "mesh.route_edit", "mesh", false, false, true, true, false},
	{61, "mesh.route_remove", "mesh", false, false, true, true, false},
	{62, "mesh.device_remove", "mesh", false, false, true, true, false},
	{63, "mesh.enroll_node", "mesh", false, false, true, true, false},
	{64, "mesh.apply", "mesh", false, false, true, true, false},
	{65, "mesh.reconcile", "mesh", false, false, true, true, false},
	{66, "bmc.power", "bmc", false, false, true, true, false},
	{67, "bmc.configure", "bmc", false, false, true, true, false},
	{68, "bmc.probe", "bmc", false, false, true, true, false},
	{69, "bmc.sign_csr", "bmc", false, false, true, true, false},
	{70, "bmc.sol", "bmc", false, false, true, true, false},
	{71, "obs.enable", "system", false, false, true, true, false},
	{72, "obs.disable", "system", false, false, true, true, false},
	{73, "backup.run", "system", false, false, true, true, false},
	{74, "backup.target.claim", "system", false, false, true, true, false},
	{75, "backup.set_schedule", "system", false, false, true, true, false},
	{76, "secretstore.seal_rotate", "system", false, false, true, true, false},
	{77, "setup.set_install_name", "system", false, false, true, true, false},
	{78, "setup.complete", "system", false, false, true, true, false},
	{79, "setup.install_report", "system", false, false, true, true, false},
	{80, "settings.set_dns_forwarding", "system", false, false, true, true, false},
	{81, "alerts.ack", "system", false, false, true, true, false},
	{82, "alerts.dismiss", "system", false, false, true, true, false},
	{83, "accounts.read", "iam", false, false, true, true, false},
	{84, "audit.read", "iam", false, false, true, true, false},
	{85, "accounts.set_roles", "iam", false, false, true, true, false},
	{86, "accounts.set_groups", "iam", false, false, true, true, false},
	{87, "accounts.define_role", "iam", false, false, true, true, false},
	{88, "accounts.edit_role", "iam", false, false, true, true, false},
	{89, "accounts.delete_role", "iam", false, false, true, true, false},
	{90, "accounts.define_group", "iam", false, false, true, true, false},
	{91, "accounts.delete_group", "iam", false, false, true, true, false},
	{92, "accounts.set_group_role", "iam", false, false, true, true, false},
	{93, "accounts.set_group_apps", "iam", false, false, true, true, false},
	{94, "accounts.define_claim", "iam", false, false, true, true, false},
	{95, "accounts.delete_claim", "iam", false, false, true, true, false},
	{96, "accounts.grant_access", "iam", false, false, true, true, false},
	{97, "accounts.revoke_access", "iam", false, false, true, true, false},
	{98, "accounts.set_network", "iam", false, false, true, true, false},
	{99, "accounts.set_claims", "iam", false, false, true, true, false},
	{100, "accounts.set_email", "iam", false, false, true, true, false},
	{101, "accounts.confirm_email", "iam", false, false, true, true, false},
	{102, "accounts.disable", "iam", false, false, true, true, false},
	{103, "accounts.enable", "iam", false, false, true, true, false},
	{104, "accounts.delete", "iam", false, false, true, true, false},
	{105, "accounts.decline", "iam", false, false, true, true, false},
	{106, "accounts.grant_waiting", "iam", false, false, true, true, false},
	{107, "accounts.unlock", "iam", false, false, true, true, false},
	{108, "accounts.reset_password", "iam", false, false, true, true, false},
	{109, "accounts.remove_second_steps", "iam", false, false, true, true, false},
	{110, "accounts.clear_network_password", "iam", false, false, true, true, false},
	{111, "accounts.sign_out", "iam", false, false, true, true, false},
	{112, "accounts.set_display_name", "iam", false, false, true, true, false},
	{113, "accounts.revoke_device_certificate", "iam", false, false, true, true, false},
	{114, "accounts.remove_mesh_device", "iam", false, false, true, true, false},
	{115, "identity.converge", "identity", false, false, true, true, false},
	{116, "identity.restart", "identity", false, false, true, true, false},
	{117, "identity.clients.add", "identity", false, false, true, true, false},
	{118, "identity.clients.edit", "identity", false, false, true, true, false},
	{119, "identity.clients.remove", "identity", false, false, true, true, false},
	{120, "identity.rotate_signing_key", "identity", false, false, true, true, false},
	{121, "radius.enable", "radius", false, false, true, true, false},
	{122, "radius.disable", "radius", false, false, true, true, false},
	{123, "radius.device_add", "radius", false, false, true, true, false},
	{124, "radius.device_edit", "radius", false, false, true, true, false},
	{125, "radius.device_remove", "radius", false, false, true, true, false},
	{126, "radius.set_password_wifi", "radius", false, false, true, true, false},
	{127, "radius.set_wifi_names", "radius", false, false, true, true, false},
	{128, "me.read", "self", false, true, false, false, false},
	{129, "me.edit", "self", false, true, false, false, false},
	{130, "me.add_sign_in_method", "self", false, true, false, false, false},
	{131, "jobs.submit", "self", false, false, false, false, false},
	{132, "accounts.remove_credential", "self", false, true, false, false, false},
	{133, "accounts.rename_credential", "self", false, true, false, false, false},
	{134, "accounts.set_require_mfa", "self", false, true, false, false, false},
	{135, "accounts.set_network_password", "self", false, true, false, false, false},
	// TC-1292-22: retired by geekdojo/geekdojo-brain#1292; 136 is never reused.
	{136, "accounts.enrol_gear_code", "", false, false, false, false, true},
	{137, "accounts.issue_device_certificate", "self", false, true, false, false, false},
	{138, "repair", "repair", false, false, false, false, false},
	{139, "accounts.read_roles", "iam", false, false, true, true, false},
	{140, "identity.clients.read", "identity", false, false, true, true, false},
	{141, "identity.acknowledge_reimport", "identity", false, false, true, true, false},
	// TC-1228-18: the runner pool's owner settings (geekdojo/geekdojo-brain#1228).
	{142, "runner_pool.set_members", "nodes", false, false, true, true, false},
	{143, "runner_pool.set_network", "nodes", false, false, true, true, false},
	{144, "runner_pool.set_limit", "nodes", false, false, true, true, false},
}

// span is the numbers lo to hi, inclusive.
func span(lo, hi Operation) []Operation {
	var out []Operation
	for o := lo; o <= hi; o++ {
		out = append(out, o)
	}
	return out
}

// numbers is parts joined and sorted.
func numbers(parts ...[]Operation) []Operation {
	var out []Operation
	for _, p := range parts {
		out = append(out, p...)
	}
	slices.Sort(out)
	return out
}

// members lists the numbers s holds, 0 to 65535, so a stray bit anywhere
// shows.
func members(s Set) []Operation {
	var out []Operation
	for o := 0; o <= 0xFFFF; o++ {
		if s.HasOp(Operation(o)) {
			out = append(out, Operation(o))
		}
	}
	return out
}

func heldSet(roles ...string) Set { return For(Subject{Sub: "s-x", Roles: roles}) }

// TC-1284-01: the shipped table equals the literal table both ways, keyed by
// number: a renumber, a reused number, a dropped or extra line, or any changed
// name, task or flag fails here.
func TestTC1284_01_OperationTableIsPinned(t *testing.T) {
	want := map[Operation]opLine{}
	for _, l := range pinnedOperations {
		want[l.No] = l
	}
	if len(want) != 144 || len(pinnedOperations) != 144 {
		t.Fatalf("TC-1284-01 literal has %d lines, %d numbers, want 144", len(pinnedOperations), len(want))
	}
	got := map[Operation]opLine{}
	for _, op := range operationTable {
		got[op.No] = opLine{op.No, op.Name, op.Task, op.Read, op.Self, op.Privileged, op.Assignable, op.Retired}
	}
	if len(operationTable) != len(got) {
		t.Errorf("TC-1284-01 operationTable has %d lines for %d numbers", len(operationTable), len(got))
	}
	for no, w := range want {
		if g, ok := got[no]; !ok {
			t.Errorf("TC-1284-01 operation %d (%s) missing from operationTable", no, w.Name)
		} else if g != w {
			t.Errorf("TC-1284-01 operation %d = %+v, want %+v", no, g, w)
		}
	}
	for no, g := range got {
		if _, ok := want[no]; !ok {
			t.Errorf("TC-1284-01 operationTable line %d (%s) is not in the pinned table", no, g.Name)
		}
	}
}

// TC-1284-02: the flags and invariants of §1.2 and §1.3.
func TestTC1284_02_OperationFlags(t *testing.T) {
	var read, self, priv, assign, retired, liveOps []Operation
	maxNo := Operation(0)
	for _, op := range operationTable {
		maxNo = max(maxNo, op.No)
		if op.Retired {
			retired = append(retired, op.No)
			if op.Task != "" || op.Read || op.Self || op.Privileged || op.Assignable {
				t.Errorf("TC-1284-02 retired line %d carries a task or a flag: %+v", op.No, op)
			}
			continue
		}
		liveOps = append(liveOps, op.No)
		if op.Sentence == "" {
			t.Errorf("TC-1284-02 operation %d has no sentence", op.No)
		}
		if !slices.Contains(tasks(), op.Task) {
			t.Errorf("TC-1284-02 operation %d has task %q, not one of the 15", op.No, op.Task)
		}
		if op.Read {
			read = append(read, op.No)
		}
		if op.Self {
			self = append(self, op.No)
		}
		if op.Privileged {
			priv = append(priv, op.No)
		}
		if op.Assignable {
			assign = append(assign, op.No)
		}
	}
	if lastOperation != 144 || maxNo != lastOperation {
		t.Errorf("TC-1284-02 lastOperation = %d, largest number %d, want 144", lastOperation, maxNo)
	}
	if len(tasks()) != 15 {
		t.Errorf("TC-1284-02 %d tasks, want 15", len(tasks()))
	}
	for _, c := range []struct {
		name string
		got  []Operation
		want []Operation
	}{
		{"read", read, span(1, 14)},
		// TC-1292-22: 136 is retired (geekdojo/geekdojo-brain#1292).
		{"self", self, numbers(span(128, 130), span(132, 135), []Operation{137})},
		{"privileged", priv, numbers(span(15, 23), span(25, 127), span(139, 144))},
		{"assignable", assign, numbers(span(1, 23), span(25, 127), span(139, 144))},
		{"retired", retired, []Operation{24, 136}},
		{"live", liveOps, numbers(span(1, 23), span(25, 135), span(137, 144))},
	} {
		slices.Sort(c.got)
		if !slices.Equal(c.got, c.want) {
			t.Errorf("TC-1284-02 %s = %v, want %v", c.name, c.got, c.want)
		}
	}
	for name, n := range map[string][2]int{
		"read": {len(read), 14}, "self": {len(self), 8}, "privileged": {len(priv), 118},
		"assignable": {len(assign), 132}, "retired": {len(retired), 2}, "live": {len(liveOps), 142},
	} {
		if n[0] != n[1] {
			t.Errorf("TC-1284-02 %d %s operations, want %d", n[0], name, n[1])
		}
	}
}

// TC-1284-03: a malformed table panics at init; the shipped one does not.
func TestTC1284_03_MalformedTablePanics(t *testing.T) {
	ok := operationInfo{No: 1, Name: "a", Task: TaskView}
	for name, table := range map[string][]operationInfo{
		"duplicate number": {ok, {No: 1, Name: "b", Task: TaskView}},
		"duplicate name":   {ok, {No: 2, Name: "a", Task: TaskView}},
		"number 0":         {{No: 0, Name: "z", Task: TaskView}},
		"number 145":       {{No: 145, Name: "z", Task: TaskView}},
		"live, no task":    {{No: 3, Name: "z"}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("TC-1284-03 %s: indexOperations did not panic", name)
				}
			}()
			indexOperations(table)
		}()
	}
	if n := len(indexOperations(operationTable)); n != 144 {
		t.Errorf("TC-1284-03 shipped table indexes %d lines, want 144", n)
	}
	// A retired line needs no task.
	indexOperations([]operationInfo{ok, {No: 2, Name: "r", Retired: true}})
}

// TC-1284-04: the set is indexed by number; out-of-range, zero and retired
// numbers are never held, and equal sets compare equal.
func TestTC1284_04_SetIndexedByNumber(t *testing.T) {
	viewer := heldSet("viewer")
	if !viewer.HasOp(14) || viewer.HasOp(15) {
		t.Errorf("TC-1284-04 viewer HasOp(14) = %v, HasOp(15) = %v, want true, false", viewer.HasOp(14), viewer.HasOp(15))
	}
	all := opsWhere(func(operationInfo) bool { return true })
	sets := map[string]Set{"all live": all, "zero": {}}
	for _, r := range RoleNames() {
		sets[r] = heldSet(r)
	}
	for name, s := range sets {
		// TC-1292-23: retired 136 is never held.
		for _, o := range []Operation{0, 24, 136, 145, 65535} {
			if s.HasOp(o) {
				t.Errorf("TC-1284-04 %s holds %d", name, o)
			}
		}
	}
	if n := len(members(all)); n != 142 {
		t.Errorf("TC-1284-04 every live operation is %d numbers, want 142", n)
	}
	if heldSet("viewer", "operator") != heldSet("operator") {
		t.Error("TC-1284-04 two sets holding the same operations compare unequal")
	}
	if (Set{}).withOp(24) != (Set{}) || (Set{}).withOp(136) != (Set{}) || (Set{}).withOp(0) != (Set{}) || (Set{}).withOp(145) != (Set{}) {
		t.Error("TC-1284-04 a number that is not live was added to a set")
	}
}

// TC-1284-05: For returns the built-in roles' operations plus the self task.
func TestTC1284_05_BuiltinRoleSets(t *testing.T) {
	// TC-1292-24: the self task is today's minus the retired 136
	// (geekdojo/geekdojo-brain#1292), and nothing else changes.
	self := numbers(span(128, 135), []Operation{137})
	cases := map[string]struct {
		s    Subject
		want []Operation
	}{
		"admin":    {Subject{Sub: "x", Roles: []string{"admin"}}, numbers(span(1, 23), span(25, 127), span(139, 144), self)},
		"operator": {Subject{Sub: "x", Roles: []string{"operator"}}, numbers(span(1, 23), span(25, 28), span(31, 38), self)},
		"viewer":   {Subject{Sub: "x", Roles: []string{"viewer"}}, numbers(span(1, 14), self)},
		"none":     {Subject{Sub: "x"}, self},
		"Admin":    {Subject{Sub: "x", Roles: []string{"Admin"}}, self},
		"auditor":  {Subject{Sub: "x", Roles: []string{"auditor"}}, self},
		"no sub":   {Subject{Roles: []string{"admin"}}, nil},
	}
	for name, c := range cases {
		if got := members(For(c.s)); !slices.Equal(got, c.want) {
			t.Errorf("TC-1284-05 %s: For = %v, want %v", name, got, c.want)
		}
	}
	assignable := opsWhere(func(op operationInfo) bool { return op.Assignable })
	if roleSets[Admin] != assignable {
		t.Errorf("TC-1284-05 Administrator = %v, want every live assignable operation", members(roleSets[Admin]))
	}
	for r, s := range roleSets {
		for _, o := range append([]Operation{24}, span(128, 138)...) {
			if s.HasOp(o) {
				t.Errorf("TC-1284-05 role %s holds %d", r, o)
			}
		}
	}
}

// The oracle: a copy of 510a7bda's capability rules, before operations.

func oldBundle(role string) []string {
	switch Role(role) {
	case Admin:
		return []string{"view", "apps", "apps.host", "updates", "secrets", "nodes", "firewall", "mesh", "bmc", "iam", "system", "self"}
	case Operator:
		return []string{"view", "apps", "updates", "secrets", "self"}
	case Viewer:
		return []string{"view", "self"}
	}
	return nil
}

func oldBundles(roles []string) map[string]bool {
	out := map[string]bool{}
	for _, r := range roles {
		for _, c := range oldBundle(r) {
			out[c] = true
		}
	}
	return out
}

func oldPrivileged(role string) bool { return role == string(Admin) || role == string(Operator) }

func oldRaises(before, after []string) bool {
	gains := slices.ContainsFunc(after, func(r string) bool { return oldPrivileged(r) && !slices.Contains(before, r) })
	a, b := oldBundles(after), oldBundles(before)
	for c := range a {
		if !b[c] {
			return gains
		}
	}
	return false
}

func oldConsole(roles []string) string {
	h := 0
	for _, r := range roles {
		h = max(h, rank(r))
	}
	switch {
	case h == 3:
		return string(Admin)
	case h == 2:
		return string(Operator)
	}
	return ""
}

func oldFor(sub string, roles []string) map[string]bool {
	if sub == "" {
		return map[string]bool{}
	}
	out := oldBundles(roles)
	out["self"] = true
	return out
}

// TC-1284-06: for all 8 × 8 pairs of built-in role subsets, the raise answer
// is the old rule's.
func TestTC1284_06_RaisesMatchesOldRule(t *testing.T) {
	n := 0
	for _, before := range subsets() {
		for _, after := range subsets() {
			n++
			want := oldRaises(before, after)
			if got := raisesRoles(before, after); got != want {
				t.Errorf("TC-1284-06 raisesRoles(%v, %v) = %v, want %v", before, after, got, want)
			}
			// The guard judges a raise through a complete role table
			// (geekdojo/geekdojo-brain#1287); over the built-in roles it is
			// the old rule too.
			if got := NewRoleTable(nil).raises(before, after); got != want {
				t.Errorf("TC-1284-06 RoleTable.raises(%v, %v) = %v, want %v", before, after, got, want)
			}
		}
	}
	if n != 64 {
		t.Errorf("TC-1284-06 %d pairs, want 64", n)
	}
}

// TC-1284-07: for every built-in role subset, privilege and capabilities are
// the old rules' answers.
func TestTC1284_07_PrivilegeAndCapabilitiesMatchOldRule(t *testing.T) {
	for _, roles := range subsets() {
		f := AccountFacts{Sub: "x", Roles: roles}
		lv := PrivilegedLevels(f)
		if want := oldConsole(roles); lv.Console != want {
			t.Errorf("TC-1284-07 PrivilegedLevels(%v).Console = %q, want %q", roles, lv.Console, want)
		}
		if got, want := HoldsPrivilege(f), oldConsole(roles) != ""; got != want {
			t.Errorf("TC-1284-07 HoldsPrivilege(%v) = %v, want %v", roles, got, want)
		}
		set, old := For(Subject{Sub: "x", Roles: roles}), oldFor("x", roles)
		wantList := []string{}
		for _, c := range oldCapOrder {
			if holdsCap(set, c) != old[c] {
				t.Errorf("TC-1284-07 For(%v) holds %s = %v, want %v", roles, c, holdsCap(set, c), old[c])
			}
			if old[c] {
				wantList = append(wantList, c)
			}
		}
		if got := capsOf(set); !slices.Equal(got, wantList) {
			t.Errorf("TC-1284-07 For(%v) capabilities = %v, want %v", roles, got, wantList)
		}
	}
	for _, role := range []string{"admin", "operator", "viewer", "", "Admin"} {
		if got, want := Privileged(role), oldPrivileged(role); got != want {
			t.Errorf("TC-1284-07 Privileged(%q) = %v, want %v", role, got, want)
		}
	}
}

// F-1284-01: an account holding privileged operations no single held role
// covers is still reported privileged (unreachable with the built-in roles).
func TestConsoleLevelFailsClosed(t *testing.T) {
	held := roleSets[Admin].and(privilegedOps)
	if got := consoleLevel([]string{"operator"}, held); got != "operator" {
		t.Errorf("consoleLevel(operator, admin's privileged ops) = %q, want operator", got)
	}
}

// TC-1284-08: the §1.5 table.
func TestTC1284_08_PrivilegedFlagTable(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after []string
		want          bool
	}{
		{"viewer to operator raises", []string{"viewer"}, []string{"operator", "viewer"}, true},
		{"operator to administrator raises", []string{"operator"}, []string{"admin", "operator"}, true},
		{"administrator gaining operator is no raise", []string{"admin"}, []string{"admin", "operator"}, false},
		{"gaining viewer from none is no raise", nil, []string{"viewer"}, false},
		{"gaining viewer from operator is no raise", []string{"operator"}, []string{"operator", "viewer"}, false},
		{"gaining viewer from administrator is no raise", []string{"admin"}, []string{"admin", "viewer"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := raisesRoles(c.before, c.after); got != c.want {
				t.Errorf("TC-1284-08 raisesRoles(%v, %v) = %v, want %v", c.before, c.after, got, c.want)
			}
		})
	}
}

// TC-1284-09: Grafana's Viewer exactly when the set holds obs.read.
func TestTC1284_09_GrafanaReadsObsRead(t *testing.T) {
	if operations[opObsRead].Name != "obs.read" {
		t.Fatalf("TC-1284-09 operation %d is %q, want obs.read", opObsRead, operations[opObsRead].Name)
	}
	yes := map[string]Set{"only 14": (Set{}).withOp(14), "viewer+admin": heldSet("viewer", "admin")}
	for _, r := range RoleNames() {
		yes[r] = heldSet(r)
	}
	for name, s := range yes {
		if got, ok := GrafanaOrgRole(s); got != "Viewer" || !ok {
			t.Errorf("TC-1284-09 %s: GrafanaOrgRole = (%q, %v), want (Viewer, true)", name, got, ok)
		}
	}
	allBut14 := opsWhere(func(op operationInfo) bool { return op.No != 14 })
	for name, s := range map[string]Set{
		"zero": {}, "no roles": heldSet(), "auditor": heldSet("auditor"), "Admin": heldSet("Admin"),
		"repair": RepairSession().Capabilities(), "all but 14": allBut14,
	} {
		if got, ok := GrafanaOrgRole(s); got != "" || ok {
			t.Errorf("TC-1284-09 %s: GrafanaOrgRole = (%q, %v), want (\"\", false)", name, got, ok)
		}
	}
}

// TC-1284-12: the repair session, the bridge grant and the self task.
func TestTC1284_12_RepairBridgeSelfSets(t *testing.T) {
	rep := RepairSession().Capabilities()
	if got := members(rep); !slices.Equal(got, []Operation{138}) {
		t.Errorf("TC-1284-12 repair session holds %v, want [138]", got)
	}
	if got := capsOf(rep); !slices.Equal(got, []string{"repair"}) {
		t.Errorf("TC-1284-12 repair session capabilities = %v, want [repair]", got)
	}
	br := BridgeGrant("a").Capabilities()
	// TC-1292-24: 136 is retired (geekdojo/geekdojo-brain#1292).
	if got := members(br); !slices.Equal(got, numbers(span(128, 135), []Operation{137})) {
		t.Errorf("TC-1284-12 bridge grant holds %v, want 128..135 and 137", got)
	}
	if got := capsOf(br); !slices.Equal(got, []string{"self"}) {
		t.Errorf("TC-1284-12 bridge grant capabilities = %v, want [self]", got)
	}
	if heldSet() != selfSet {
		t.Errorf("TC-1284-12 For with no roles = %v, want the self task", members(heldSet()))
	}
}

// TC-1284-13: the capability bridge. The bridge is deleted
// (geekdojo/geekdojo-brain#1285); what it asked, a set holding every
// operation of a capability's tasks, is now TaskOperations and Covers, which
// only the ROLES matrix reads. The same assertions hold through them.
func TestTC1284_13_CapabilityBridge(t *testing.T) {
	if len(oldCapTasks) != len(oldCapOrder) {
		t.Errorf("TC-1284-13 %d capability task lists for %d capabilities", len(oldCapTasks), len(oldCapOrder))
	}
	for _, c := range oldCapOrder {
		if TaskOperations(oldCapTasks[c]...).empty() {
			t.Errorf("TC-1284-13 capability %s stands for no operation", c)
		}
	}
	if TaskOperations(oldCapTasks["iam"]...) != tasksSet(TaskIAM, TaskIdentity, TaskRadius) {
		t.Error("TC-1284-13 iam is not the iam, identity and radius tasks")
	}
	all := opsWhere(func(operationInfo) bool { return true })
	for _, c := range []string{"bogus", ""} {
		if holdsCap(all, c) {
			t.Errorf("TC-1284-13 every operation holds unknown capability %q", c)
		}
	}
	if !all.Covers(TaskOperations()) || !TaskOperations().empty() {
		t.Error("TC-1284-13 TaskOperations of no task is not empty")
	}
	partial := roleSets[Admin].andNot((Set{}).withOp(40))
	if holdsCap(partial, "nodes") || !holdsCap(partial, "firewall") {
		t.Errorf("TC-1284-13 admin without 40: nodes = %v, firewall = %v, want false, true", holdsCap(partial, "nodes"), holdsCap(partial, "firewall"))
	}
}

// F-1284-05: the role vocabulary is one list: RoleNames and builtinRoles name
// the same roles.
func TestRoleNamesMatchBuiltinRoles(t *testing.T) {
	var keys []string
	for r := range maps.Keys(builtinRoles) {
		keys = append(keys, string(r))
	}
	slices.Sort(keys)
	names := slices.Sorted(slices.Values(RoleNames()))
	if !slices.Equal(keys, names) {
		t.Errorf("builtinRoles = %v, RoleNames = %v", keys, names)
	}
}

// TC-1290-30: every assignable operation's sentence reads as customer words:
// no backtick, no route, no section mark and no parenthesised new-marker
// (geekdojo/geekdojo-brain#1290, F-1290-03).
func TestOperations_TC1290_30_CustomerSentences(t *testing.T) {
	newMarker := regexp.MustCompile(`\((?:[^)]*[ ,;])?new\b`)
	for _, o := range OperationList() {
		if !o.Assignable {
			continue
		}
		if strings.ContainsAny(o.Sentence, "`§") || strings.Contains(o.Sentence, "/api/") || newMarker.MatchString(o.Sentence) {
			t.Errorf("TC-1290-30 %d %s: %q", o.No, o.Name, o.Sentence)
		}
	}
}

// TC-1290-37: the 11 rewritten sentences are exactly the plan's, and the
// numbering is unchanged (pinnedOperations pins every other field).
func TestOperations_TC1290_37_RewrittenSentences(t *testing.T) {
	want := map[Operation]string{
		25:  "give or take away an app's .lan name",
		29:  "act on apps that trust the host, a custom compose or a host-trusting tile, with their privilege consent; needed beside the app action itself",
		30:  "create an app from a custom compose file",
		41:  "remove a node",
		54:  "choose the network mode in setup",
		87:  "add a role, or duplicate one",
		88:  "change a role's name, description or operations",
		89:  "delete a role nobody holds",
		108: "reset someone's password",
		116: "restart the identity service",
		139: "read the roles, what each carries, and the list of operations they are made from",
	}
	seen := 0
	for _, o := range OperationList() {
		if s, ok := want[o.No]; ok {
			seen++
			if o.Sentence != s {
				t.Errorf("TC-1290-37 %d: %q, want %q", o.No, o.Sentence, s)
			}
		}
	}
	if seen != len(want) || lastOperation != 144 {
		t.Errorf("TC-1290-37 saw %d of %d, lastOperation %d", seen, len(want), lastOperation)
	}
}
