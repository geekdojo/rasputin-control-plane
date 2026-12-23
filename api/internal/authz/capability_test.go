package authz

import (
	"slices"
	"testing"
)

var (
	adminList    = []string{"view", "apps", "apps.host", "updates", "secrets", "nodes", "firewall", "mesh", "bmc", "iam", "system", "self"}
	operatorList = []string{"view", "apps", "updates", "secrets", "self"}
	viewerList   = []string{"view", "self"}
	selfList     = []string{"self"}
)

// TC-1000-06: the §3.2 table, cell by cell: admin holds all but repair;
// operator view, apps, updates, secrets, self; viewer view, self; no role
// self.
func TestTC1000_06_CapabilityTable(t *testing.T) {
	holds := map[string][]string{
		"admin":    adminList,
		"operator": operatorList,
		"viewer":   viewerList,
		"":         selfList,
	}
	if n := len(oldCapOrder); n != 13 {
		t.Fatalf("%d capabilities, want the 13 of §3.2", n)
	}
	for role, want := range holds {
		var roles []string
		if role != "" {
			roles = []string{role}
		}
		set := For(Subject{Sub: "sub-x", Roles: roles})
		for _, c := range oldCapOrder {
			if got, w := holdsCap(set, c), slices.Contains(want, c); got != w {
				t.Errorf("TC-1000-06 cell role %q × %s: holds %v, want %v", role, c, got, w)
			}
		}
	}
}

// TC-1000-02: a role-less account holds exactly self, for nil and empty
// roles alike.
func TestTC1000_02_RolelessHoldsOnlySelf(t *testing.T) {
	for name, roles := range map[string][]string{"nil": nil, "empty": {}} {
		set := For(Subject{Sub: "sub-x", Roles: roles})
		if got := capsOf(set); !slices.Equal(got, selfList) {
			t.Errorf("TC-1000-02 %s roles: %v, want [self]", name, got)
		}
		if set != selfSet {
			t.Errorf("TC-1000-02 %s roles: %v, want exactly the self task", name, set.Operations())
		}
		if set.HoldsAssignable() {
			t.Errorf("TC-1000-02 %s roles: holds an assignable operation", name)
		}
		for _, c := range oldCapOrder {
			if c != "self" && holdsCap(set, c) {
				t.Errorf("TC-1000-02 %s roles: %s permitted", name, c)
			}
		}
	}
}

// TC-1000-05: operator holds exactly view, apps, updates, secrets, self,
// and lacks apps.host; admin is permitted it.
func TestTC1000_05_OperatorLacksAppsHost(t *testing.T) {
	op := For(Subject{Sub: "sub-x", Roles: []string{"operator"}})
	if got := capsOf(op); !slices.Equal(got, operatorList) {
		t.Errorf("TC-1000-05 operator = %v, want %v", got, operatorList)
	}
	if holdsCap(op, "apps.host") || op.HasOp(OperationNamed("apps.host")) {
		t.Error("TC-1000-05 operator holds apps.host")
	}
	if !For(Subject{Sub: "sub-x", Roles: []string{"admin"}}).HasOp(OperationNamed("apps.host")) {
		t.Error("TC-1000-05 admin refused apps.host")
	}
}

// TC-1000-07: an unknown role counts as none (ERR-CLOSED); duplicates are
// harmless.
func TestTC1000_07_UnknownRoleCountsAsNone(t *testing.T) {
	for _, c := range []struct {
		roles []string
		want  []string
	}{
		{[]string{"Admin"}, selfList},
		{[]string{"owner"}, selfList},
		{[]string{""}, selfList},
		{[]string{"admin "}, selfList},
		{[]string{"viewer", "owner"}, viewerList},
		{[]string{"operator", "operator"}, operatorList},
	} {
		if got := capsOf(For(Subject{Sub: "sub-x", Roles: c.roles})); !slices.Equal(got, c.want) {
			t.Errorf("TC-1000-07 roles %q = %v, want %v", c.roles, got, c.want)
		}
	}
}

// TC-1000-08: an empty subject holds nothing, even with the admin role.
func TestTC1000_08_EmptySubjectHoldsNothing(t *testing.T) {
	set := For(Subject{Sub: "", Roles: []string{"admin"}})
	got := set.Operations()
	if got == nil || len(got) != 0 {
		t.Errorf("TC-1000-08 Operations() = %#v, want an empty, non-nil slice", got)
	}
	for _, c := range oldCapOrder {
		if holdsCap(set, c) {
			t.Errorf("TC-1000-08 empty subject holds %s", c)
		}
	}
}

// TC-1000-09: the grant seam only narrows; repair is never yielded. Since
// geekdojo/geekdojo-brain#1285 a scope is an operation's name, matched as
// OperationNamed matches (TC-1285-19 holds the upgrade cases).
func TestTC1000_09_GrantSeam(t *testing.T) {
	admin := []string{"admin"}
	all := []string{}
	for _, op := range operationTable {
		all = append(all, op.Name)
	}
	adminSet := For(Subject{Sub: "sub-x", Roles: admin})
	nodesRead := Set{}.withOp(OperationNamed("nodes.read"))
	for _, c := range []struct {
		name  string
		roles []string
		grant *Grant
		want  Set
	}{
		{"no grant", admin, nil, adminSet},
		{"empty grant", admin, &Grant{Scopes: []string{}}, Set{}},
		{"nodes.read", admin, &Grant{Scopes: []string{"nodes.read"}}, nodesRead},
		{"nodes.read and bogus", admin, &Grant{Scopes: []string{"nodes.read", "bogus"}}, nodesRead},
		{"viewer granted node.reboot", []string{"viewer"}, &Grant{Scopes: []string{"node.reboot"}}, Set{}},
		{"admin granted repair", admin, &Grant{Scopes: []string{"repair"}}, Set{}},
		{"admin granted every scope", admin, &Grant{Scopes: all}, adminSet},
	} {
		if got := For(Subject{Sub: "sub-x", Roles: c.roles, Grant: c.grant}); got != c.want {
			t.Errorf("TC-1000-09 %s = %v, want %v", c.name, got.Operations(), c.want.Operations())
		}
	}
	for _, roles := range [][]string{nil, {"viewer"}, {"operator"}, {"admin"}, {"repair"}} {
		for _, g := range []*Grant{nil, {Scopes: []string{"repair"}}, {Scopes: all}} {
			if For(Subject{Sub: "sub-x", Roles: roles, Grant: g}).HasOp(OperationNamed("repair")) {
				t.Errorf("TC-1000-09 roles %v with grant %v yield repair", roles, g)
			}
		}
	}
	if OperationNamed("bogus") != 0 {
		t.Error("TC-1000-09 OperationNamed(bogus) is not 0")
	}
	if o := OperationNamed("apps.host"); o != 29 {
		t.Errorf("TC-1000-09 OperationNamed(apps.host) = %d, want 29", o)
	}
}

// The role names and the privileged set are the one source flows and
// markers read (ARCH-DRY).
func TestRoleNamesAndPrivileged(t *testing.T) {
	if got := RoleNames(); !slices.Equal(got, []string{"admin", "operator", "viewer"}) {
		t.Errorf("RoleNames() = %v", got)
	}
	for role, want := range map[string]bool{"admin": true, "operator": true, "viewer": false, "": false, "Admin": false} {
		if got := Privileged(role); got != want {
			t.Errorf("Privileged(%q) = %v, want %v", role, got, want)
		}
	}
}
