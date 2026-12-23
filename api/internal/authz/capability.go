package authz

// Capability is one thing a console principal may do (identity-authz.md
// §3.2). An unknown capability is held by nobody.
type Capability string

// The capabilities, in the order Set.List reports them.
const (
	// View reads routes and streams classed view. It never reaches Accounts.
	View Capability = "view"
	// Apps covers catalog tiles whose effective tier is routine or elevated,
	// their sign-in settings and their secrets.
	Apps Capability = "apps"
	// AppsHost is a custom compose, created or edited, and a host-trusting
	// tile installed or upgraded with its privilege consent. A custom compose
	// is not validated (ADR-0006 Decision 12), so only administrators hold it.
	AppsHost Capability = "apps.host"
	// Updates applies OS and control-plane updates.
	Updates Capability = "updates"
	// Secrets writes or replaces a secret. Nothing reveals one (S21).
	Secrets Capability = "secrets"
	// Nodes manages nodes.
	Nodes Capability = "nodes"
	// Firewall manages the firewall.
	Firewall Capability = "firewall"
	// Mesh manages the private network.
	Mesh Capability = "mesh"
	// BMC drives the boards' management controllers, serial-over-LAN
	// included.
	BMC Capability = "bmc"
	// IAM manages accounts and roles, and reads everyone's audit records.
	IAM Capability = "iam"
	// System changes cluster-wide settings.
	System Capability = "system"
	// Self is the account's own profile, credentials, devices, sessions and
	// audit records. Every account holds it, with a role or without one.
	Self Capability = "self"
	// Repair is held by break-glass repair sessions only
	// (geekdojo/geekdojo-brain#321). No role or grant yields it.
	Repair Capability = "repair"
)

// Capabilities returns every capability, in Set.List's order.
func Capabilities() []Capability {
	return []Capability{View, Apps, AppsHost, Updates, Secrets, Nodes, Firewall, Mesh, BMC, IAM, System, Self, Repair}
}

// ParseCapability returns the capability s names exactly, and false when it
// names none.
func ParseCapability(s string) (Capability, bool) {
	for _, c := range Capabilities() {
		if string(c) == s {
			return c, true
		}
	}
	return "", false
}

// Role is a console role, as the rasputin_roles claim carries it.
type Role string

// The console roles (the rasputin-console client's roles).
const (
	// Admin holds every capability but Repair.
	Admin Role = "admin"
	// Operator holds View, Apps, Updates, Secrets and Self.
	Operator Role = "operator"
	// Viewer ("Sees the cluster, changes nothing") holds View and Self.
	Viewer Role = "viewer"
)

// RoleNames returns the console roles' names: the one source the identity
// service's baseline and sign-in rules read them from.
func RoleNames() []string { return []string{string(Admin), string(Operator), string(Viewer)} }

// builtinRoles is each built-in role as the tasks it holds all of
// (capabilities.md §2.2): no exceptions inside a task. No role carries the
// self or repair task.
var builtinRoles = map[Role][]Task{
	Admin: {TaskView, TaskApps, TaskAppsHost, TaskSecrets, TaskUpdates, TaskNodes, TaskFirewall,
		TaskMesh, TaskBMC, TaskSystem, TaskIAM, TaskIdentity, TaskRadius},
	Operator: {TaskView, TaskApps, TaskSecrets, TaskUpdates},
	Viewer:   {TaskView},
}

// roleSets is each built-in role's operations, expanded once from its tasks.
var roleSets = func() map[Role]Set {
	out := make(map[Role]Set, len(builtinRoles))
	for r, ts := range builtinRoles {
		out[r] = tasksSet(ts...)
	}
	return out
}()

// selfSet is the self task, which every account holds; repairSet is the
// repair task, which only a break-glass repair session holds.
var (
	selfSet   = tasksSet(TaskSelf)
	repairSet = tasksSet(TaskRepair)
)

// rolesSet is the union of every built-in role's operations in roles (an
// exact, case-sensitive match; an unknown role counts as none): For's roles
// part, and what raisesRoles compares.
func rolesSet(roles []string) Set {
	var s Set
	for _, r := range roles {
		s = s.union(roleSets[Role(r)])
	}
	return s
}

// Privileged reports whether role is a privileged console role (C3): a role
// whose operations carry the privileged flag (§1.5). The match is exact.
func Privileged(role string) bool { return roleSets[Role(role)].privileged() }

// known reports whether role names a built-in console role exactly.
func known(role string) bool {
	_, ok := builtinRoles[Role(role)]
	return ok
}

// rank orders the console roles for the role badge only (TopRole): none or
// unknown 0, viewer 1, operator 2, admin 3. No decision reads it.
func rank(role string) int {
	switch Role(role) {
	case Viewer:
		return 1
	case Operator:
		return 2
	case Admin:
		return 3
	}
	return 0
}

// TopRole is the most privileged console role in roles, and false when
// roles names none (an exact, case-sensitive match, as For reads them). The
// console shows it as the person's role badge (geekdojo/geekdojo-brain#1022);
// it decides nothing.
func TopRole(roles []string) (Role, bool) {
	top := ""
	for _, r := range roles {
		if rank(r) > rank(top) {
			top = r
		}
	}
	return Role(top), known(top)
}

// Grant is an agent grant's scopes: the seam an agent grant narrows a
// principal through. No grant exists today.
type Grant struct{ Scopes []string }

// Subject is the principal For maps: the account's subject, its console
// roles, and an optional grant.
type Subject struct {
	Sub   string
	Roles []string
	Grant *Grant
}

// capabilityTasks is each capability as the tasks it stands for: the
// transitional bridge the route and kind checks read until they name
// operations (story 11.1b). IAM stands for the three tasks the iam area was
// split into.
var capabilityTasks = map[Capability][]Task{
	View: {TaskView}, Apps: {TaskApps}, AppsHost: {TaskAppsHost}, Updates: {TaskUpdates},
	Secrets: {TaskSecrets}, Nodes: {TaskNodes}, Firewall: {TaskFirewall}, Mesh: {TaskMesh},
	BMC: {TaskBMC}, IAM: {TaskIAM, TaskIdentity, TaskRadius}, System: {TaskSystem},
	Self: {TaskSelf}, Repair: {TaskRepair},
}

// capabilitySets is each capability's operations, expanded once.
var capabilitySets = func() map[Capability]Set {
	out := make(map[Capability]Set, len(capabilityTasks))
	for c, ts := range capabilityTasks {
		out[c] = tasksSet(ts...)
	}
	return out
}()

// Has reports whether s holds c: every live operation of c's tasks. An
// unknown capability, or one standing for no operation, is never held.
func (s Set) Has(c Capability) bool {
	cs, ok := capabilitySets[c]
	return ok && !cs.empty() && s.covers(cs)
}

// List returns s's capabilities in Capabilities' order. It is never nil.
func (s Set) List() []string {
	out := []string{}
	for _, c := range Capabilities() {
		if s.Has(c) {
			out = append(out, string(c))
		}
	}
	return out
}

// For is the one capability function. It returns nothing for an empty Sub.
// Otherwise it returns the self task's operations plus every built-in role's
// operations in roles (an exact, case-sensitive match; an unknown role counts
// as none). When Grant is set, the result is intersected with the operations
// of the grant's scopes, each a capability name, an unknown scope counting as
// none, so a grant only narrows. No role or grant yields Repair.
func For(s Subject) Set {
	if s.Sub == "" {
		return Set{}
	}
	set := rolesSet(s.Roles).union(selfSet)
	if s.Grant != nil {
		var g Set
		for _, scope := range s.Grant.Scopes {
			if c, ok := ParseCapability(scope); ok {
				g = g.union(capabilitySets[c])
			}
		}
		set = set.and(g)
	}
	return set
}
