package authz

// Role is a console role, as the rasputin_roles claim carries it.
type Role string

// The console roles (the rasputin-console client's roles).
const (
	// Admin holds every task but self and repair (builtinRoles).
	Admin Role = "admin"
	// Operator holds the view, apps, secrets and updates tasks.
	Operator Role = "operator"
	// Viewer ("Sees the cluster, changes nothing") holds the view task.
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
// roles, an optional grant, and the role table its roles are read from
// (geekdojo/geekdojo-brain#1286). A nil Table is the built-in roles only.
type Subject struct {
	Sub   string
	Roles []string
	Grant *Grant
	Table *RoleTable
}

// For is the one function that maps a principal to its operations. It
// returns nothing for an empty Sub. Otherwise it returns the self task's
// operations plus every role's operations in roles, read from s.Table (an
// exact, case-sensitive match; a role the table lacks counts as none; a nil
// Table is the built-in roles only, geekdojo/geekdojo-brain#1286). When Grant
// is set, the result is intersected with the grant's scopes, each an
// operation's name (OperationNamed: an unknown, retired or old capability
// name counting as none), so a grant only narrows. No role or grant yields
// repair: a custom role counts only assignable operations (NewRoleTable).
func For(s Subject) Set {
	if s.Sub == "" {
		return Set{}
	}
	set := s.Table.set(s.Roles).union(selfSet)
	if s.Grant != nil {
		var g Set
		for _, scope := range s.Grant.Scopes {
			g = g.withOp(OperationNamed(scope))
		}
		set = set.and(g)
	}
	return set
}
