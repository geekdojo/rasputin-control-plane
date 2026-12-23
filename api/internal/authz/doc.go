// Package authz is the console's authorization rules
// (geekdojo/geekdojo-brain#1000; identity-authz.md §3.2): the one function
// that maps a principal to its capabilities (For), the route-class seam the
// routes and Jobs attach to (Requirement, Set.Permits), the role-change
// guards (RoleGuard), and the Job kind table (KindPolicy,
// geekdojo/geekdojo-brain#1001) the runner decides every submission with.
//
// An operation (Operation, operations.go; capabilities.md §1.3) is one thing
// a principal may do, by a permanent assigned number. Set is a bitset indexed
// by those numbers, the built-in roles are sets of operations defined from
// their tasks (tasks.go), and privilege, raises and the Grafana role read the
// operations' flags, never a role's name. Until the route and kind checks name
// operations (story 11.1b), Set.Has bridges each capability to its tasks: a
// set holds a capability when it holds every operation of those tasks.
//
// It imports no internal package; tileschema, which the app rule ranks
// tiers with, is a workspace module of its own. auth imports it, never the
// reverse, so the Job runner can authorize kinds without depending on the
// session package.
//
// It decides and never logs: the caller records the outcome under its own
// correlation id. A designation sentence names a person, so it goes to the
// administrator's response only, never to a log.
//
// Every console route carries a route rule at registration
// (geekdojo/geekdojo-brain#1002, api/internal/api/routeclass.go): view,
// control under one capability, self, or a Job route's floor
// (Set.PermitsKindRoute), which the router decides through Permits before the
// handler runs.
//
// The control lock (api/internal/auth/controllock.go, ControlLock) is keyed
// to these route classes (geekdojo/geekdojo-brain#1020, Identity 6.2;
// identity-authz.md §5.2): the router wraps every route whose rule is not
// view, self or a repair session's in it, so Accounts reads (AccountsRead)
// lock with every other control route, and a route of an unknown class
// locks too.
package authz
