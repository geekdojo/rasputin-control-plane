// Package authz is the console's authorization rules
// (geekdojo/geekdojo-brain#1000; identity-authz.md §3.2; capabilities.md):
// the one function that maps a principal to its operations (For), the role-
// change guards (RoleGuard), and the Job kind table (KindPolicy,
// geekdojo/geekdojo-brain#1001) the runner decides every submission with.
//
// An operation (Operation, operations.go; capabilities.md §1.3) is one thing
// a principal may do, by a permanent assigned number. Set is a bitset indexed
// by those numbers, the built-in roles are sets of operations defined from
// their tasks (tasks.go), and privilege, raises and the Grafana role read the
// operations' flags, never a role's name. Every check names an operation
// (geekdojo/geekdojo-brain#1285): a route declares its own, a person's kind
// checks the kind's own (KindOperation), and a role change checks the
// change's own. lookup.go holds the lookups those checks read.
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
// (geekdojo/geekdojo-brain#1002, api/internal/api/routeclass.go): the
// operation it declares, or a Job route's floor (Set.PermitsKindRoute),
// which the router decides before the handler runs.
//
// The control lock (api/internal/auth/controllock.go, ControlLock) is keyed
// to the operations' flags (geekdojo/geekdojo-brain#1020, Identity 6.2;
// capabilities.md §1.4): the router wraps every route in it except those
// whose every operation carries the read or self flag and a repair
// session's, so Accounts reads (accounts.read, no read flag) lock with every
// other control route, and a route with no operation locks too.
package authz
