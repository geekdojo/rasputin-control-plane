package authz

import "slices"

// HoldsAdministrator reports whether roles include the built-in Administrator
// by its fixed ID (geekdojo/geekdojo-brain#1288, roles.md §5). It is the one
// read of that ID, and it is for lockout protection only: the last
// administrator rule, the holder list, the repair targets and the kept moved
// rows count holders of the built-in Administrator, never a custom role,
// however many operations it carries. No access check reads it; access is
// For over operations (SEC-CAPABILITY).
func HoldsAdministrator(roles []string) bool { return slices.Contains(roles, string(Admin)) }
