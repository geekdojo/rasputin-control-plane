package authz

import "slices"

// RoleSet is roles with each name once, sorted by name: the one normal form
// of a set of console roles, which a group's roles, a Job spec's roles and
// HeldRoles all take (geekdojo/geekdojo-brain#1195). It is never nil.
func RoleSet(roles []string) []string {
	out := append(make([]string, 0, len(roles)), roles...)
	slices.Sort(out)
	return slices.Compact(out)
}

// HeldRoles is every built-in console role a person holds (D30,
// identity-authz.md §3.5.1): their own roles and every role of every group
// they are directly in, as a RoleSet. A name that is not one of RoleNames, an
// unknown or mis-cased one, counts as none. It is RoleTable.Held over no
// table (geekdojo/geekdojo-brain#1287), one implementation.
func HeldRoles(own []string, groups []GroupFacts) []string {
	return (*RoleTable)(nil).Held(own, groups)
}

// raisesRoles is RoleTable.raises over the built-in roles only (C24,
// capabilities.md §1.5): the roles of after hold a privileged operation the
// roles of before lack. Gaining viewer, or operator beside admin, is no
// raise.
func raisesRoles(before, after []string) bool {
	return (*RoleTable)(nil).raises(before, after)
}
