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

// HeldRoles is every console role a person holds (D30, identity-authz.md
// §3.5.1): their own roles and every role of every group they are directly
// in, as a RoleSet. A name that is not one of RoleNames, an unknown or
// mis-cased one, counts as none, as For reads roles. A person's access is
// For over these roles: the union of their bundles, so no role is ranked
// above another to decide it.
func HeldRoles(own []string, groups []GroupFacts) []string {
	var all []string
	keep := func(rs []string) {
		for _, r := range rs {
			if known(r) {
				all = append(all, r)
			}
		}
	}
	keep(own)
	for _, g := range groups {
		keep(g.Roles)
	}
	return RoleSet(all)
}

// raisesRoles is the one rule for a console raise (C24): after holds a
// privileged role before does not, and the bundles of after hold a
// capability the bundles of before lack. For the preset roles this is the
// rank rule it replaces: gaining viewer, or operator beside admin, is no
// raise. The bundles are compared directly, never through For, which
// answers nothing for a subject with no Sub.
func raisesRoles(before, after []string) bool {
	gains := slices.ContainsFunc(after, func(r string) bool { return Privileged(r) && !slices.Contains(before, r) })
	return gains && bundles(after).bits&^bundles(before).bits != 0
}
