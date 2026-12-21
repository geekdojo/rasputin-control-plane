package authz

import "slices"

// EffectiveRole is a person's effective console role (identity-authz.md
// §3.5.1): the highest of their own roles and every one of their groups'
// roles, by rank, and "" for none. An unknown or mis-cased name counts as
// none, as For reads roles.
func EffectiveRole(own []string, groups []GroupFacts) string {
	all := slices.Clone(own)
	for _, g := range groups {
		all = append(all, g.Roles...)
	}
	top, _ := TopRole(all)
	return string(top)
}

// raisesRole is the one rule for a console raise (C24): the role after is
// privileged and ranks above the role before.
func raisesRole(before, after string) bool {
	return Privileged(after) && rank(after) > rank(before)
}
