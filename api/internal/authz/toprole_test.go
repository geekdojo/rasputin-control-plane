package authz

// TopRole and rank were the badge's one console role
// (geekdojo/geekdojo-brain#1022). Since geekdojo/geekdojo-brain#1290 the
// badge reads role names (RoleTable.Named), so they live here, a test
// helper the older role tests still compare against.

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
