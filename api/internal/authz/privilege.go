package authz

import "slices"

// The app access levels (rasputin_app_role) and the network grants
// (rasputin_network) the guard decides (geekdojo/geekdojo-brain#994).
const (
	AppRoleUser  = "user"
	AppRoleAdmin = "admin"

	NetworkJoin      = "join"
	NetworkGearRead  = "gear-read"
	NetworkGearAdmin = "gear-admin"
)

// NetworkGrants are every network grant, in no meaningful order.
func NetworkGrants() []string { return []string{NetworkJoin, NetworkGearRead, NetworkGearAdmin} }

// Levels are the privileged levels an account holds (C3): its privileged
// console role (admin or operator, "" for none), app administrator, and
// gear administrator.
type Levels struct {
	Console   string
	App, Gear bool
}

// Empty reports whether l holds no privileged level.
func (l Levels) Empty() bool { return l.Console == "" && !l.App && !l.Gear }

// PrivilegedLevels is the one definition of privilege (F-994-06): the
// privileged levels f holds. The guard, the account requests, the
// credential removals and the second-step markers all decide on it.
func PrivilegedLevels(f AccountFacts) Levels {
	var l Levels
	if held := rolesSet(f.Roles).and(privilegedOps); !held.empty() {
		l.Console = consoleLevel(f.Roles, held)
	}
	l.App = f.AppRole == AppRoleAdmin
	l.Gear = slices.Contains(f.Network, NetworkGearAdmin)
	return l
}

// consoleLevel names the privileged console level of an account whose roles
// hold the privileged operations held: the held built-in role whose
// operations cover them all, a set comparison with no rank. When no single
// held role covers them, it names the first held role carrying any of them,
// so a privileged account is never reported as holding nothing (ERR-CLOSED).
func consoleLevel(roles []string, held Set) string {
	fallback := ""
	for _, r := range RoleNames() {
		rs := roleSets[Role(r)]
		if !slices.Contains(roles, r) || !rs.privileged() {
			continue
		}
		if rs.covers(held) {
			return r
		}
		if fallback == "" {
			fallback = r
		}
	}
	return fallback
}

// HoldsPrivilege reports whether f holds any privileged level.
func HoldsPrivilege(f AccountFacts) bool { return !PrivilegedLevels(f).Empty() }

// RaisesPrivilege reports whether ch, applied to the account f describes,
// adds a privileged app or network level f lacks. own says ch is to the
// requester's own account: there any network grant f lacks is a raise too,
// so giving yourself network access needs a fresh sign-in, and removing
// your own needs none (Bryce, 2026-12-24; geekdojo/geekdojo-brain#1054). A
// console role change is judged by RoleGuard.Raises over the role table
// instead (geekdojo/geekdojo-brain#1287), so OpSetRole here raises nothing.
func RaisesPrivilege(f AccountFacts, ch RoleChange, own bool) bool {
	have := PrivilegedLevels(f)
	switch ch.Op {
	case OpSetAppAccess:
		return ch.AppRole == AppRoleAdmin && !have.App
	case OpSetNetwork:
		if own && slices.ContainsFunc(ch.Network, func(g string) bool { return !slices.Contains(f.Network, g) }) {
			return true
		}
		return slices.Contains(ch.Network, NetworkGearAdmin) && !have.Gear
	}
	return false
}
