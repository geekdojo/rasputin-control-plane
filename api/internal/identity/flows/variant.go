// Package flows is the one Go definition of Rasputin's sign-in rules
// (geekdojo/geekdojo-brain#987, Identity 4.5; identity-authz.md §5.1): the
// six sign-in flows, the realm's session, password, brute-force and passkey
// rules, the required actions, the owned parts of the user profile, and the
// own clients' switches, scopes, roles and flow bindings.
//
// It is pure: no I/O and no clock. The converge package applies what it
// renders and compares the realm with it.
package flows

// Door is the sign-in door a client belongs to.
type Door string

// The two doors.
const (
	DoorHome Door = "home"
	DoorApp  Door = "app"
)

// Variant is one of the six sign-in flows.
type Variant int

// The six variants, each with a value that is written out and never changes
// (ARCH-ID): a binding's value feeds an app client's Hash. The baseline's
// frozen aliases name them (identity/realm-baseline.json,
// authenticationFlows). Value 4 was the administering variant, retired by
// geekdojo/geekdojo-brain#1032 (migration 3 deletes its flow); it stays
// reserved and is never reused.
const (
	HomeConsole    Variant = 0
	HomeMesh       Variant = 1
	AppAccount     Variant = 2
	AppClients     Variant = 3
	AdminsFirst    Variant = 5
	NetworkDevices Variant = 6
)

// Variants are all six, in order.
var Variants = []Variant{HomeConsole, HomeMesh, AppAccount, AppClients, AdminsFirst, NetworkDevices}

// RealmDefault is the variant the realm's browser flow binding names: a
// client whose own binding is lost signs in by it.
const RealmDefault = AppClients

// Alias is the variant's top-level flow alias, as the baseline froze it.
func (v Variant) Alias() string {
	switch v {
	case HomeConsole:
		return "rasputin-signin-home-console"
	case HomeMesh:
		return "rasputin-signin-home-mesh"
	case AppAccount:
		return "rasputin-signin-app-account"
	case AppClients:
		return "rasputin-signin-app-clients"
	case AdminsFirst:
		return "rasputin-signin-admins-first"
	case NetworkDevices:
		return "rasputin-signin-network-devices"
	}
	return ""
}

// Door is the door the variant's clients sign in at.
func (v Variant) Door() Door {
	if v == HomeConsole || v == HomeMesh {
		return DoorHome
	}
	return DoorApp
}

// Stricter reports whether the realm default would weaken the variant: an
// administrators-first app would admit user, and a network device would gate
// on app access instead of network grants.
func (v Variant) Stricter() bool {
	return v == AdminsFirst || v == NetworkDevices
}

// VariantByAlias is the variant whose top-level alias is alias.
func VariantByAlias(alias string) (Variant, bool) {
	for _, v := range Variants {
		if v.Alias() == alias {
			return v, true
		}
	}
	return 0, false
}
