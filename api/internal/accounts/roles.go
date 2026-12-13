package accounts

import (
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The ROLES tab's matrix (geekdojo/geekdojo-brain#1021, ui.md §2.3): every
// console role, and no role, against every capability, each cell derived
// from authz.For, so the matrix can't disagree with what the api enforces
// and a role or capability added there appears with no UI edit. The UI
// describes the roles it knows from its own role choices; a role's label
// here is the fallback for one it doesn't.

// RoleRow is one role and the capabilities it holds. Name is "" for no
// role.
type RoleRow struct {
	Name         string   `json:"name"`
	Label        string   `json:"label"`
	Capabilities []string `json:"capabilities"`
}

// CapabilityColumn is one capability and its label.
type CapabilityColumn struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// RoleTable is the matrix: its roles, highest first and then no role, and
// its capabilities in authz's order.
type RoleTable struct {
	Roles        []RoleRow          `json:"roles"`
	Capabilities []CapabilityColumn `json:"capabilities"`
}

// capabilityLabels are the capabilities' labels, as the ROLES tab heads its
// columns.
var capabilityLabels = map[authz.Capability]string{
	authz.View:     "View the cluster",
	authz.Apps:     "Catalog apps",
	authz.AppsHost: "Custom apps and host access",
	authz.Updates:  "System updates",
	authz.Secrets:  "App secrets",
	authz.Nodes:    "Nodes",
	authz.Firewall: "Firewall",
	authz.Mesh:     "Private network",
	authz.BMC:      "Board management",
	authz.IAM:      "Accounts and roles",
	authz.System:   "Cluster settings",
	authz.Self:     "Own account",
	authz.Repair:   "Repair after a lockout",
}

// noRoleLabel is the row of an account holding no console role.
const noRoleLabel = "No role"

// roleLabel is role's label: its name, capitalized, or noRoleLabel.
func roleLabel(role string) string {
	if role == "" {
		return noRoleLabel
	}
	return strings.ToUpper(role[:1]) + role[1:]
}

// RoleMatrix builds the matrix from authz.RoleNames, authz.Capabilities
// and authz.For.
func RoleMatrix() RoleTable {
	out := RoleTable{}
	for _, c := range authz.Capabilities() {
		label := capabilityLabels[c]
		if label == "" {
			label = string(c)
		}
		out.Capabilities = append(out.Capabilities, CapabilityColumn{Name: string(c), Label: label})
	}
	for _, r := range append(authz.RoleNames(), "") {
		var roles []string
		if r != "" {
			roles = []string{r}
		}
		set := authz.For(authz.Subject{Sub: "x", Roles: roles})
		out.Roles = append(out.Roles, RoleRow{Name: r, Label: roleLabel(r), Capabilities: set.List()})
	}
	return out
}
