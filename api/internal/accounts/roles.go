package accounts

import (
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The ROLES tab's matrix (geekdojo/geekdojo-brain#1021, ui.md §2.3): every
// console role, and no role, against the first draft's capabilities, each
// cell derived from authz.For, so the matrix can't disagree with what the
// api enforces. The UI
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
// its capability columns in RoleMatrix's order.
type RoleTable struct {
	Roles        []RoleRow          `json:"roles"`
	Capabilities []CapabilityColumn `json:"capabilities"`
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

// RoleMatrix builds the matrix from authz.RoleNames and authz.For. Its 13
// columns are the first draft's capabilities, each a local list of the tasks
// it stands for, so the tab reads as it did before checks named operations
// (geekdojo/geekdojo-brain#1285) until story 11.6 replaces it: a role holds a
// column when it holds every operation of the column's tasks. It is the one
// reader of the task table outside authz (TC-1285-06), and display only.
func RoleMatrix() RoleTable {
	columns := []struct {
		name, label string
		tasks       []authz.Task
	}{
		{"view", "View the cluster", []authz.Task{authz.TaskView}},
		{"apps", "Catalog apps", []authz.Task{authz.TaskApps}},
		{"apps.host", "Custom apps and host access", []authz.Task{authz.TaskAppsHost}},
		{"updates", "System updates", []authz.Task{authz.TaskUpdates}},
		{"secrets", "App secrets", []authz.Task{authz.TaskSecrets}},
		{"nodes", "Nodes", []authz.Task{authz.TaskNodes}},
		{"firewall", "Firewall", []authz.Task{authz.TaskFirewall}},
		{"mesh", "Private network", []authz.Task{authz.TaskMesh}},
		{"bmc", "Board management", []authz.Task{authz.TaskBMC}},
		{"iam", "Accounts and roles", []authz.Task{authz.TaskIAM, authz.TaskIdentity, authz.TaskRadius}},
		{"system", "Cluster settings", []authz.Task{authz.TaskSystem}},
		{"self", "Own account", []authz.Task{authz.TaskSelf}},
		{"repair", "Repair after a lockout", []authz.Task{authz.TaskRepair}},
	}
	out := RoleTable{}
	for _, c := range columns {
		out.Capabilities = append(out.Capabilities, CapabilityColumn{Name: c.name, Label: c.label})
	}
	for _, r := range append(authz.RoleNames(), "") {
		var roles []string
		if r != "" {
			roles = []string{r}
		}
		set := authz.For(authz.Subject{Sub: "x", Roles: roles})
		held := []string{}
		for _, c := range columns {
			if ops := authz.TaskOperations(c.tasks...); ops != (authz.Set{}) && set.Covers(ops) {
				held = append(held, c.name)
			}
		}
		out.Roles = append(out.Roles, RoleRow{Name: r, Label: roleLabel(r), Capabilities: held})
	}
	return out
}
