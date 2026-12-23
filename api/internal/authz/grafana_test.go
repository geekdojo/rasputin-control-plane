package authz

import "testing"

// TC-1003-02: every console role, alone or mixed, reaches Grafana as exactly
// "Viewer". The table reads RoleNames, so a role added without a mapping
// decision fails here.
func TestTC1003_02_GrafanaOrgRole_EveryConsoleRoleIsViewer(t *testing.T) {
	cases := [][]string{{"viewer", "admin"}}
	for _, r := range RoleNames() {
		cases = append(cases, []string{r})
	}
	for _, roles := range cases {
		got, ok := GrafanaOrgRole(For(Subject{Sub: "s-grafana", Roles: roles}))
		if got != "Viewer" || !ok {
			t.Errorf("TC-1003-02 GrafanaOrgRole(%q) = (%q, %v), want (\"Viewer\", true)", roles, got, ok)
		}
	}
}

// TC-1003-05: anything that is not a console role, matched exactly, maps to
// nothing, and the caller refuses.
func TestTC1003_05_GrafanaOrgRole_NoConsoleRoleRefused(t *testing.T) {
	for _, roles := range [][]string{nil, {}, {"auditor"}, {"Admin"}} {
		got, ok := GrafanaOrgRole(For(Subject{Sub: "s-grafana", Roles: roles}))
		if got != "" || ok {
			t.Errorf("TC-1003-05 GrafanaOrgRole(%q) = (%q, %v), want (\"\", false)", roles, got, ok)
		}
	}
}
