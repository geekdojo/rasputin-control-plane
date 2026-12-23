package accounts

import (
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// matrixColumns is the first draft's 13 capabilities and the tasks each
// stood for, as the ROLES matrix keeps them until 11.6
// (geekdojo/geekdojo-brain#1285), frozen from authz at 496f2170.
var matrixColumns = []struct {
	name  string
	tasks []authz.Task
}{
	{"view", []authz.Task{authz.TaskView}}, {"apps", []authz.Task{authz.TaskApps}},
	{"apps.host", []authz.Task{authz.TaskAppsHost}}, {"updates", []authz.Task{authz.TaskUpdates}},
	{"secrets", []authz.Task{authz.TaskSecrets}}, {"nodes", []authz.Task{authz.TaskNodes}},
	{"firewall", []authz.Task{authz.TaskFirewall}}, {"mesh", []authz.Task{authz.TaskMesh}},
	{"bmc", []authz.Task{authz.TaskBMC}}, {"iam", []authz.Task{authz.TaskIAM, authz.TaskIdentity, authz.TaskRadius}},
	{"system", []authz.Task{authz.TaskSystem}}, {"self", []authz.Task{authz.TaskSelf}},
	{"repair", []authz.Task{authz.TaskRepair}},
}

// TC-1021-05: the matrix lists every console role and then no role, and
// every capability; every cell is authz.For's; every role and capability
// has a label. The roles' summaries are the UI's role choices, one source
// (F-1021-01), so the matrix carries none: Viewer's "Sees the cluster,
// changes nothing" is proved where it renders (ui/test/accounts-defs.test.tsx).
func TestRoleMatrix_TC1021_05_DerivedFromAuthz(t *testing.T) {
	m := RoleMatrix()
	var roles []string
	for _, r := range m.Roles {
		roles = append(roles, r.Name)
	}
	if !slices.Equal(roles, append(authz.RoleNames(), "")) {
		t.Errorf("roles %v, want %v and no role", roles, authz.RoleNames())
	}
	var caps []string
	for _, c := range m.Capabilities {
		caps = append(caps, c.Name)
		if c.Label == "" || c.Label == c.Name {
			t.Errorf("capability %s has no label of its own: %q", c.Name, c.Label)
		}
	}
	for _, c := range matrixColumns {
		if !slices.Contains(caps, c.name) {
			t.Errorf("capability %s is missing", c.name)
		}
	}
	if len(caps) != len(matrixColumns) {
		t.Errorf("%d columns, want %d", len(caps), len(matrixColumns))
	}
	for _, r := range m.Roles {
		if r.Label == "" {
			t.Errorf("role %q has no label", r.Name)
		}
		var subj authz.Subject
		subj.Sub = "x"
		if r.Name != "" {
			subj.Roles = []string{r.Name}
		}
		set := authz.For(subj)
		for _, c := range matrixColumns {
			has := set.Covers(authz.TaskOperations(c.tasks...))
			if has != slices.Contains(r.Capabilities, c.name) {
				t.Errorf("role %q, capability %s: matrix %v, authz %v", r.Name, c.name, !has, has)
			}
		}
		if strings.Contains(strings.ToLower(r.Label), "two steps") {
			t.Errorf("role %q: %q", r.Name, r.Label)
		}
	}
	if m.Roles[2].Label != "Viewer" || m.Roles[3].Label != "No role" {
		t.Errorf("labels %+v", m.Roles)
	}
}
