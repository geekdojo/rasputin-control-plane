package accounts

import (
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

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
	for _, c := range authz.Capabilities() {
		if !slices.Contains(caps, string(c)) {
			t.Errorf("capability %s is missing", c)
		}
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
		for _, c := range authz.Capabilities() {
			if set.Has(c) != slices.Contains(r.Capabilities, string(c)) {
				t.Errorf("role %q, capability %s: matrix %v, authz %v", r.Name, c, !set.Has(c), set.Has(c))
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
