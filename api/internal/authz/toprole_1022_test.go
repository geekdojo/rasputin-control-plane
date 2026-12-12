package authz

import "testing"

// TC-1022-18: TopRole is the most privileged known role, matched exactly;
// no known role is (none, false).
func TestTC1022_18_TopRole(t *testing.T) {
	for _, c := range []struct {
		roles  []string
		want   Role
		wantOK bool
	}{
		{[]string{}, "", false},
		{[]string{"viewer"}, Viewer, true},
		{[]string{"viewer", "admin"}, Admin, true},
		{[]string{"operator", "viewer"}, Operator, true},
		{[]string{"Admin", "root"}, "", false},
		{[]string{"root", "viewer"}, Viewer, true},
	} {
		got, ok := TopRole(c.roles)
		if got != c.want || ok != c.wantOK {
			t.Errorf("TC-1022-18 TopRole(%q) = (%q, %v), want (%q, %v)", c.roles, got, ok, c.want, c.wantOK)
		}
	}
}
