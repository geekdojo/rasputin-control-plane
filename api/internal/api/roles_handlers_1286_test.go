package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The roles' reads (geekdojo/geekdojo-brain#1286): GET /api/roles and GET
// /api/roles/operations answer an administrator only.

func helpersRoles(t *testing.T) *authz.Roles {
	t.Helper()
	r, err := authz.NewRoles(authz.NewRoleTable([]authz.RoleDef{{ID: "r-0123456789ab", Name: "Helpers", Ops: []authz.Operation{1, 2}}}))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TC-1286-24: GET /api/roles: 200 and the table's roles for an
// administrator, 403 route_not_permitted for anyone else, 503
// roles_unavailable unwired.
func TestRoles_TC1286_24_List(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-a", "a", "admin")
	w := f.do(t, http.MethodGet, "/api/roles", "", admin)
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "roles_unavailable" || e.Error != "Rasputin can't read the roles yet." {
		t.Errorf("unwired: %d %s", w.Code, w.Body.String())
	}
	roles := helpersRoles(t)
	f.srv.SetRoles(roles)
	w = f.do(t, http.MethodGet, "/api/roles", "", admin)
	want, _ := json.Marshal(map[string]any{"roles": roles.Current().Roles()})
	if w.Code != http.StatusOK || !jsonEqual(t, w.Body.Bytes(), want) {
		t.Errorf("administrator: %d %s, want %s", w.Code, w.Body.String(), want)
	}
	for _, rs := range [][]string{{"operator"}, {"viewer"}, nil} {
		c := f.authenticateAs(t, "sub-x", "x", rs...)
		if w := f.do(t, http.MethodGet, "/api/roles", "", c); w.Code != http.StatusForbidden || coded(t, w).Code != "route_not_permitted" {
			t.Errorf("%v: %d %s", rs, w.Code, w.Body.String())
		}
	}
}

// TC-1286-25: GET /api/roles/operations answers an administrator, wired or
// not, and refuses everyone else.
func TestRoles_TC1286_25_Operations(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-a", "a", "admin")
	want, _ := json.Marshal(map[string]any{"tasks": authz.TaskList(), "operations": authz.OperationList()})
	for _, wired := range []bool{false, true} {
		if wired {
			f.srv.SetRoles(helpersRoles(t))
		}
		if w := f.do(t, http.MethodGet, "/api/roles/operations", "", admin); w.Code != http.StatusOK || !jsonEqual(t, w.Body.Bytes(), want) {
			t.Errorf("wired %v: %d %.200s", wired, w.Code, w.Body.String())
		}
	}
	for _, rs := range [][]string{{"operator"}, {"viewer"}, nil} {
		c := f.authenticateAs(t, "sub-x", "x", rs...)
		if w := f.do(t, http.MethodGet, "/api/roles/operations", "", c); w.Code != http.StatusForbidden {
			t.Errorf("%v: %d", rs, w.Code)
		}
	}
}

// TC-1286-26: both routes are registered with the rule wantClass pins
// (op:accounts.read_roles), which TestRouteClasses_TC1002_04_PerRoleMatrix
// checks both ways, and each declares operation 139 alone.
func TestRoles_TC1286_26_Registered(t *testing.T) {
	real := routeFixture(t).srv.routes()
	for _, p := range []string{"GET /api/roles", "GET /api/roles/operations"} {
		r, ok := real.Rule(p)
		if !ok || r.label() != "op:accounts.read_roles" || wantClass[p] != "op:accounts.read_roles" {
			t.Errorf("%s: registered %v, rule %q, wantClass %q", p, ok, r.label(), wantClass[p])
		}
		if !slices.Equal(r.ops, []authz.Operation{139}) {
			t.Errorf("%s declares %v, want [139]", p, r.ops)
		}
	}
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return string(xa) == string(ya)
}
