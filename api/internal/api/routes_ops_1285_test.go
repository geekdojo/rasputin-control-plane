package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// opNames is r's declared operations by name, "" for an operation of 0.
func opNames(r routeRule) []string {
	out := []string{}
	for _, o := range r.ops {
		out = append(out, o.Name())
	}
	return out
}

// TC-1285-01: every console and account route declares at least one
// operation, and none is 0; a rule with none, or with 0, is refused even to
// an Administrator and is locked.
func TestRouteOps_TC1285_01_EveryRouteDeclares(t *testing.T) {
	_, console, account := equivMuxes(t)
	n := 0
	for name, m := range map[string]*routeMux{"console": console, "account": account} {
		for p, r := range rulesOf(m) {
			n++
			if !r.declared() || slices.Contains(opNames(r), "") {
				t.Errorf("%s %s declares %v", name, p, opNames(r))
			}
		}
	}
	if n != len(frozenConsoleLabels)+len(frozenAccountLabels) {
		t.Errorf("%d rules read, want %d", n, len(frozenConsoleLabels)+len(frozenAccountLabels))
	}
	admin := authz.For(authz.Subject{Sub: "s-admin", Roles: []string{"admin"}})
	for name, r := range map[string]routeRule{
		"no operations": {kind: ruleNeed},
		"operation 0":   {kind: ruleNeed, ops: []authz.Operation{0}},
		"a job with 0":  {kind: ruleJob, ops: []authz.Operation{0}, kinds: []string{"identity.migrate"}},
	} {
		if err := r.check(admin); !errors.Is(err, errRouteNotPermitted) {
			t.Errorf("%s: check = %v, want errRouteNotPermitted", name, err)
		}
		if r.unlocked() {
			t.Errorf("%s: unlocked", name)
		}
	}
}

// TC-1285-03: only the compose route declares more than one operation, and
// any one of its three passes its floor.
func TestRouteOps_TC1285_03_ComposeAnyOne(t *testing.T) {
	_, console, account := equivMuxes(t)
	const compose = "PUT /api/apps/{id}/compose"
	for _, m := range []*routeMux{console, account} {
		for p, r := range rulesOf(m) {
			if len(r.ops) > 1 && p != compose {
				t.Errorf("%s declares %v", p, opNames(r))
			}
		}
	}
	r, _ := console.Rule(compose)
	if got := opNames(r); !slices.Equal(got, []string{"app.upgrade", "app.edit", "app.revert"}) {
		t.Errorf("compose declares %v", got)
	}
	narrowed := func(scopes ...string) authz.Set {
		return authz.For(authz.Subject{Sub: "s-admin", Roles: []string{"admin"}, Grant: &authz.Grant{Scopes: scopes}})
	}
	for _, op := range []string{"app.upgrade", "app.edit", "app.revert"} {
		if err := r.check(narrowed(op)); err != nil {
			t.Errorf("{%s}: %v, want it to pass", op, err)
		}
	}
	for name, caps := range map[string]authz.Set{"{apps.read}": narrowed("apps.read"), "empty": narrowed()} {
		var kr *authz.KindRefusal
		if err := r.check(caps); !errors.As(err, &kr) || kr.Code != authz.CodeNotPermitted || kr.Sentence != "You don't have permission to run this job." {
			t.Errorf("%s: %v, want not_permitted with its sentence", name, err)
		}
	}
}

// TC-1285-08: the repair routes declare repair; the repair session passes
// them, and the zero set and every built-in role's set are refused.
func TestRouteOps_TC1285_08_Repair(t *testing.T) {
	_, console, _ := equivMuxes(t)
	repair := 0
	for p, r := range rulesOf(console) {
		if !r.repair {
			continue
		}
		repair++
		if got := opNames(r); !slices.Equal(got, []string{"repair"}) {
			t.Errorf("%s declares %v", p, got)
		}
		if err := r.check(authz.RepairSession().Capabilities()); err != nil {
			t.Errorf("%s: the repair session refused: %v", p, err)
		}
		for _, roles := range [][]string{nil, {"admin"}, {"operator"}, {"viewer"}} {
			if r.check(authz.For(authz.Subject{Sub: "s", Roles: roles})) == nil {
				t.Errorf("%s: %v passes", p, roles)
			}
		}
		if r.check(authz.Set{}) == nil {
			t.Errorf("%s: the zero set passes", p)
		}
	}
	if repair != 4 {
		t.Errorf("%d repair routes, want 4", repair)
	}
}

// TC-1285-12: the job-submitting routes and the privileged reads are locked;
// under an engaged lock a viewer still reads nodes and an administrator's
// node removal is held.
func TestRouteOps_TC1285_12_Locked(t *testing.T) {
	f, console, _ := equivMuxes(t)
	for p, r := range rulesOf(console) {
		names := opNames(r)
		priv := slices.ContainsFunc(names, func(n string) bool {
			return n == "accounts.read" || n == "audit.read" || n == "mesh.keys.read" || n == "bmc.sol"
		})
		if (priv || p == "POST /api/jobs" || p == "POST /api/accounts/jobs") && r.unlocked() {
			t.Errorf("%s (%v) is unlocked", p, names)
		}
	}
	f.srv.auth.SetControlGate(func(context.Context) error { return errors.New("differs") }, nil)
	t.Cleanup(func() { f.srv.auth.SetControlGate(nil, nil) })
	viewer := f.authenticateAs(t, "sub-vera", "vera", "viewer")
	if w := f.do(t, http.MethodGet, "/api/nodes", "", viewer); w.Code != http.StatusOK {
		t.Errorf("viewer GET /api/nodes under the lock: %d %s", w.Code, w.Body.String())
	}
	admin := f.authenticateAs(t, "sub-ada", "ada", "admin")
	if w := f.do(t, http.MethodDelete, "/api/nodes/x", "", admin); w.Code != http.StatusLocked {
		t.Errorf("admin DELETE /api/nodes/x under the lock: %d %s, want 423", w.Code, w.Body.String())
	}
}

// TC-1285-14: roleless reads no role name; a refusal's record carries the
// rule's label as need.
func TestRouteOps_TC1285_14_RolelessAndNeed(t *testing.T) {
	f := routeFixture(t)
	for _, roles := range [][]string{nil, {"Admin"}} {
		c := f.authenticateAs(t, "sub-r", "r", roles...)
		w := f.do(t, http.MethodGet, "/api/nodes", "", c)
		if e := coded(t, w); w.Code != http.StatusForbidden || e.Code != codeRouteNotPermitted || e.Error != codeNoRoleMsg {
			t.Errorf("roles %q GET /api/nodes: %d %+v", roles, w.Code, e)
		}
	}
	viewer := f.authenticateAs(t, "sub-v", "v", "viewer")
	w := f.do(t, http.MethodDelete, "/api/nodes/n1", "", viewer)
	if e := coded(t, w); w.Code != http.StatusForbidden || e.Error != codeRouteNotPermittedMsg {
		t.Errorf("viewer DELETE /api/nodes/n1: %d %+v", w.Code, e)
	}
	f.do(t, http.MethodPost, "/api/bmc/n1/power/cycle", "", viewer)
	f.do(t, http.MethodPut, "/api/apps/a1/compose", `{}`, viewer)
	needs := map[string]bool{}
	for _, r := range f.records(slog.LevelWarn, "api: request refused") {
		needs[attrs(r)["need"]] = true
	}
	for _, want := range []string{"op:node.remove", "job:bmc.power", "job:app.upgrade,app.edit,app.revert"} {
		if !needs[want] {
			t.Errorf("no refusal record with need=%s: %v", want, needs)
		}
	}
}

// TC-1285-18: GET /api/accounts/roles is byte-identical to its body at
// 496f2170, captured before any code changed.
func TestAccountsRoles_TC1285_18_Golden(t *testing.T) {
	want, err := os.ReadFile("testdata/accounts_roles_1285.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	f.srv.SetAccountsDefinitions(AccountsDefsDeps{Claims: fakeClaims{}, Policy: testPolicy})
	w := f.do(t, http.MethodGet, "/api/accounts/roles", "", admin)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want) {
		t.Errorf("GET /api/accounts/roles = %d\n%s\nwant\n%s", w.Code, w.Body.String(), want)
	}
}

// TC-1285-27 (A6): the collision routes declare their operations. PR 711's
// five are on main, on the console mux and, for a person's own, the account
// mux; #1032's routes and kind are not on main at this change, so their
// rows join this test in whichever of the two merges second.
func TestRouteOps_TC1285_27_CollisionRoutes(t *testing.T) {
	_, console, account := equivMuxes(t)
	for p, want := range map[string]string{
		"GET /api/me/devices":                          "me.read",
		"GET /api/mesh/client":                         "me.read",
		"DELETE /api/me/devices/{id}":                  "me.edit",
		"GET /api/accounts/{id}/devices":               "accounts.read",
		"DELETE /api/accounts/{id}/devices/{deviceId}": "accounts.remove_mesh_device",
	} {
		muxes := map[string]*routeMux{"console": console}
		if _, ok := frozenAccountLabels[p]; ok {
			muxes["account"] = account
		}
		for name, m := range muxes {
			r, ok := m.Rule(p)
			if got := opNames(r); !ok || !slices.Equal(got, []string{want}) {
				t.Errorf("%s %s declares %v, want %s", name, p, got, want)
			}
		}
	}
	none := authz.For(authz.Subject{Sub: "s-none"})
	for name, m := range map[string]*routeMux{"console": console, "account": account} {
		if r, _ := m.Rule("DELETE /api/me/devices/{id}"); r.check(none) != nil {
			t.Errorf("%s: a role-less person's own device removal is refused at the floor", name)
		}
	}
}
