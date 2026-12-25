package auth

import (
	"net/http"
	"slices"
	"sort"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// meKeysOK reports whether me's keys are exactly sub, name, roles,
// operations, session and role, with preUpdate and appAccess allowed.
func meKeysOK(me map[string]any) bool {
	var keys []string
	for k := range me {
		if k != "preUpdate" && k != "appAccess" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return slices.Equal(keys, []string{"name", "operations", "roleNames", "roles", "session", "sub"})
}

// sortedByNo reports whether ops is an array of {no, name} sorted by no.
func sortedByNo(ops any) bool {
	a, ok := ops.([]any)
	if !ok {
		return false
	}
	last := 0.0
	for _, o := range a {
		m, ok := o.(map[string]any)
		no, _ := m["no"].(float64)
		if _, named := m["name"].(string); !ok || !named || len(m) != 2 || no <= last {
			return false
		}
		last = no
	}
	return true
}

// TC-1285-17: GET /api/auth/me and /api/auth/status's user list For's
// operations as {no, name}, sorted, never null, with no capabilities key; an
// account session at the app door lists the self task's alone, jobs.submit
// among them, whatever the account's role.
func TestMe_TC1285_17_Operations(t *testing.T) {
	r := newSigninRig(t)
	for name, roles := range map[string][]string{"admin": {"admin"}, "operator": {"operator"}, "viewer": {"viewer"}, "none": nil} {
		cookie := consoleCookie(t, r.f, Principal{Sub: "sub-" + name, Name: name, Roles: roles})
		me := meBody(t, r.h, cookie)
		user, _ := status(t, r.h, cookie)["user"].(map[string]any)
		for route, body := range map[string]map[string]any{"me": me, "status user": user} {
			if !sameOps(body["operations"], opsJSON(roles...)) || !sortedByNo(body["operations"]) {
				t.Errorf("%s %s: operations %v, want For's, sorted", name, route, body["operations"])
			}
			if _, ok := body["capabilities"]; ok {
				t.Errorf("%s %s: a capabilities key remains", name, route)
			}
		}
		if !meKeysOK(me) {
			t.Errorf("%s: me keys %v", name, me)
		}
	}
	a := newAccountRig(t)
	reader, ready := &countingAccess{level: AppAccessAdmin, roles: []string{"admin"}}, &switchReady{}
	if err := a.f.svc.SetAccess(reader, reader, ready, a.si.d.Log); err != nil {
		t.Fatal(err)
	}
	_, me := meOn(t, a.ah, rigApp, accountCookie(t, a.f, Principal{Sub: rigSub, Name: "alice"}))
	if !sameOps(me["operations"], selfCaps) || !meKeysOK(me) {
		t.Errorf("account me %v, want the self operations alone", me)
	}
	submit := false
	for _, o := range me["operations"].([]any) {
		submit = submit || o.(map[string]any)["name"] == "jobs.submit"
	}
	if !submit || authz.For(authz.Subject{Sub: "s"}).HasOp(authz.OperationNamed("accounts.read")) {
		t.Errorf("account me lacks jobs.submit: %v", me["operations"])
	}
	if w := get(r.h, "/api/auth/me"); w.Code != http.StatusUnauthorized {
		t.Errorf("me without a session: %d", w.Code)
	}
}
