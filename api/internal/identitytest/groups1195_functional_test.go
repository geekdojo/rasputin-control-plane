package identitytest

// Roles on groups 2 (geekdojo/geekdojo-brain#1195) against the real
// identity service, on the accounts rig: a group carries a set of console
// roles, the token and the open consoles follow it, the drain's group sink
// acts on real admin events, and the integrity check puts back a mapping
// made outside Rasputin. These verify register rows T323 to T326.

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// group1195 is a top-level group with no roles, removed at the end of the
// test, and its id.
func (r *accountsRig) group1195(t *testing.T, name string) string {
	t.Helper()
	loc, _ := r.admin(t).must(http.StatusCreated, http.MethodPost, "/groups", map[string]any{"name": name})
	gid := loc[strings.LastIndex(loc, "/")+1:]
	t.Cleanup(func() { r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/groups/"+gid, nil) })
	return gid
}

// member1195 is a household account with no console role, removed at the
// end of the test, and its password.
func (r *accountsRig) member1195(t *testing.T, name string) (string, secret.Value) {
	t.Helper()
	id, pw := r.household(t, name)
	t.Cleanup(func() { r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/users/"+id, nil) })
	return id, pw
}

// setGroupRoles runs set_group_role as the actor, through the fresh
// sign-in when the request asks for one, and returns the finished job.
func (r *accountsRig) setGroupRoles(t *testing.T, gid string, roles ...string) *jobs.Job {
	t.Helper()
	b, err := json.Marshal(map[string]any{"groupId": gid, "roles": append([]string{}, roles...)})
	if err != nil {
		t.Fatal(err)
	}
	ans, pending, err := r.ask(t, r.actor, accounts.KindSetGroupRole, string(b), "")
	switch {
	case err != nil:
		t.Fatalf("set_group_role %v: %v", roles, err)
	case pending != nil:
		return r.freshSignIn(t, r.cookie, pending, accounts.KindSetGroupRole, r.actor.Name, r.actorPw, r.actorOTP)
	case ans.Job == nil:
		t.Fatalf("set_group_role %v: %+v", roles, ans)
	}
	return r.job(t, ans.Job.ID)
}

// sortedRoles is a /api/auth/me body's roles, sorted.
func sortedRoles(m map[string]any) []string {
	return slices.Sorted(slices.Values(stringList(m["roles"])))
}

// groupMappings is the group's console role mappings as the Admin API
// reads them, sorted.
func (r *accountsRig) groupMappings(t *testing.T, gid string) []string {
	t.Helper()
	cid, _ := r.consoleRole(t, "viewer")
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/groups/"+gid+"/role-mappings/clients/"+cid, nil)
	var reps []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(out, &reps); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range reps {
		names = append(names, x.Name)
	}
	slices.Sort(names)
	return names
}

// tc1195Roles is TC-1195-18 to TC-1195-20: a member with no own role of a
// group given [operator, viewer] holds both, in a new sign-in's ID token
// and in an open console with no new sign-in; the guard's facts, the
// people list and the groups read show where they come from; lowering,
// leaving and clearing each drop them, the session staying valid.
func (r *accountsRig) tc1195Roles(t *testing.T) {
	const name, gname = "tc1195-member", "TC1195 Family"
	m, pw := r.member1195(t, name)
	gid := r.group1195(t, gname)
	r.joinGroup(t, m, gid)
	open, asked := r.consoleSignIn(t, name, pw, "")
	if status, body := me(t, open.c); asked || status != http.StatusOK || len(sortedRoles(body)) != 0 {
		t.Fatalf("the sign-in before the change: asked %v, /api/auth/me %d %v", asked, status, body)
	}

	// TC-1195-19: the raise, through the fresh sign-in.
	j := r.setGroupRoles(t, gid, "viewer", "operator")
	succeeded(t, "set_group_role [operator viewer]", j)
	if o := r.consoleStep(t, j.ID); o != "refreshed" {
		t.Errorf("TC-1195-19: console_sessions %q, want refreshed", o)
	}
	both := []string{"operator", "viewer"}
	if got := r.groupMappings(t, gid); !slices.Equal(got, both) {
		t.Errorf("TC-1195-19 (T323): G's mappings %v, want %v", got, both)
	}
	if status, body := me(t, open.c); status != http.StatusOK || !slices.Equal(sortedRoles(body), both) {
		t.Errorf("TC-1195-19 (T325): the open console after the raise: %d %v, want %v", status, body, both)
	}

	// TC-1195-20: the guard's facts, the people list and the groups read.
	f, err := r.ra.Facts(t.Context(), m)
	if err != nil || !slices.Equal(slices.Sorted(slices.Values(f.Roles)), both) {
		t.Errorf("TC-1195-20: the guard's facts %+v, %v", f, err)
	}
	rows, err := r.directory.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(rows, func(p accounts.PersonRow) bool { return p.ID == m })
	if i < 0 {
		t.Fatal("TC-1195-20: the member isn't in the people list")
	}
	row := rows[i]
	if row.OwnRole != "" || !slices.Equal(row.EffectiveRoles, both) || !slices.Equal(row.RoleFrom["operator"], []string{gname}) ||
		!slices.Equal(row.RoleFrom["viewer"], []string{gname}) || len(row.RoleFrom) != 2 || row.Waiting {
		t.Errorf("TC-1195-20: the member's row %+v", row)
	}
	groups, err := r.directory.Groups(t.Context())
	gi := slices.IndexFunc(groups, func(g accounts.Group) bool { return g.ID == gid })
	if err != nil || gi < 0 || !slices.Equal(groups[gi].Roles, both) {
		t.Errorf("TC-1195-20: Directory.Groups %+v, %v", groups, err)
	}

	// TC-1195-18 (T324): a new sign-in's ID token and /api/auth/me.
	r.mu.Lock()
	tokens := len(r.idTokens)
	r.mu.Unlock()
	g, asked := r.consoleSignIn(t, name, pw, "")
	r.mu.Lock()
	idTokens := slices.Clone(r.idTokens[tokens:])
	r.mu.Unlock()
	if asked || len(idTokens) != 1 {
		t.Fatalf("TC-1195-18: the new sign-in: asked %v, %d ID tokens", asked, len(idTokens))
	}
	claims := jwtClaims(t, idTokens[0])
	if got := slices.Sorted(slices.Values(stringList(claims["rasputin_roles"]))); !slices.Equal(got, both) {
		t.Errorf("TC-1195-18: the ID token's rasputin_roles %v, want %v", claims["rasputin_roles"], both)
	}
	// TC-1285-26: a role given by a group yields that role's operations.
	wantCaps := authz.For(authz.Subject{Sub: m, Roles: both}).Operations()
	if status, body := me(t, g.c); status != http.StatusOK || !slices.Equal(sortedRoles(body), both) ||
		!slices.Equal(opsOf(body["operations"]), wantCaps) {
		t.Errorf("TC-1195-18: /api/auth/me %d %v, want %v with %v", status, body, both, wantCaps)
	}

	// TC-1195-19: removing one of two roles drops only that one.
	succeeded(t, "set_group_role [viewer]", r.setGroupRoles(t, gid, "viewer"))
	if status, body := me(t, open.c); status != http.StatusOK || !slices.Equal(sortedRoles(body), []string{"viewer"}) {
		t.Errorf("TC-1195-19: the open console after the lowering: %d %v", status, body)
	}
	// Leaving the group drops it, the session still valid.
	succeeded(t, "set_groups leaving G", r.submitted(t, r.actor, accounts.KindSetGroups, `{"accountId":"`+m+`","groupIds":[]}`, ""))
	if status, body := me(t, open.c); status != http.StatusOK || len(sortedRoles(body)) != 0 || gated(t, open.c) == http.StatusUnauthorized {
		t.Errorf("TC-1195-19: the open console after leaving G: %d %v", status, body)
	}
	// Clearing the group's roles while a member drops them too.
	r.joinGroup(t, m, gid)
	succeeded(t, "set_group_role [viewer] again", r.setGroupRoles(t, gid, "viewer"))
	if _, body := me(t, open.c); !slices.Equal(sortedRoles(body), []string{"viewer"}) {
		t.Errorf("TC-1195-19: the open console after G is viewer again: %v", body)
	}
	succeeded(t, "set_group_role []", r.setGroupRoles(t, gid))
	if status, body := me(t, open.c); status != http.StatusOK || len(sortedRoles(body)) != 0 {
		t.Errorf("TC-1195-19: the open console after clearing G: %d %v", status, body)
	}
}

// tc1195Sink is TC-1195-21: the drain carries the group sink; it captures
// a group's role mapping and a membership as the admin events' shapes
// (T326), and a member removed from G at the Admin API, not by a Job, has
// their open console show no roles after the next pass.
func (r *accountsRig) tc1195Sink(t *testing.T) {
	const name = "tc1195-sink"
	m, pw := r.member1195(t, name)
	gid := r.group1195(t, "TC1195 Sink")
	r.joinGroup(t, m, gid)
	succeeded(t, "set_group_role [viewer]", r.setGroupRoles(t, gid, "viewer"))
	open, _ := r.consoleSignIn(t, name, pw, "")
	if _, body := me(t, open.c); !slices.Equal(sortedRoles(body), []string{"viewer"}) {
		t.Fatalf("TC-1195-21: the open console before: %v", body)
	}
	r.admin(t).must(http.StatusNoContent, http.MethodDelete, "/users/"+m+"/groups/"+gid, nil)
	r.settle(t)
	if status, body := me(t, open.c); status != http.StatusOK || len(sortedRoles(body)) != 0 {
		t.Errorf("TC-1195-21: the open console after the Admin API removal: %d %v", status, body)
	}
	cid, _ := r.consoleRole(t, "viewer")
	r.mu.Lock()
	evs := slices.Clone(r.adminEvents)
	r.mu.Unlock()
	var membership, mapping bool
	for _, e := range evs {
		membership = membership || e.ResourceType == "GROUP_MEMBERSHIP" && e.ResourcePath == "users/"+m+"/groups/"+gid
		mapping = mapping || e.ResourceType == "CLIENT_ROLE_MAPPING" && e.ResourcePath == "groups/"+gid+"/role-mappings/clients/"+cid
	}
	if !membership || !mapping {
		t.Errorf("TC-1195-21 (T326): the drain captured the membership %v and the group mapping %v", membership, mapping)
	}
}

// tc1195Integrity is TC-1195-22: with G=[viewer] recorded, an operator
// mapping posted on G at the Admin API is removed by the integrity check
// on the drain, viewer staying; the put-back alert rises, the member's
// open console shows [viewer] and stays valid, and the next pass clears
// the alert.
func (r *accountsRig) tc1195Integrity(t *testing.T) {
	const name = "tc1195-integrity"
	m, pw := r.member1195(t, name)
	gid := r.group1195(t, "TC1195 Integrity")
	r.joinGroup(t, m, gid)
	succeeded(t, "set_group_role [viewer]", r.setGroupRoles(t, gid, "viewer"))
	if rec, err := r.groupRoles.All(t.Context()); err != nil || !slices.Equal(rec[gid], []string{"viewer"}) {
		t.Fatalf("TC-1195-22: the record %v, %v", rec, err)
	}
	open, _ := r.consoleSignIn(t, name, pw, "")
	cid, rep := r.consoleRole(t, "operator")
	r.admin(t).must(http.StatusNoContent, http.MethodPost, "/groups/"+gid+"/role-mappings/clients/"+cid, []any{rep})
	r.settle(t)
	if got := r.groupMappings(t, gid); !slices.Equal(got, []string{"viewer"}) {
		t.Errorf("TC-1195-22: G's mappings after the check %v, want [viewer]", got)
	}
	a := r.integrity.Alerts(t.Context(), time.Now())
	if len(a) != 1 || a[0].ID != accounts.GroupRolesAlertID || r.integrity.ControlGate(t.Context()) != nil {
		t.Errorf("TC-1195-22: the put-back's alerts %+v, gate %v", a, r.integrity.ControlGate(t.Context()))
	}
	r.settle(t)
	if a := r.integrity.Alerts(t.Context(), time.Now()); len(a) != 0 {
		t.Errorf("TC-1195-22: the alert after the following pass: %+v", a)
	}
	if status, body := me(t, open.c); status != http.StatusOK || !slices.Equal(sortedRoles(body), []string{"viewer"}) {
		t.Errorf("TC-1195-22: the open console: %d %v", status, body)
	}
}
