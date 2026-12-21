package identitytest

// Roles on groups 1 (geekdojo/geekdojo-brain#1194) against the real
// identity service, on the accounts rig: TC-1194-28, the hand-rolled Admin
// API reads behind register rows T298 to T300, and TC-1194-29, the last
// administrator counted by effective role end to end.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

const sentenceLastAdmin1194 = "This would leave no administrator. Give someone else the administrator role first."

// undo is a t.Cleanup's Admin API call, as rasputin-admin with a fresh
// token. Go cancels t.Context() before cleanups run (F-1194-16), so the
// token and the call run in a context that outlives the test. A status
// other than want, or 404 when gone is true, is reported, not fatal, so
// the cleanups after it still run.
func (r *accountsRig) undo(t *testing.T, gone bool, want int, method, path string, body any) {
	t.Helper()
	api, _ := baselineAdminIn(t, r.env, context.WithoutCancel(t.Context()))
	status, _, out := api.do(method, path, body)
	if status != want && (!gone || status != http.StatusNotFound) {
		t.Errorf("cleanup: Admin API %s %s answered %d, want %d: %.300s", method, path, status, want, out)
	}
}

// consoleRole is the console client's internal id and role's
// representation.
func (r *accountsRig) consoleRole(t *testing.T, role string) (string, map[string]any) {
	t.Helper()
	api := r.admin(t)
	cid, _ := api.clientRep(baselineConsole)
	_, out := api.must(http.StatusOK, http.MethodGet, "/clients/"+cid+"/roles/"+role, nil)
	var rep map[string]any
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatal(err)
	}
	return cid, rep
}

// adminGroup creates a top-level group name given the console's admin role
// through the Admin API, removed at the end of the test, and returns its id.
func (r *accountsRig) adminGroup(t *testing.T, name string) string {
	t.Helper()
	api := r.admin(t)
	loc, _ := api.must(http.StatusCreated, http.MethodPost, "/groups", map[string]any{"name": name})
	gid := loc[strings.LastIndex(loc, "/")+1:]
	// TC-1194-28 deletes its group itself: gone is done.
	t.Cleanup(func() { r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/groups/"+gid, nil) })
	cid, rep := r.consoleRole(t, "admin")
	// The record first, as a set_group_role Job would leave it, so the
	// drain's group-role integrity check (geekdojo/geekdojo-brain#1195)
	// keeps the mapping posted next.
	if err := r.groupRoles.Set(t.Context(), gid, []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	api.must(http.StatusNoContent, http.MethodPost, "/groups/"+gid+"/role-mappings/clients/"+cid, []any{rep})
	return gid
}

// joinGroup puts the account in the group through the Admin API.
func (r *accountsRig) joinGroup(t *testing.T, id, gid string) {
	t.Helper()
	r.admin(t).must(http.StatusNoContent, http.MethodPut, "/users/"+id+"/groups/"+gid, nil)
	r.settle(t)
}

// tempUser is a household account removed at the end of the test.
func (r *accountsRig) tempUser(t *testing.T, name string) string {
	t.Helper()
	id, _ := r.household(t, name)
	t.Cleanup(func() { r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/users/"+id, nil) })
	return id
}

// setEnabled sets the account's enabled state through the Admin API.
func (r *accountsRig) setEnabled(t *testing.T, id string, on bool) {
	t.Helper()
	api := r.admin(t)
	_, out := api.must(http.StatusOK, http.MethodGet, "/users/"+id, nil)
	var rep map[string]any
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatal(err)
	}
	rep["enabled"] = on
	api.must(http.StatusNoContent, http.MethodPut, "/users/"+id, rep)
	r.settle(t)
}

// tc1194Reads is TC-1194-28: EnabledAdmins counts a group's enabled member
// once, also when it holds admin directly, and leaves a disabled member
// out (T299, T300); RoleSources reports the own and group roles apart;
// GroupRoles on a deleted group is ErrNoGroup (T298); a set_groups naming
// it fails with the unknown-group sentence and changes no membership.
func (r *accountsRig) tc1194Reads(t *testing.T) {
	gid := r.adminGroup(t, "TC1194 Admins")
	m := r.tempUser(t, "tc1194-member")
	d := r.tempUser(t, "tc1194-disabled")
	r.joinGroup(t, m, gid)
	r.joinGroup(t, d, gid)
	r.setEnabled(t, d, false)
	count := func(want int) {
		t.Helper()
		admins, err := r.users.EnabledAdmins(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range admins {
			if a == m {
				n++
			}
		}
		if n != want || slices.Contains(admins, d) {
			t.Errorf("EnabledAdmins %v: the member %d times (want %d), the disabled member in it %v", admins, n, want, slices.Contains(admins, d))
		}
	}
	count(1)
	r.grantRole(t, m, "viewer")
	src, err := r.ra.RoleSources(t.Context(), m)
	if err != nil || !slices.Equal(src.Own, []string{"viewer"}) || len(src.Groups) != 1 || src.Groups[0].ID != gid ||
		!slices.Equal(src.Groups[0].Roles, []string{"admin"}) {
		t.Errorf("RoleSources %+v, %v; want own [viewer] and the group's [admin]", src, err)
	}
	r.grantRole(t, m, "admin")
	count(1)

	other := r.tempUser(t, "tc1194-other")
	r.admin(t).must(http.StatusNoContent, http.MethodDelete, "/groups/"+gid, nil)
	if _, err := r.users.GroupRoles(t.Context(), gid); !errors.Is(err, authz.ErrNoGroup) {
		t.Errorf("GroupRoles of a deleted group: %v, want ErrNoGroup", err)
	}
	// Submitted as the job runs it: at the request a group that is gone is
	// an unreadable fact, which asks for a fresh sign-in (F-1194-08).
	j, err := r.runner.SubmitFor(t.Context(), r.actor.Submitter(), accounts.KindSetGroups,
		accounts.GroupsSpec{AccountID: other, GroupIDs: []string{gid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := r.job(t, j.ID)
	ids, err := r.users.GroupIDs(t.Context(), other)
	if got.Status != jobs.StatusFailed || got.Error != "One of the chosen groups doesn't exist, so nothing was changed." || err != nil || len(ids) != 0 {
		t.Errorf("set_groups naming a deleted group: %s %q, the account in %v (%v)", got.Status, got.Error, ids, err)
	}
}

// tc1194LastAdmin is TC-1194-29: the actor, the only administrator, can't
// drop their own admin role; with another account an administrator through
// a group, they can. Every other administrator is stripped for the case and
// given the role back after it.
func (r *accountsRig) tc1194LastAdmin(t *testing.T) {
	admins, err := r.users.EnabledAdmins(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	api := r.admin(t)
	cid, rep := r.consoleRole(t, "admin")
	restore := func(id string) {
		r.undo(t, false, http.StatusNoContent, http.MethodPost, "/users/"+id+"/role-mappings/clients/"+cid, []any{rep})
	}
	t.Cleanup(func() { restore(r.actor.Sub) })
	for _, a := range admins {
		if a == r.actor.Sub {
			continue
		}
		api.must(http.StatusNoContent, http.MethodDelete, "/users/"+a+"/role-mappings/clients/"+cid, []any{rep})
		t.Cleanup(func() { restore(a) })
	}
	r.settle(t)
	own := `{"accountId":"` + r.actor.Sub + `","role":""}`
	ans, _, err := r.ask(t, r.actor, accounts.KindSetRoles, own, "")
	if err != nil || ans.Fresh != nil || ans.Job == nil {
		t.Fatalf("one's own set_roles: %+v, %v, want a job with no fresh sign-in", ans, err)
	}
	if j := r.job(t, ans.Job.ID); j.Status != jobs.StatusFailed || j.Error != sentenceLastAdmin1194 {
		t.Errorf("the last administrator's own set_roles: %s %q, want %q", j.Status, j.Error, sentenceLastAdmin1194)
	}
	if roles, err := r.users.ConsoleRoles(t.Context(), r.actor.Sub); err != nil || !slices.Contains(roles, "admin") {
		t.Errorf("the actor's roles after the refusal: %v, %v", roles, err)
	}

	y := r.tempUser(t, "tc1194-y")
	r.joinGroup(t, y, r.adminGroup(t, "TC1194 Second"))
	j := r.submitted(t, r.actor, accounts.KindSetRoles, own, "")
	succeeded(t, "own set_roles with another administrator", j)
	_, out := api.must(http.StatusOK, http.MethodGet, "/users/"+r.actor.Sub+"/role-mappings/clients/"+cid, nil)
	var direct []map[string]any
	if err := json.Unmarshal(out, &direct); err != nil || len(direct) != 0 {
		t.Errorf("the actor's direct roles after lowering: %s (%v), want none", out, err)
	}
}
