package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// geekdojo/geekdojo-brain#1289 against the pinned Keycloak: the custom
// roles' Jobs, guards and audit events.
//
// This rig's console resolves a session's operations through the built-in
// roles only (TC-1290-31 alone points it at the rig's table), and it serves
// no /api/roles. So a session's operations are
// read as the api reads them: the roles its real token carried, which
// /api/auth/me answers, through the role table the Jobs swap; and the
// roles as /api/roles serves them, the table's Roles().

// roleIDOf is a role Job's role id, from its change step's result.
func (r *accountsRig) roleIDOf(t *testing.T, j *jobs.Job) string {
	t.Helper()
	steps, err := r.ledger.ListSteps(t.Context(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if s.Name == accounts.StepChange {
			var o struct {
				RoleID string `json:"roleId"`
			}
			_ = json.Unmarshal(s.Result, &o)
			return o.RoleID
		}
	}
	t.Fatalf("job %s has no change step", j.ID)
	return ""
}

// defineRole1289 defines a role as the actor and returns its id and the
// job's; the role and its console client role are removed at the end of
// the test if a case has not deleted them.
func (r *accountsRig) defineRole1289(t *testing.T, spec map[string]any) (string, string) {
	t.Helper()
	b, _ := json.Marshal(spec)
	j := r.submitted(t, r.actor, accounts.KindDefineRole, string(b), "")
	succeeded(t, "define_role", j)
	id := r.roleIDOf(t, j)
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		if _, err := r.roleDB(t).ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id); err != nil {
			t.Errorf("cleanup: delete role %s: %v", id, err)
		}
		r.reloadRoles(t)
		api, _ := baselineAdminIn(t, r.env, ctx)
		cid, _ := api.clientRep(baselineConsole)
		r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/clients/"+cid+"/roles/"+url.PathEscape(id), nil)
	})
	return id, j.ID
}

// rolesSpec1289 is an edit's spec.
func rolesSpec1289(id, name string, ops ...string) string {
	nos := []int{}
	for _, o := range ops {
		nos = append(nos, int(authz.OperationNamed(o)))
	}
	b, _ := json.Marshal(map[string]any{"roleId": id, "name": name, "description": "", "operations": nos})
	return string(b)
}

// named gives the account display name.
func (r *accountsRig) named(t *testing.T, id, display string) {
	t.Helper()
	_, rep := r.userRep(t, id)
	rep["firstName"] = display
	r.admin(t).must(http.StatusNoContent, http.MethodPut, "/users/"+id, rep)
}

// meHolds reports whether the console session's real token, as
// /api/auth/me answers it, gives op through the current role table.
func (r *accountsRig) meHolds(t *testing.T, c *http.Client, op string) bool {
	t.Helper()
	status, m := me(t, c)
	if status != http.StatusOK {
		t.Fatalf("/api/auth/me = %d", status)
	}
	var roles []string
	for _, x := range m["roles"].([]any) {
		roles = append(roles, x.(string))
	}
	// authz.For gives a subject with no account id nothing, so the
	// session's own sub goes in, as the api's Principal.Capabilities does.
	sub, _ := m["sub"].(string)
	if sub == "" {
		t.Fatalf("/api/auth/me names no sub: %v", m)
	}
	return authz.For(authz.Subject{Sub: sub, Roles: roles, Table: r.roleTable.Current()}).HasOp(authz.OperationNamed(op))
}

// refusal1289 is a request's role refusal.
func refusal1289(err error) (string, string) {
	var dr *accounts.DefinitionRefused
	if errors.As(err, &dr) {
		return dr.Code, dr.Sentence
	}
	return "", ""
}

// tc1289 is TC-1289-33 to TC-1289-38, in order: each case builds on the
// roles and holders the one before left.
func (r *accountsRig) tc1289(t *testing.T) {
	var jobIDs []string
	ran := func(j *jobs.Job) *jobs.Job { jobIDs = append(jobIDs, j.ID); return j }

	// TC-1289-33: a role defined and Operator duplicated are console client
	// roles, listed and custom; the copy holds Operator's operations.
	rID, j1 := r.defineRole1289(t, map[string]any{"name": "TC1289 Helpers", "operations": []any{opNo("jobs.read")}})
	copyID, j2 := r.defineRole1289(t, map[string]any{"name": "TC1289 Operator copy", "source": "operator"})
	jobIDs = append(jobIDs, j1, j2)
	for _, id := range []string{rID, copyID} {
		if !slices.Contains(r.clientRoles(t), id) {
			t.Errorf("TC-1289-33: %s is not a client role", id)
		}
	}
	views := r.roleTable.Current().Roles()
	view := func(id string) (authz.RoleView, bool) {
		i := slices.IndexFunc(views, func(v authz.RoleView) bool { return v.ID == id })
		if i < 0 {
			return authz.RoleView{}, false
		}
		return views[i], true
	}
	cv, ok := view(copyID)
	ov, _ := view("operator")
	if _, rok := view(rID); !ok || !rok || cv.BuiltIn || !slices.Equal(cv.Operations, ov.Operations) {
		t.Errorf("TC-1289-33: the roles %+v", views)
	}

	// TC-1289-34: R held directly by P and through a group by Q; adding
	// node.reboot asks for a fresh sign-in, and after it both open
	// consoles hold node.reboot with no new sign-in.
	p, ppw := r.member1195(t, "tc1289-p")
	q, qpw := r.member1195(t, "tc1289-q")
	r.named(t, p, "Pat Holder")
	r.named(t, q, "Quinn Member")
	r.mapRole(t, p, rID)
	gid := r.group1195(t, "TC1289 Holders")
	succeeded(t, "set_group_role R", r.setGroupRoles(t, gid, rID))
	r.joinGroup(t, q, gid)
	pc, _ := r.consoleSignIn(t, "tc1289-p", ppw, "")
	qc, _ := r.consoleSignIn(t, "tc1289-q", qpw, "")
	if r.meHolds(t, pc.c, "node.reboot") || r.meHolds(t, qc.c, "node.reboot") {
		t.Fatal("TC-1289-34: node.reboot held before the edit")
	}
	_, pending, err := r.ask(t, r.actor, accounts.KindEditRole, rolesSpec1289(rID, "TC1289 Helpers", "jobs.read", "node.reboot"), "")
	if err != nil || pending == nil {
		t.Fatalf("TC-1289-34: the raising edit did not ask for a fresh sign-in: %v", err)
	}
	edit := ran(r.freshSignIn(t, r.cookie, pending, accounts.KindEditRole, r.actor.Name, r.actorPw, r.actorOTP))
	succeeded(t, "TC-1289-34 edit_role", edit)
	if !r.meHolds(t, pc.c, "node.reboot") || !r.meHolds(t, qc.c, "node.reboot") {
		t.Error("TC-1289-34: an open console lacks node.reboot after the edit")
	}

	// TC-1289-35: built-in roles are refused; a held role's delete names
	// its holders; an unknown operation is refused; nothing changes.
	w, _ := r.member1195(t, "tc1289-w")
	r.named(t, w, "Wren Waiting")
	if err := r.designations.ChooseRoles(t.Context(), w, []string{rID}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.designations.Clear(context.WithoutCancel(t.Context()), w) })
	clientBefore, storeBefore := r.clientRoles(t), r.storedRoles(t)
	for kind, spec := range map[string]string{
		accounts.KindEditRole:   rolesSpec1289("operator", "Operator"),
		accounts.KindDeleteRole: `{"roleId":"viewer"}`,
	} {
		if _, _, err := r.ask(t, r.actor, kind, spec, ""); func() string { c, _ := refusal1289(err); return c }() != authz.CodeBuiltinRole {
			t.Errorf("TC-1289-35: %s on a built-in role: %v", kind, err)
		}
	}
	_, _, err = r.ask(t, r.actor, accounts.KindDeleteRole, `{"roleId":"`+rID+`"}`, "")
	code, sentence := refusal1289(err)
	if code != authz.CodeRoleHeld {
		t.Errorf("TC-1289-35: a held role's delete: %v", err)
	}
	// Q holds R through the group, which is named in Q's place.
	for _, name := range []string{"Pat Holder", "Wren Waiting", "the TC1289 Holders group", ", or are waiting to be given it"} {
		if !strings.Contains(sentence, name) {
			t.Errorf("TC-1289-35: %q lacks %q", sentence, name)
		}
	}
	if _, _, err := r.ask(t, r.actor, accounts.KindDefineRole, `{"name":"TC1289 Bad","operations":[4000]}`, ""); func() string {
		c, _ := refusal1289(err)
		return c
	}() != authz.CodeUnknownOperation {
		t.Errorf("TC-1289-35: operation 4000: %v", err)
	}
	if !slices.Equal(r.clientRoles(t), clientBefore) || r.storedRoles(t) != storeBefore {
		t.Error("TC-1289-35: a refusal changed Keycloak or the role store")
	}

	// TC-1289-36: E, holding a custom role that carries edit_role, can't add
	// to it an operation E lacks, and can remove one, which E's console
	// loses at its next request.
	eRole, j3 := r.defineRole1289(t, map[string]any{"name": "TC1289 Editors",
		"operations": []any{opNo("accounts.edit_role"), opNo("accounts.read"), opNo("nodes.read")}})
	jobIDs = append(jobIDs, j3)
	e, epw := r.member1195(t, "tc1289-e")
	r.mapRole(t, e, eRole)
	ec, _ := r.consoleSignIn(t, "tc1289-e", epw, "")
	by := authz.Person(authz.Subject{Sub: e, Roles: []string{eRole}, Table: r.roleTable.Current()})
	submit := func(spec string) *jobs.Job {
		t.Helper()
		var s any
		_ = json.Unmarshal([]byte(spec), &s)
		j, err := r.runner.SubmitFor(t.Context(), by, accounts.KindEditRole, s, nil)
		if err != nil {
			t.Fatalf("TC-1289-36: submit: %v", err)
		}
		return ran(r.job(t, j.ID))
	}
	if j := submit(rolesSpec1289(eRole, "TC1289 Editors", "accounts.edit_role", "accounts.read", "nodes.read", "accounts.disable")); j.Status != jobs.StatusFailed ||
		j.Error != "You can't give yourself access. Ask another administrator." {
		t.Errorf("TC-1289-36: an own gain: %s %q", j.Status, j.Error)
	}
	if !r.meHolds(t, ec.c, "nodes.read") {
		t.Fatal("TC-1289-36: E lacks nodes.read before the removal")
	}
	succeeded(t, "TC-1289-36 a removal", submit(rolesSpec1289(eRole, "TC1289 Editors", "accounts.edit_role", "accounts.read")))
	if r.meHolds(t, ec.c, "nodes.read") {
		t.Error("TC-1289-36: E still holds nodes.read after the removal")
	}

	// TC-1289-37: with every holder removed, R's delete succeeds and the
	// client role is gone.
	cid, rep := r.consoleRole(t, rID)
	r.admin(t).must(http.StatusNoContent, http.MethodDelete, "/users/"+p+"/role-mappings/clients/"+cid, []any{rep})
	succeeded(t, "set_group_role none", r.setGroupRoles(t, gid))
	if err := r.designations.Clear(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	r.settle(t)
	del := ran(r.submitted(t, r.actor, accounts.KindDeleteRole, `{"roleId":"`+rID+`"}`, ""))
	succeeded(t, "TC-1289-37 delete_role", del)
	if slices.Contains(r.clientRoles(t), rID) || r.roleTable.Current().Has(rID) {
		t.Error("TC-1289-37: R is still a client role or in the table")
	}
	if status, _, _ := r.admin(t).do(http.MethodGet, "/clients/"+cid+"/roles/"+url.PathEscape(rID), nil); status != http.StatusNotFound {
		t.Errorf("TC-1289-37: the client role answers %d, want 404", status)
	}

	// TC-1289-38: the records these Jobs' events make carry role ids,
	// account ids and operations, and no fixture's name.
	var defs, effs int
	for _, id := range jobIDs {
		evs, err := r.ledger.ListEvents(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			typ := proto.JobEventType(ev.Type)
			if !audit.KnownEvent(typ) {
				continue
			}
			rec, err := audit.FromJobEvent(id, ev.ID, typ, r.actor.Sub, ev.Data)
			if err != nil {
				t.Fatalf("TC-1289-38: %s: %v", ev.Type, err)
			}
			switch rec.Class {
			case audit.ClassRoleDefinition:
				defs++
			case audit.ClassRoleEffective:
				effs++
			}
			b, _ := json.Marshal(rec.Detail)
			for _, name := range []string{"tc1289-", "Pat Holder", "Quinn Member", "Wren Waiting", "TC1289 "} {
				if strings.Contains(string(b), name) || strings.Contains(rec.TargetID, name) {
					t.Errorf("TC-1289-38: a %s record names %q: %s", rec.Class, name, b)
				}
			}
		}
	}
	if defs < 5 || effs < 2 {
		t.Errorf("TC-1289-38: %d role-definition and %d role-effective records", defs, effs)
	}

	t.Run("TC-1290-31 custom role names reach me", r.tc1290Names)
}

// tc1290Names is TC-1290-31 (geekdojo/geekdojo-brain#1290): with the
// console reading the rig's role table, a person given a custom role
// directly, signed in through the real token, sees its name on
// /api/auth/me's roleNames and no role key; after edit_role renames it, a
// new me read shows the new name under the same id.
func (r *accountsRig) tc1290Names(t *testing.T) {
	r.meRoles.p.Store(r.roleTable)
	t.Cleanup(func() { r.meRoles.p.Store(nil) })
	names := func(c *http.Client) (map[string]string, map[string]any) {
		t.Helper()
		status, m := me(t, c)
		if status != http.StatusOK {
			t.Fatalf("TC-1290-31: /api/auth/me = %d", status)
		}
		out := map[string]string{}
		list, ok := m["roleNames"].([]any)
		if !ok {
			t.Fatalf("TC-1290-31: roleNames is %T: %v", m["roleNames"], m)
		}
		for _, x := range list {
			e, _ := x.(map[string]any)
			id, _ := e["id"].(string)
			name, _ := e["name"].(string)
			out[id] = name
		}
		return out, m
	}
	id, _ := r.defineRole1289(t, map[string]any{"name": "Helpers", "operations": []any{opNo("jobs.read")}})
	h, hpw := r.member1195(t, "tc1290-h")
	r.mapRole(t, h, id)
	hc, _ := r.consoleSignIn(t, "tc1290-h", hpw, "")
	got, m := names(hc.c)
	if got[id] != "Helpers" {
		t.Errorf("TC-1290-31: roleNames %v, want %s named Helpers", got, id)
	}
	if _, ok := m["role"]; ok {
		t.Errorf("TC-1290-31: me still has a role key: %v", m)
	}
	succeeded(t, "TC-1290-31 edit_role rename", r.submitted(t, r.actor, accounts.KindEditRole, rolesSpec1289(id, "Helpers 2", "jobs.read"), ""))
	if got, _ := names(hc.c); got[id] != "Helpers 2" {
		t.Errorf("TC-1290-31: after the rename roleNames %v, want %s named Helpers 2", got, id)
	}
}

// storedRoles is the role store's rows, as one string to compare.
func (r *accountsRig) storedRoles(t *testing.T) string {
	t.Helper()
	defs, err := r.designations.RoleRecords().All(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(defs)
	return string(b)
}
