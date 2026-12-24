package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// role1288 is TC-1288-21's custom role, which carries only
// accounts.confirm_email.
const role1288 = "r-0000000012a8"

// tableAdmin is an in-memory Admin API with the console client's built-in
// roles and role1288, the accounts in users, and one group g1 carrying
// role1288 with no member. It records which accounts a PUT confirmed the
// email of. Any other call is an error naming its path.
type tableAdmin struct {
	mu        sync.Mutex
	users     map[string]map[string]any
	roles     map[string][]string
	confirmed []string
}

func newTableAdmin() *tableAdmin {
	a := &tableAdmin{users: map[string]map[string]any{}, roles: map[string][]string{}}
	for _, u := range []struct {
		id    string
		roles []string
	}{{"adm", []string{"admin"}}, {"holder", []string{role1288}}, {"p1", nil}, {"p2", nil}} {
		a.users[u.id] = map[string]any{"id": u.id, "username": u.id, "email": u.id + "@example.invalid", "enabled": true,
			"attributes": map[string]any{}}
		a.roles[u.id] = u.roles
	}
	return a
}

func names(rs []string) []map[string]string {
	out := []map[string]string{}
	for _, r := range rs {
		out = append(out, map[string]string{"name": r})
	}
	return out
}

func (a *tableAdmin) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rel, ok := strings.CutPrefix(path, "/admin/realms/"+identityRealm)
	if !ok {
		return idclient.Response{}, errors.New("not the realm: " + path)
	}
	u, _ := url.Parse(rel)
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	mapping := len(parts) >= 5 && parts[0] == "users" && parts[2] == "role-mappings" && parts[4] == "console-uuid"
	var v any
	switch {
	case method == http.MethodGet && rel == "/clients?clientId="+flows.ConsoleClient:
		v = []map[string]string{{"id": "console-uuid"}}
	case method == http.MethodGet && u.Path == "/clients/console-uuid/roles":
		v = names(append(authz.RoleNames(), role1288))
	case method == http.MethodGet && len(parts) == 4 && parts[0] == "clients" && parts[2] == "roles":
		v = map[string]string{"id": "role-" + parts[3], "name": parts[3]}
	case method == http.MethodGet && len(parts) == 5 && parts[0] == "clients" && parts[4] == "users":
		holders := []map[string]any{}
		for id, rs := range a.roles {
			if slices.Contains(rs, parts[3]) {
				holders = append(holders, map[string]any{"id": id})
			}
		}
		v = holders
	case method == http.MethodGet && u.Path == "/users":
		list := []map[string]any{}
		for _, rep := range a.users {
			list = append(list, rep)
		}
		v = list
	case method == http.MethodGet && u.Path == "/groups":
		v = []map[string]string{{"id": "g1", "name": "Helpers group"}}
	case method == http.MethodGet && u.Path == "/groups/g1/role-mappings/clients/console-uuid":
		v = names([]string{role1288})
	case method == http.MethodGet && parts[0] == "events":
		v = []any{}
	case method == http.MethodGet && parts[0] == "attack-detection":
		v = map[string]any{"disabled": false}
	case parts[0] != "users" || len(parts) < 2 || a.users[parts[1]] == nil:
		return idclient.Response{}, errors.New("tableAdmin: unknown call " + method + " " + rel)
	case method == http.MethodGet && len(parts) == 2:
		v = a.users[parts[1]]
	case method == http.MethodPut && len(parts) == 2:
		var rep map[string]any
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &rep)
		rep["id"] = parts[1]
		if attrs, _ := rep["attributes"].(map[string]any); attrs[flows.AttrConfirmedEmail] != nil {
			a.confirmed = append(a.confirmed, parts[1])
		}
		a.users[parts[1]] = rep
		return idclient.Response{Status: http.StatusNoContent}, nil
	case method == http.MethodGet && mapping:
		v = names(a.roles[parts[1]])
	case method == http.MethodPost && mapping:
		var reps []map[string]any
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &reps)
		for _, r := range reps {
			a.roles[parts[1]] = append(a.roles[parts[1]], r["name"].(string))
		}
		return idclient.Response{Status: http.StatusNoContent}, nil
	case method == http.MethodGet && len(parts) == 3 && (parts[2] == "groups" || parts[2] == "credentials"):
		v = []any{}
	default:
		return idclient.Response{}, errors.New("tableAdmin: unknown call " + method + " " + rel)
	}
	b, _ := json.Marshal(v)
	return idclient.Response{Status: http.StatusOK}, json.Unmarshal(b, out)
}

func (a *tableAdmin) didConfirm(sub string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Contains(a.confirmed, sub)
}

func holdsOp(ops []authz.OperationRef, name string) bool {
	return slices.ContainsFunc(ops, func(o authz.OperationRef) bool { return o.Name == name })
}

// TC-1288-21 (F-1288-01): the composition root gives the role table to the
// Directory, the GroupsView, the Changes and the Granter. With a table
// holding role1288, which carries accounts.confirm_email, the people row of
// its holder and the row of the group carrying it list that operation, and
// set_roles and the designated-role grant of {role1288} confirm the email.
// Each of the four reads as the built-in roles only without the table, so a
// wiring that leaves any of them out fails here.
func TestWireAccounts_TC1288_21_RoleTableWired(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	table := authz.NewRoleTable([]authz.RoleDef{{ID: role1288, Name: "Helpers",
		Ops: []authz.Operation{authz.OperationNamed(accounts.KindConfirmEmail)}}})
	roles, ok := d.roles.(*authz.Roles)
	if !ok {
		t.Fatalf("the fixture's role table is %T", d.roles)
	}
	if err := roles.Replace(table); err != nil {
		t.Fatal(err)
	}
	adm := newTableAdmin()
	d.admin = adm
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	// The Directory.
	rows, err := w.directory.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(rows, func(r accounts.PersonRow) bool { return r.ID == "holder" })
	if i < 0 || !holdsOp(rows[i].Operations, accounts.KindConfirmEmail) || !slices.Equal(rows[i].OwnRoles, []string{role1288}) {
		t.Errorf("TC-1288-21 Directory: the holder's row %+v does not read the table", rows)
	}

	// The GroupsView.
	page, err := w.groups.Page(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Groups) != 1 || !holdsOp(page.Groups[0].Operations, accounts.KindConfirmEmail) {
		t.Errorf("TC-1288-21 GroupsView: %+v does not read the table", page.Groups)
	}

	// The Changes: set_roles of {role1288}, a raise, at a fresh sign-in.
	var setRoles jobs.Workflow
	for _, wf := range w.changes.Workflows() {
		if wf.Kind == accounts.KindSetRoles {
			setRoles = wf
		}
	}
	if len(setRoles.Steps) == 0 {
		t.Fatal("TC-1288-21: no set_roles workflow")
	}
	w.fresh.Mark("job-set-roles")
	if _, err := setRoles.Steps[0].Do(&jobs.StepCtx{Ctx: ctx, JobID: "job-set-roles", CreatedBy: "adm",
		Spec: json.RawMessage(`{"accountId":"p1","roles":["` + role1288 + `"]}`)}); err != nil {
		t.Fatalf("TC-1288-21 set_roles: %v", err)
	}
	if !adm.didConfirm("p1") {
		t.Error("TC-1288-21 Changes: set_roles of the custom role did not confirm the email")
	}

	// The Granter: the designated-role grant of {role1288}.
	if err := w.designations.ChooseRoles(ctx, "p2", []string{role1288}); err != nil {
		t.Fatal(err)
	}
	grant := w.granter.Workflow()
	sc := &jobs.StepCtx{Ctx: ctx, JobID: "job-grant", Spec: json.RawMessage(`{"accountId":"p2"}`)}
	check, err := grant.Steps[0].Do(sc)
	if err != nil {
		t.Fatalf("TC-1288-21 grant check: %v", err)
	}
	sc.PriorResults = map[string]json.RawMessage{grant.Steps[0].Name: check}
	if _, err := grant.Steps[1].Do(sc); err != nil {
		t.Fatalf("TC-1288-21 grant: %v", err)
	}
	if !adm.didConfirm("p2") {
		t.Errorf("TC-1288-21 Granter: the grant of the custom role did not confirm the email (check %s)", check)
	}
}
