package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// groupsAdmin is an Admin API holding one group, "Family" (g1), with no
// role, no member and no account, and an empty user profile; every other
// call is refused.
type groupsAdmin struct{}

func (groupsAdmin) Admin(_ context.Context, method, path string, _, out any) (idclient.Response, error) {
	rel := strings.TrimPrefix(path, "/admin/realms/"+identityRealm)
	var v any
	switch {
	case method != http.MethodGet:
		return idclient.Response{}, idclient.ErrDisabled
	case strings.HasPrefix(rel, "/groups?"):
		v = []map[string]string{{"id": "g1", "name": "Family"}}
	case strings.HasPrefix(rel, "/users?"):
		v = []any{}
	case rel == "/users/profile":
		v = map[string]any{"attributes": []any{}}
	default:
		return idclient.Response{}, idclient.ErrDisabled
	}
	b, _ := json.Marshal(v)
	return idclient.Response{Status: http.StatusOK}, json.Unmarshal(b, out)
}

// roleGroupsAdmin is groupsAdmin whose g1 ("Family") carries the console
// role operator: it also answers the console client lookup and g1's console
// role mapping (geekdojo/geekdojo-brain#1197, TC-1197-29).
type roleGroupsAdmin struct{ groupsAdmin }

func (a roleGroupsAdmin) Admin(ctx context.Context, method, path string, body, out any) (idclient.Response, error) {
	rel := strings.TrimPrefix(path, "/admin/realms/"+identityRealm)
	var v any
	switch {
	case method == http.MethodGet && rel == "/clients?clientId="+flows.ConsoleClient:
		v = []map[string]string{{"id": "console-uuid"}}
	case method == http.MethodGet && rel == "/groups/g1/role-mappings/clients/console-uuid":
		v = []map[string]string{{"name": "operator"}}
	default:
		return a.groupsAdmin.Admin(ctx, method, path, body, out)
	}
	b, _ := json.Marshal(v)
	return idclient.Response{Status: http.StatusOK}, json.Unmarshal(b, out)
}

// TC-1196-03: production wiring lists exactly Rasputin's console, as
// role-shaped, when no catalog app declares a shape (TC-1205-20 adds them); choosing it is refused at request time and in the step with
// the shared takes-role sentence naming Rasputin, and nothing is submitted;
// an outside id or a plumbing client is group_app_unknown; an empty list
// for a group with no privileged role is accepted and runs to changed.
func TestWireAccounts_TC1196_03_GroupApps(t *testing.T) {
	apps, err := groupAppSource(fakeShapedApps{}, nil).GroupApps(t.Context())
	if err != nil || !reflect.DeepEqual(apps, []accounts.GroupApp{{ClientID: flows.ConsoleClient, Name: "Rasputin", Shape: accounts.ShapeRole}}) {
		t.Fatalf("TC-1196-03: the wired source lists %+v, %v", apps, err)
	}
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	d.admin = groupsAdmin{}
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	admin := auth.Principal{Sub: "sub-a", Roles: []string{"admin"}}.Submitter()
	ask := func(clients string) error {
		_, err := w.requests.Request(t.Context(), admin, "sid", accounts.RequestInput{Kind: accounts.KindSetGroupApps,
			Spec: []byte(`{"groupId":"g1","clients":` + clients + `}`)})
		return err
	}
	const rasputin = "Rasputin gets access from a role, not from group names, so it can't be chosen for a group. Nothing was changed."
	var dr *accounts.DefinitionRefused
	if err := ask(`["rasputin-console"]`); !errors.As(err, &dr) || dr.Code != "group_app_takes_role" || dr.Sentence != rasputin {
		t.Errorf("TC-1196-03 the console: %v", err)
	}
	for _, c := range []string{`["ext-1"]`, `["rasputin-mesh"]`} {
		if err := ask(c); !errors.As(err, &dr) || dr.Code != "group_app_unknown" {
			t.Errorf("TC-1196-03 %s: %v", c, err)
		}
	}
	// Accepted: the request reaches the runner, which refuses every
	// submission in this fixture.
	if err := ask(`[]`); err == nil || err.Error() != "not here" {
		t.Errorf("TC-1196-03 []: %v, want the runner's refusal", err)
	}
	var wf jobs.Workflow
	for _, x := range w.definitions {
		if x.Kind == accounts.KindSetGroupApps {
			wf = x
		}
	}
	if len(wf.Steps) != 2 {
		t.Fatalf("TC-1196-03: set_group_apps' steps %+v", wf.Steps)
	}
	step := func(clients string) (json.RawMessage, error) {
		return wf.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j", Spec: []byte(`{"groupId":"g1","clients":` + clients + `}`), CreatedBy: "sub-a"})
	}
	if _, err := step(`["rasputin-console"]`); err == nil || err.Error() != rasputin {
		t.Errorf("TC-1196-03 the console in the step: %v", err)
	}
	out, err := step(`[]`)
	if err != nil || string(out) != `{"clients":[],"outcome":"changed"}` {
		t.Errorf("TC-1196-03 [] in the step: %s, %v", out, err)
	}
	if out, err := wf.Steps[1].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j"}); err != nil || !strings.Contains(string(out), `"accounts":0`) {
		t.Errorf("TC-1196-03 the group_apps step: %s, %v", out, err)
	}
}
