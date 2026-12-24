package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// fakeShapedApps is a catalog lister: its apps, or its error.
type fakeShapedApps struct {
	apps []apps.ShapedApp
	err  error
}

func (f fakeShapedApps) ShapedApps(context.Context) ([]apps.ShapedApp, error) { return f.apps, f.err }

// mealieImmich is TC-1205-19's lister: a groups app and a role app.
var mealieImmich = fakeShapedApps{apps: []apps.ShapedApp{
	{ClientID: "app-A", Name: "Mealie", Shape: "groups"},
	{ClientID: "app-B", Name: "Immich", Shape: "role"},
}}

// TC-1205-19: the adapter maps both shapes, keeping ids and names; an
// unknown shape and a lister error each fail the read with no apps.
func TestCatalogGroupApps_TC1205_19(t *testing.T) {
	got, err := catalogGroupApps{tiles: mealieImmich}.GroupApps(t.Context())
	want := []accounts.GroupApp{{ClientID: "app-A", Name: "Mealie", Shape: accounts.ShapeGroups},
		{ClientID: "app-B", Name: "Immich", Shape: accounts.ShapeRole}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("TC-1205-19: %+v, %v; want %+v", got, err, want)
	}
	both := fakeShapedApps{apps: []apps.ShapedApp{{ClientID: "app-A", Name: "Mealie", Shape: "both"}}}
	if got, err := (catalogGroupApps{tiles: both}).GroupApps(t.Context()); err == nil || got != nil {
		t.Errorf("TC-1205-19: shape both: %+v, %v; want an error and no apps", got, err)
	}
	boom := errors.New("database is locked")
	if got, err := (catalogGroupApps{tiles: fakeShapedApps{err: boom}}).GroupApps(t.Context()); !errors.Is(err, boom) || got != nil {
		t.Errorf("TC-1205-19: a lister error: %+v, %v; want it passed through", got, err)
	}
}

// TC-1205-20: the wired source lists the console, then the catalog apps by
// shape; the groups app can be chosen and the role app is refused with the
// takes-role sentence naming it.
func TestWireAccounts_TC1205_20_CatalogApps(t *testing.T) {
	got, err := groupAppSource(mealieImmich, nil).GroupApps(t.Context())
	want := []accounts.GroupApp{{ClientID: flows.ConsoleClient, Name: "Rasputin", Shape: accounts.ShapeRole},
		{ClientID: "app-A", Name: "Mealie", Shape: accounts.ShapeGroups}, {ClientID: "app-B", Name: "Immich", Shape: accounts.ShapeRole}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("TC-1205-20: the source lists %+v, %v; want %+v", got, err, want)
	}
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	d.admin = noRoleGroupsAdmin{}
	d.tiles = mealieImmich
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
	var dr *accounts.DefinitionRefused
	const immich = "Immich gets access from a role, not from group names, so it can't be chosen for a group. Nothing was changed."
	if err := ask(`["app-B"]`); !errors.As(err, &dr) || dr.Code != "group_app_takes_role" || dr.Sentence != immich {
		t.Errorf("TC-1205-20 app-B: %v, want group_app_takes_role naming Immich", err)
	}
	// Accepted: the request reaches the runner, which refuses every
	// submission in this fixture.
	if err := ask(`["app-A"]`); err == nil || err.Error() != "not here" {
		t.Errorf("TC-1205-20 app-A: %v, want the runner's refusal", err)
	}
}

// noRoleGroupsAdmin is groupsAdmin that also answers the console client
// lookup, and g1's console role mapping as none: a group with no privileged
// role, so choosing an app needs no acknowledgement.
type noRoleGroupsAdmin struct{ groupsAdmin }

func (a noRoleGroupsAdmin) Admin(ctx context.Context, method, path string, body, out any) (idclient.Response, error) {
	rel := strings.TrimPrefix(path, "/admin/realms/"+identityRealm)
	var v any
	switch {
	case method == http.MethodGet && rel == "/clients?clientId="+flows.ConsoleClient:
		v = []map[string]string{{"id": "console-uuid"}}
	case method == http.MethodGet && rel == "/groups/g1/role-mappings/clients/console-uuid":
		v = []map[string]string{}
	default:
		return a.groupsAdmin.Admin(ctx, method, path, body, out)
	}
	b, _ := json.Marshal(v)
	return idclient.Response{Status: http.StatusOK}, json.Unmarshal(b, out)
}

// syncUsersNone is the sync's identity service with no group, no account
// and no declaration; it counts its runs.
type syncUsersNone struct {
	mu   sync.Mutex
	runs int
}

func (u *syncUsersNone) Groups(context.Context) ([]accounts.Group, error) {
	u.mu.Lock()
	u.runs++
	u.mu.Unlock()
	return nil, nil
}
func (*syncUsersNone) GroupMembers(context.Context, string) ([]string, error) { return nil, nil }
func (*syncUsersNone) GroupsAttrs(context.Context) (map[string]map[string][]string, error) {
	return nil, nil
}
func (*syncUsersNone) DeclaredGroupsAttrs(context.Context) (map[string]bool, error) { return nil, nil }
func (*syncUsersNone) SetGroupsAttrs(context.Context, string, map[string][]string) error {
	return nil
}

// countingDrain counts its marks.
type countingDrain struct{ n int }

func (d *countingDrain) markDirty() { d.n++ }

// TC-1205-22 (F-1205-03): under keycloak the clients take the late holder
// as their GroupApps (NewSSOClients refuses Clients without it), which
// refuses before binding and, bound to the one record, deletes that
// client's rows; F-1205-01: bound, a created groups client makes the sync
// due and marks the drain. Outside keycloak there is no holder, and binding
// does nothing.
func TestAppSSO_BindGroupApps_TC1205_22(t *testing.T) {
	w := mainSSO(t, identityModeKeycloak, nil)
	if w.late == nil {
		t.Fatal("TC-1205-22: no late holder under keycloak")
	}
	var rows apps.GroupAppRows = w.late
	if err := rows.RemoveClient(t.Context(), "app-A"); !errors.Is(err, errIdentityNotStarted) {
		t.Errorf("TC-1205-22: unbound RemoveClient = %v, want errIdentityNotStarted", err)
	}
	rows.GroupsClientCreated(t.Context(), "app-A") // unbound: nothing to tell, no panic

	designations, err := accounts.OpenDesignations(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = designations.Close() })
	record, err := designations.GroupApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for gid, clients := range map[string][]string{"g1": {"app-A", "app-B"}, "g2": {"app-A"}} {
		if err := record.Set(t.Context(), gid, clients); err != nil {
			t.Fatal(err)
		}
	}
	users := &syncUsersNone{}
	appSync, err := accounts.NewGroupAppSync(accounts.GroupAppSyncDeps{Users: users, Record: record, Apps: accounts.StaticGroupApps{},
		Lock: &sync.Mutex{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	drain := &countingDrain{}
	if err := w.bindGroupApps(nil, appSync, drain); err == nil || !strings.Contains(err.Error(), "nil under keycloak") {
		t.Errorf("TC-1205-22: a nil record was bound: %v", err)
	}
	if err := w.bindGroupApps(record, appSync, drain); err != nil {
		t.Fatal(err)
	}
	if err := rows.RemoveClient(t.Context(), "app-A"); err != nil {
		t.Fatal(err)
	}
	if all, err := record.All(t.Context()); err != nil || !reflect.DeepEqual(all, map[string][]string{"g1": {"app-B"}}) {
		t.Errorf("TC-1205-22: rows after the bound RemoveClient %v, %v", all, err)
	}
	appSync.PassEnded(t.Context(), 1) // the start's run
	runs := users.runs
	rows.GroupsClientCreated(t.Context(), "app-A")
	if drain.n != 1 {
		t.Errorf("F-1205-01: the drain was marked %d times, want 1", drain.n)
	}
	appSync.PassEnded(t.Context(), 2)
	if users.runs != runs+1 {
		t.Errorf("F-1205-01: the pass after a created groups client ran the sync %d times, want 1", users.runs-runs)
	}

	for _, mode := range []string{identityModeOff, identityModeMock} {
		off := mainSSO(t, mode, nil)
		if off.late != nil {
			t.Errorf("TC-1205-22 mode %s: a late holder", mode)
		}
		if err := off.bindGroupApps(nil, nil, nil); err != nil {
			t.Errorf("TC-1205-22 mode %s: bind = %v", mode, err)
		}
	}
}
