package apps

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

func shaped(shape string) *tileschema.SSO {
	s := confidential()
	s.ClaimShape = shape
	return s
}

// TC-1205-12: appClient's GroupsShape follows the tile's claimShape.
func TestAppClient_GroupsShape_TC1205_12(t *testing.T) {
	r := newSSORig(t, false)
	for _, c := range []struct {
		id, shape string
		want      bool
	}{{appA, "groups", true}, {appB, "role", false}, {appC, "", false}} {
		app := r.add(c.id, shaped(c.shape), nil)
		if got := r.svc.appClient(app).GroupsShape; got != c.want {
			t.Errorf("claimShape %q: GroupsShape = %t, want %t", c.shape, got, c.want)
		}
	}
}

// TC-1205-13: a stored block written before claimShape keeps today's claim
// and hash, and is not offered to groups.
func TestOlderStoredBlock_TC1205_13(t *testing.T) {
	r := newSSORig(t, false)
	stored := map[string]string{
		appA: `{"delivery":"env","client":"confidential","urls":"single","redirectPaths":["/cb"],"accountKey":"sub","role":{"claim":"roles","shape":"list"}}`,
		appB: `{"delivery":"env","client":"confidential","urls":"single","redirectPaths":["/cb"],"accountKey":"sub"}`,
	}
	for id, raw := range stored {
		r.add(id, confidential(), func(a *App) { a.SSOClient = aHash })
		if _, err := r.store.db.Exec(`UPDATE apps SET sso = ? WHERE id = ?`, raw, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		id, claim, mv string
	}{{appA, "roles", "true"}, {appB, flows.AppRoleAttribute, "false"}} {
		app := r.get(c.id)
		if app.SSO == nil || app.SSO.ClaimShape != "" {
			t.Fatalf("%s: decoded %+v, want a block with no claimShape", c.id, app.SSO)
		}
		ac := r.svc.appClient(app)
		m := flows.RenderAppClient(ac).Mappers
		if len(m) != 1 || m[0].Name != flows.AppRoleMapperName || m[0].Config["claim.name"] != c.claim ||
			m[0].Config["multivalued"] != c.mv || m[0].Config["user.attribute"] != flows.AppRoleAttribute {
			t.Errorf("%s: mappers %+v, want the role mapper with claim %s multivalued %s", c.id, m, c.claim, c.mv)
		}
		ac.GroupsShape = false
		if r.svc.desiredHash(app) != flows.RenderAppClient(ac).Hash() {
			t.Errorf("%s: the hash differs from the role render's", c.id)
		}
	}
	got, err := r.svc.ShapedApps(t.Context())
	if err != nil || len(got) != 0 {
		t.Errorf("ShapedApps = %v, %v; want none of the older blocks", got, err)
	}
}

// listFails is a store whose List fails.
type listFails struct{ emptyStore }

var errListFailed = errors.New("database is locked")

func (listFails) List(context.Context) ([]*App, error) { return nil, errListFailed }

// TC-1205-14: ShapedApps lists exactly the apps whose record is a hash and
// whose block declares a shape, and returns the store's error.
func TestShapedApps_TC1205_14(t *testing.T) {
	r := newSSORig(t, false)
	const (
		appD = "01JQ3K7Z9V2M8X4N6R5T0B1C2E"
		appE = "01JQ3K7Z9V2M8X4N6R5T0B1C2F"
		appF = "01JQ3K7Z9V2M8X4N6R5T0B1C2G"
		appG = "01JQ3K7Z9V2M8X4N6R5T0B1C2H"
	)
	groups := r.add(appA, shaped("groups"), func(a *App) { a.SSOClient = aHash })
	role := r.add(appB, shaped("role"), func(a *App) { a.SSOClient = aHash })
	r.add(appC, shaped("groups"), func(a *App) { a.SSOClient = SSOClientPending })
	r.add(appD, shaped("groups"), func(a *App) { a.SSOClient = SSOClientRemoving })
	r.add(appE, shaped("groups"), nil)
	r.add(appF, nil, nil)
	r.add(appG, shaped(""), func(a *App) { a.SSOClient = aHash })
	got, err := r.svc.ShapedApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []ShapedApp{{"app-" + appA, groups.Name, "groups"}, {"app-" + appB, role.Name, "role"}}
	slices.SortFunc(got, func(a, b ShapedApp) int { return strings.Compare(a.ClientID, b.ClientID) })
	if !slices.Equal(got, want) {
		t.Errorf("ShapedApps = %v, want %v", got, want)
	}

	svc, err := NewSSOClients(SSODeps{Store: listFails{}, Vault: newFakeVault(), Secrets: refusingSecrets{}, StoreState: &fakeStoreState{},
		RouteHosts: func(string, bool) []string { return nil }, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if apps, err := svc.ShapedApps(t.Context()); !errors.Is(err, errListFailed) || apps != nil {
		t.Errorf("a failed List: %v, %v; want the store's error and no apps", apps, err)
	}
}

// indexOf is the position of call in the log, -1 when absent.
func indexOf(calls []string, call string) int { return slices.Index(calls, call) }

// TC-1205-15: the delete removes the app's group-app rows once, after its
// client is gone, in the client branch and the "none" branch; an app
// already gone and the sign-in-off teardown remove none.
func TestTeardown_GroupAppRows_TC1205_15(t *testing.T) {
	rows := func(r *ssoRig) []string {
		var out []string
		for _, c := range r.callLog() {
			if strings.HasPrefix(c, "group apps remove ") {
				out = append(out, c)
			}
		}
		return out
	}
	// (a) a hash record: after RemoveAppClient.
	r := newSSORig(t, false)
	r.add(appA, shaped("groups"), func(a *App) { a.SSOClient = aHash })
	if _, err := r.run(r.svc.teardownStep(), appA); err != nil {
		t.Fatal(err)
	}
	calls := r.callLog()
	if got := rows(r); !slices.Equal(got, []string{"group apps remove app-" + appA}) {
		t.Errorf("(a) row deletes %v, want one for app-%s", got, appA)
	}
	if indexOf(calls, "group apps remove app-"+appA) < indexOf(calls, "delete app-"+appA) {
		t.Errorf("(a) calls %v: the rows went before the client", calls)
	}
	// (b) record "": after the vault remove.
	r = newSSORig(t, false)
	r.add(appA, shaped("groups"), nil)
	res, err := r.run(r.svc.teardownStep(), appA)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.callLog(); !slices.Equal(got, []string{"vault remove", "group apps remove app-" + appA}) {
		t.Errorf("(b) calls %v, want the vault remove then the row delete", got)
	}
	if !strings.Contains(string(res), `"client":"none"`) {
		t.Errorf("(b) result %s, want client none", res)
	}
	// (c) an app already gone.
	r = newSSORig(t, false)
	if _, err := r.run(r.svc.teardownStep(), appA); err != nil {
		t.Fatal(err)
	}
	if got := rows(r); len(got) != 0 {
		t.Errorf("(c) row deletes %v for an app already gone", got)
	}
	// (d) sign-in switched off: sso_client tears the client down and keeps
	// the administrator's choices.
	r = newSSORig(t, false)
	r.add(appA, shaped("groups"), func(a *App) { a.SSOClient = aHash; a.SSOOff = true })
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.callLog(), "delete app-"+appA) {
		t.Fatalf("(d) calls %v: the sign-in-off teardown did not run", r.callLog())
	}
	if got := rows(r); len(got) != 0 {
		t.Errorf("(d) row deletes %v when sign-in was switched off", got)
	}
}

// TC-1205-16: a failed row delete stops the delete with its sentence and one
// structured ERROR, the app row stays, and a retry through the "none"
// branch succeeds.
func TestTeardown_GroupAppRowsFail_TC1205_16(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, shaped("groups"), func(a *App) { a.SSOClient = aHash })
	r.groupApps.removeErr = errors.New("database is locked")
	_, err := r.run(r.svc.teardownStep(), appA)
	if err == nil || err.Error() != "This app's group choices could not be removed, so it was not deleted. Try again." {
		t.Fatalf("step error %v, want the group choices sentence", err)
	}
	recs := r.rec.Matching(slog.LevelError, "group choices")
	if len(recs) != 1 {
		t.Fatalf("%d ERROR records, want 1: %s", len(recs), r.rec.Text())
	}
	for k, want := range map[string]string{"event": "apps.group_apps_remove_failed", "app_id": appA, "client_id": "app-" + appA,
		"job_id": "job-1", "err": "database is locked"} {
		if got, _ := logkittest.Attr(recs[0], k); got != want {
			t.Errorf("record %s = %q, want %q", k, got, want)
		}
	}
	if app, err := r.store.Get(t.Context(), appA); err != nil || app == nil {
		t.Fatalf("the app row is gone after a failed row delete: %v, %v", app, err)
	}
	r.groupApps.removeErr = nil
	res, err := r.run(r.svc.teardownStep(), appA)
	if err != nil || !strings.Contains(string(res), `"client":"none"`) {
		t.Errorf("retry = %s, %v; want success through the none branch", res, err)
	}
}

// TC-1205-17: Clients needs GroupApps; with both nil the delete of a
// record-"" app succeeds with no row delete.
func TestNewSSOClients_GroupApps_TC1205_17(t *testing.T) {
	r := newSSORig(t, false)
	d := r.svc.d
	d.GroupApps = nil
	if _, err := NewSSOClients(d); err == nil || !strings.Contains(err.Error(), "GroupApps") {
		t.Errorf("Clients without GroupApps: %v, want a refusal", err)
	}
	off := newSSORig(t, true)
	if off.svc.d.GroupApps != nil || off.svc.d.Clients != nil {
		t.Fatal("the identity-off rig has a collaborator")
	}
	off.add(appA, shaped("groups"), nil)
	if _, err := off.run(off.svc.teardownStep(), appA); err != nil {
		t.Fatalf("delete with both nil: %v", err)
	}
	if got := off.callLog(); !slices.Equal(got, []string{"vault remove"}) {
		t.Errorf("calls %v, want only the vault remove", got)
	}
}

// F-1205-01: a groups-shaped client the identity service created (first
// deploy, or sign-in switched off and on again) makes the group-app sync due,
// after its record is a hash; an updated client, or a created role client,
// does not.
func TestGroupsClientCreated_F1205_01(t *testing.T) {
	for _, c := range []struct {
		why     string
		shape   string
		created bool
		want    bool
	}{
		{"groups client created", "groups", true, true},
		{"groups client updated", "groups", false, false},
		{"role client created", "role", true, false},
	} {
		t.Run(c.why, func(t *testing.T) {
			r := newSSORig(t, false)
			r.clients.created = c.created
			r.add(appA, shaped(c.shape), nil)
			if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
				t.Fatal(err)
			}
			calls := r.callLog()
			at := indexOf(calls, "groups client created app-"+appA)
			if (at >= 0) != c.want {
				t.Fatalf("calls %v: told=%t, want %t", calls, at >= 0, c.want)
			}
			if c.want && at < indexOf(calls, "record hash") {
				t.Errorf("calls %v: told before the record was a hash", calls)
			}
		})
	}
	// A record write that fails tells nothing: the app is not listed yet.
	r := newSSORig(t, false)
	r.clients.created = true
	r.failRecord = "hash"
	r.add(appA, shaped("groups"), nil)
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err == nil {
		t.Fatal("a failed record write succeeded")
	}
	if slices.Contains(r.callLog(), "groups client created app-"+appA) {
		t.Errorf("calls %v: told after a failed record write", r.callLog())
	}
}
