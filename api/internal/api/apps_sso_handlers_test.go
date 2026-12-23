package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/appsecret"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// GET and POST /api/apps/{id}/sso (geekdojo/geekdojo-brain#1027 part B).

const (
	ssoConfidentialApp = "01JQ3K7Z9V2M8X4N6R5T0B1D1A"
	ssoManualApp       = "01JQ3K7Z9V2M8X4N6R5T0B1D1B"
	ssoOwnerApp        = "01JQ3K7Z9V2M8X4N6R5T0B1D1C"
	ssoPlainApp        = "01JQ3K7Z9V2M8X4N6R5T0B1D1D"
	ssoConfirmSentence = "People whose Rasputin sign-in name or email matches an account already in this app will sign in as that account. Check that app's accounts first."
)

// ssoFixture is the api with the app.sso saga registered, a compute node
// and four apps: a confidential one whose sign-in is off (an older
// install), a manual public one, a manual owner-secret one and one without
// sign-in.
func ssoFixture(t *testing.T) (*apiFixture, *http.Cookie) {
	t.Helper()
	f := newAPIFixture(t)
	now := time.Now().UTC()
	if err := f.inv.Insert(f.ctx, &proto.Node{ID: "n1", Role: proto.RoleCompute, Hostname: "n1.test", FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	sso := func(delivery, client string) *tileschema.SSO {
		return &tileschema.SSO{Delivery: delivery, Client: client, URLs: "single", RedirectPaths: []string{"/cb"}, AccountKey: "sub"}
	}
	for id, s := range map[string]*tileschema.SSO{
		ssoConfidentialApp: sso("env", "confidential"), ssoManualApp: sso("manual", "public"),
		ssoOwnerApp: sso("manual", "owner-secret"), ssoPlainApp: nil,
	} {
		a := &apps.App{ID: id, Name: "app" + strings.ToLower(id[len(id)-2:]), ComposeYAML: "services: {}\n", TargetNode: "n1",
			SSO: s, LastStatus: proto.AppStatusRunning, CreatedAt: now, UpdatedAt: now}
		if err := f.appsStore.Create(f.ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	older, _ := f.appsStore.Get(f.ctx, ssoConfidentialApp)
	if err := f.appsStore.SetSSOOff(f.ctx, older.ID, older.ComposeSHA256, true); err != nil {
		t.Fatal(err)
	}
	seed, err := appsecret.NewSeed(bytes.Repeat([]byte{7}, appsecret.SeedLen), appsecret.DerivationVersion)
	if err != nil {
		t.Fatal(err)
	}
	src, err := appsecret.NewHKDFSource(seed)
	if err != nil {
		t.Fatal(err)
	}
	w, err := apps.SSOSwitchWorkflow(f.appsStore, f.inv, f.nc, nil, src, apps.AppIdentity{}, testPlatformValues(t), testSSOClients(t, f.appsStore))
	if err != nil {
		t.Fatal(err)
	}
	f.runner.Register(w)
	f.srv.SetAppSSOIssuer(testPlatformValues(t))
	return f, f.authenticateAs(t, "sub-admin", "admin", "admin")
}

func ssoPath(id string) string { return "/api/apps/" + id + "/sso" }

// TC-1027-31: turning an older install's sign-in on with no token, or with
// one issued before the compose changed, answers 409 confirm_needed with the
// sentence and a fresh token; sent again with that token, 202 with the job,
// whose spec carries it.
func TestAppSSO_TC1027_31_ConfirmRoundTrip(t *testing.T) {
	f, admin := ssoFixture(t)
	path := ssoPath(ssoConfidentialApp)
	confirm := func(body string) string {
		t.Helper()
		w := f.do(t, http.MethodPost, path, body, admin)
		var b confirmNeededBody
		if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &b) != nil || b.Code != "confirm_needed" ||
			b.Error != ssoConfirmSentence || len(b.StateToken) != 64 || b.CorrelationID == "" {
			t.Fatalf("body %s: %d %s, want 409 confirm_needed", body, w.Code, w.Body.String())
		}
		return b.StateToken
	}
	first := confirm(`{"on":true}`)
	// The compose changes after the token was issued: it is stale.
	app, _ := f.appsStore.Get(f.ctx, ssoConfidentialApp)
	if err := f.appsStore.UpgradeCompose(f.ctx, app.ID, app.ComposeSHA256, apps.ComposeUpgrade{ComposeYAML: "services: {x: {}}\n", SSO: app.SSO}, time.Now()); err != nil {
		t.Fatal(err)
	}
	fresh := confirm(`{"on":true,"stateToken":"` + first + `"}`)
	if fresh == first {
		t.Error("the stale token was handed out again")
	}

	w := f.do(t, http.MethodPost, path, `{"on":true,"stateToken":"`+fresh+`"}`, admin)
	var acc struct {
		Job string `json:"job"`
	}
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &acc) != nil || acc.Job == "" {
		t.Fatalf("the current token: %d %s, want 202 with a job", w.Code, w.Body.String())
	}
	j := f.job(t, acc.Job)
	if j.Kind != "app.sso" || string(j.Spec) != `{"appId":"`+ssoConfidentialApp+`","on":true,"stateToken":"`+fresh+`"}` {
		t.Errorf("job %s spec %s", j.Kind, j.Spec)
	}

	// Turning off needs no token.
	if w := f.do(t, http.MethodPost, ssoPath(ssoManualApp), `{"on":false}`, admin); w.Code != http.StatusAccepted {
		t.Errorf("off: %d %s, want 202", w.Code, w.Body.String())
	}
	// A malformed body, an unknown app and an app without sign-in.
	for _, c := range []struct {
		path, body, code string
		status           int
	}{
		{path, ``, "invalid_request", http.StatusBadRequest},
		{path, `{}`, "invalid_request", http.StatusBadRequest},
		{path, `{"on":"yes"}`, "invalid_request", http.StatusBadRequest},
		{path, `{"on":true,"extra":1}`, "invalid_request", http.StatusBadRequest},
		{ssoPath("01JQ3K7Z9V2M8X4N6R5T0B1D9Z"), `{"on":false}`, "app_not_found", http.StatusNotFound},
		{ssoPath(ssoPlainApp), `{"on":true}`, "app_no_sso", http.StatusNotFound},
	} {
		w := f.do(t, http.MethodPost, c.path, c.body, admin)
		if e := coded(t, w); w.Code != c.status || e.Code != c.code || e.Error == "" {
			t.Errorf("%s %q: %d %+v, want %d %s", c.path, c.body, w.Code, e, c.status, c.code)
		}
	}
	viewer := f.authenticateAs(t, "sub-viewer", "viewer", "viewer")
	if w := f.do(t, http.MethodPost, path, `{"on":false}`, viewer); w.Code != http.StatusForbidden {
		t.Errorf("a viewer: %d %s, want 403", w.Code, w.Body.String())
	}
}

// TC-1027-32 (through the jobs route): app.sso submitted through POST
// /api/jobs with on and a missing or stale token fails at the switch step,
// and the app's switch and record are unchanged.
func TestAppSSO_TC1027_32_JobsRouteCannotSkipTheToken(t *testing.T) {
	f, admin := ssoFixture(t)
	for _, token := range []string{``, `,"stateToken":"stale"`} {
		w := f.do(t, http.MethodPost, "/api/jobs", `{"kind":"app.sso","spec":{"appId":"`+ssoConfidentialApp+`","on":true`+token+`}}`, admin)
		if w.Code != http.StatusCreated {
			t.Fatalf("token %q: %d %s", token, w.Code, w.Body.String())
		}
		var created jobs.Job
		if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		j := f.job(t, created.ID)
		if j.Status != jobs.StatusFailed || j.Error != "This app changed since its sign-in warning was shown, so sign-in was not turned on. Turn it on again to see the warning." {
			t.Errorf("token %q: job %s %q, want failed at the switch", token, j.Status, j.Error)
		}
	}
	if a, _ := f.appsStore.Get(f.ctx, ssoConfidentialApp); !a.SSOOff || a.SSOClient != "" {
		t.Errorf("sso_off %t record %q, want unchanged", a.SSOOff, a.SSOClient)
	}
}

// TC-1027-34: GET answers exactly on, delivery, client, issuer and
// clientId for each client kind, and nothing secret.
func TestAppSSO_TC1027_34_GetCarriesNoSecret(t *testing.T) {
	f, admin := ssoFixture(t)
	viewer := f.authenticateAs(t, "sub-viewer", "viewer", "viewer")
	for id, want := range map[string]apps.SSOState{
		ssoConfidentialApp: {On: false, Delivery: "env", Client: "confidential"},
		ssoManualApp:       {On: true, Delivery: "manual", Client: "public"},
		ssoOwnerApp:        {On: true, Delivery: "manual", Client: "owner-secret"},
	} {
		want.Issuer, want.ClientID = "https://signin.c1.internal/realms/rasputin", "app-"+id
		w := f.do(t, http.MethodGet, ssoPath(id), "", viewer)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", id, w.Code, w.Body.String())
		}
		var keys map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
			t.Fatal(err)
		}
		got := make([]string, 0, len(keys))
		for k := range keys {
			got = append(got, k)
		}
		slices.Sort(got)
		// signOut joined the five keys with geekdojo/geekdojo-brain#1029
		// (TC-1029-13, which proves its value).
		if !slices.Equal(got, []string{"client", "clientId", "delivery", "issuer", "on", "signOut"}) {
			t.Errorf("%s: keys %v", id, got)
		}
		var state apps.SSOState
		err := json.Unmarshal(w.Body.Bytes(), &state)
		state.SignOut = apps.SignOut{}
		if err != nil || !reflect.DeepEqual(state, want) {
			t.Errorf("%s: %+v, want %+v", id, state, want)
		}
		if body := strings.ToLower(w.Body.String()); strings.Contains(body, "vault") || strings.Contains(body, "secret:") {
			t.Errorf("%s: the body names a secret: %s", id, w.Body.String())
		}
	}
	if w := f.do(t, http.MethodGet, ssoPath(ssoPlainApp), "", admin); w.Code != http.StatusNotFound || coded(t, w).Code != "app_no_sso" {
		t.Errorf("no sign-in: %d %s", w.Code, w.Body.String())
	}
	f.srv.SetAppSSOIssuer(nil)
	w := f.do(t, http.MethodGet, ssoPath(ssoManualApp), "", admin)
	var state apps.SSOState
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &state) != nil || state.Issuer != "" {
		t.Errorf("no issuer wired: %d %s", w.Code, w.Body.String())
	}
}
