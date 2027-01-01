package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storeswitch"
)

// The runner pool setup routes (geekdojo/geekdojo-brain#1233).

const (
	discoverPath   = poolPath + "/discover"
	candidatesPath = "/api/apps/" + opAppID + "/runner-pool/candidates"
)

// discoverBody is a discover body with a key holding poolNeedle.
func discoverBody(extra string) string {
	return `{"clientId":"Iv23li1","installationId":42,"privateKey":"-----BEGIN RSA PRIVATE KEY-----\n` + poolNeedle +
		`\n-----END RSA PRIVATE KEY-----\n"` + extra + `}`
}

// TC-1233-21: the three routes' session, permission and wiring answers, and
// which of them write audit rows.
func TestRunnerPoolSetupRoutes_TC1233_21(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticate(t)
	viewer := f.authenticateAs(t, "s-viewer", "viewer", "viewer")
	none := f.authenticateAs(t, "s-none", "none")
	for _, c := range []struct {
		method, path, body string
		denied             *http.Cookie
		unwired            string
	}{
		{http.MethodPost, discoverPath, discoverBody(""), viewer, codePoolCredentialsUnavailable},
		{http.MethodGet, poolPath, "", viewer, codePoolCredentialsUnavailable},
		{http.MethodGet, candidatesPath, "", none, codeRunnerPoolsUnavailable},
	} {
		what := c.method + " " + c.path
		if w := f.do(t, c.method, c.path, c.body, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("TC-1233-21 %s no session = %d, want 401", what, w.Code)
		}
		if w := f.do(t, c.method, c.path, c.body, c.denied); w.Code != http.StatusForbidden || coded(t, w).Code != "route_not_permitted" {
			t.Errorf("TC-1233-21 %s denied = %d %s, want 403 route_not_permitted", what, w.Code, w.Body)
		}
		before := len(f.logs.withAttr("configfault", "true"))
		if w := f.do(t, c.method, c.path, c.body, admin); w.Code != http.StatusServiceUnavailable || coded(t, w).Code != c.unwired {
			t.Errorf("TC-1233-21 %s unwired = %d %s, want 503 %s", what, w.Code, w.Body, c.unwired)
		}
		if recs := f.logs.withAttr("configfault", "true"); len(recs) != before+1 || recs[len(recs)-1].Level != slog.LevelError {
			t.Errorf("TC-1233-21 %s unwired: want one ERROR configfault=true record", what)
		}
	}
	f.srv.SetPoolCredentials(&fakePoolCredentials{})
	f.srv.SetRunnerPools(&fakeViewer{})
	reads := []string{"GET /api/apps/{id}/runner-pool/github-app", "GET /api/apps/{id}/runner-pool/candidates"}
	before := map[string]int{}
	for _, a := range reads {
		before[a] = len(f.auditRows(t, "action = ?", a))
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, discoverPath, discoverBody("")}, {http.MethodGet, poolPath, ""}, {http.MethodGet, candidatesPath, ""},
	} {
		if w := f.do(t, c.method, c.path, c.body, admin); w.Code != http.StatusOK {
			t.Errorf("TC-1233-21 %s %s = %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	rows := f.auditRows(t, "action = ?", "POST /api/apps/{id}/runner-pool/github-app/discover")
	outcomes := map[string]bool{}
	for _, r := range rows {
		outcomes[r.Outcome] = true
		if strings.Contains(r.Detail+r.TargetID, poolNeedle) {
			t.Errorf("TC-1233-21 the key is in an audit row %+v", r)
		}
	}
	if !outcomes["started"] || len(outcomes) < 2 {
		t.Errorf("TC-1233-21 discover audit outcomes %v, want started and an outcome", outcomes)
	}
	// A read that answers writes no row (the refusals above are the audit
	// gate's own record of a denial).
	for _, a := range reads {
		if n := len(f.auditRows(t, "action = ?", a)); n != before[a] {
			t.Errorf("TC-1233-21 %s wrote %d audit rows", a, n-before[a])
		}
	}
}

// TC-1233-22: the discover body is decoded strictly, the logged cause is
// fixed text, and a valid body's key is destroyed after the call and never
// echoed.
func TestRunnerPoolDiscover_Body_TC1233_22(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	pc := &fakePoolCredentials{discovery: ghapp.Discovery{Scope: ghapp.ScopeRepository, Found: ghapp.FoundPersonalAccount}}
	f.srv.SetPoolCredentials(pc)
	var bodies []string
	for name, body := range map[string]string{
		"over 16 KiB":   discoverBody(`,"x":"` + strings.Repeat("a", 17<<10) + `"`),
		"unknown field": discoverBody(`,"acknowledgeResidualPrivilege":true`),
		"trailing":      discoverBody("") + "{}",
	} {
		w := f.do(t, http.MethodPost, discoverPath, body, c)
		bodies = append(bodies, w.Body.String())
		if e := coded(t, w); w.Code != http.StatusBadRequest || e.Error != msgGitHubAppRequestInvalid {
			t.Errorf("TC-1233-22 %s = %d %s, want 400 %q", name, w.Code, w.Body, msgGitHubAppRequestInvalid)
		}
	}
	for _, r := range f.logs.withAttr("code", codeInvalidRequest) {
		if cause := attrs(r)["cause"]; cause != "body_not_request" && cause != "body_too_large" {
			t.Errorf("TC-1233-22 logged cause %q, want fixed text", cause)
		}
	}
	if pc.discovers != 0 {
		t.Error("TC-1233-22 Discover was called for a malformed body")
	}
	w := f.do(t, http.MethodPost, discoverPath, discoverBody(`,"scope":"organization","privateRunnerGroupId":7,"scaleSetName":"rp"`), c)
	bodies = append(bodies, w.Body.String())
	if w.Code != http.StatusOK || pc.discovers != 1 || !strings.Contains(pc.key, poolNeedle) || pc.gotDiscover.PrivateRunnerGroupID != 7 ||
		pc.gotDiscover.Scope != ghapp.ScopeOrganization || pc.gotDiscover.ScaleSetName != "rp" || pc.user != "alice" {
		t.Errorf("TC-1233-22 valid = %d %s; Discover got %+v", w.Code, w.Body, pc.gotDiscover)
	}
	if pc.discoverKey.Len() != 0 {
		t.Error("TC-1233-22 the key was not destroyed after the call")
	}
	for _, b := range append(bodies, logText(f.logs)) {
		if strings.Contains(b, poolNeedle) {
			t.Errorf("TC-1233-22 the key reached a body or the log: %.200s", b)
		}
	}
	// No key is optional: the zero secret reaches the service.
	if w := f.do(t, http.MethodPost, discoverPath, `{"clientId":"Iv23li1","installationId":42}`, c); w.Code != http.StatusOK || pc.gotDiscover.PrivateKey.Len() != 0 {
		t.Errorf("TC-1233-22 keyless = %d %s", w.Code, w.Body)
	}
}

// TC-1233-23: one mapping: every service error answers the same status,
// code and message through the PUT, discover and Status's check.
func TestGitHubAppAnswer_OneMapping_TC1233_23(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	pc := &fakePoolCredentials{}
	f.srv.SetPoolCredentials(pc)
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{&ghapp.AppPublicError{Name: "Octocat App", Slug: "octoapp"}, http.StatusUnprocessableEntity, codeGitHubAppPublic},
		{ghapp.ErrSuspended, http.StatusConflict, codeGitHubAppSuspended},
		{ghapp.ErrConsentRequired, http.StatusBadRequest, codeGitHubAppConsentRequired},
		{ghapp.ErrNoApp, http.StatusNotFound, codeAppNotFound},
		{ghapp.ErrNotGranted, http.StatusNotFound, codeAppNotFound},
		{apps.ErrAppNotFound, http.StatusNotFound, codeAppNotFound},
		{secrets.ErrNoSuchApp, http.StatusNotFound, codeAppNotFound},
		{ghapp.ErrRequestInvalid, http.StatusBadRequest, codeInvalidRequest},
		{ghapp.ErrKeyInvalid, http.StatusBadRequest, codeGitHubAppKeyInvalid},
		{ghapp.ErrNameInvalid, http.StatusBadRequest, codeGitHubAppNameInvalid},
		{ghapp.ErrNameChanged, http.StatusConflict, codeGitHubAppNameChanged},
		{&ghapp.ScopeError{Reason: ghapp.ReasonGroupWidened, RunnerGroupID: 7, RepositoryID: 23}, http.StatusUnprocessableEntity, codeGitHubScopeRefused},
		{ghapp.ErrScopeInvalid, http.StatusBadRequest, codeGitHubAppScopeInvalid},
		{ghapp.ErrBindingMismatch, http.StatusConflict, codeGitHubAppBindingMismatch},
		{secrets.ErrConflict, http.StatusConflict, codeSecretWriteConflict},
		{&ghapp.PermissionsError{Required: map[string]string{"metadata": "read"}, Differing: map[string]string{"contents": "read"}},
			http.StatusUnprocessableEntity, codeGitHubAppPermissionsMismatch},
		{ghapp.ErrRefused, http.StatusUnprocessableEntity, codeGitHubAppRefused},
		{&ghapp.GitHubError{Op: "get_app_public", Status: 403, Kind: ghapp.ErrUnavailable}, http.StatusServiceUnavailable, codeGitHubUnavailable},
		{&secretstore.Error{Op: "get", Kind: secretstore.ErrSealed}, http.StatusServiceUnavailable, "secret_store_unavailable"},
		{storeswitch.ErrNoStore, http.StatusServiceUnavailable, "secret_store_unavailable"},
		{ghapp.ErrStoredInvalid, http.StatusServiceUnavailable, "secret_store_unavailable"},
		{errors.New("boom"), http.StatusInternalServerError, codePoolCredentialsFailed},
	} {
		// The consent sentence names the request's scope's docs, so the
		// PUT and discover carry one; Status's check has none to name.
		a, aStatus := gitHubAppAnswer(tc.err, ghapp.ScopeRepository), gitHubAppAnswer(tc.err, "")
		if a.status != tc.status || a.code != tc.code || a.msg == "" {
			t.Errorf("TC-1233-23 %v: %d %s, want %d %s", tc.err, a.status, a.code, tc.status, tc.code)
		}
		pc.bindErr, pc.discoverErr = tc.err, tc.err
		pc.status = ghapp.StatusView{Bound: true, Check: tc.err}
		for _, r := range []struct{ method, path, body string }{{http.MethodPut, poolPath, poolBody("")}, {http.MethodPost, discoverPath, discoverBody(`,"scope":"repository"`)}} {
			w := f.do(t, r.method, r.path, r.body, c)
			if e := coded(t, w); w.Code != a.status || e.Code != a.code || e.Error != a.msg {
				t.Errorf("TC-1233-23 %s %v = %d %s, want %d %s %q", r.method, tc.err, w.Code, w.Body, a.status, a.code, a.msg)
			}
		}
		w := f.do(t, http.MethodGet, poolPath, "", c)
		var got gitHubAppStatus
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		if w.Code != http.StatusOK || got.Check == nil || got.Check.OK || got.Check.Code != aStatus.code || got.Check.Message != aStatus.msg {
			t.Errorf("TC-1233-23 Status %v = %d %s, want check %s %q", tc.err, w.Code, w.Body, aStatus.code, aStatus.msg)
		}
	}
	// A pass is check.ok; an unbound app has no check.
	pc.status = ghapp.StatusView{Bound: true, RunsOn: ghapp.RunsOn{Private: "rp"}}
	if w := f.do(t, http.MethodGet, poolPath, "", c); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"check":{"ok":true}`) ||
		!strings.Contains(w.Body.String(), `"runsOn":{"private":"rp"}`) {
		t.Errorf("TC-1233-23 a pass = %d %s", w.Code, w.Body)
	}
	pc.status = ghapp.StatusView{}
	if w := f.do(t, http.MethodGet, poolPath, "", c); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"check"`) ||
		!strings.Contains(w.Body.String(), `"bound":false`) {
		t.Errorf("TC-1233-23 unbound = %d %s", w.Code, w.Body)
	}
	// Status's own failure is an error answer, not a check.
	pc.statusErr = &secretstore.Error{Op: "get", Kind: secretstore.ErrSealed}
	if w := f.do(t, http.MethodGet, poolPath, "", c); w.Code != http.StatusServiceUnavailable {
		t.Errorf("TC-1233-23 a store failure = %d %s, want 503", w.Code, w.Body)
	}
}

// TC-1233-25 and TC-1233-46 (c): the candidates read needs nodes.read, which
// the pool read does not; an unreadable setting is 500 with no list. The
// fixture's sessions hold built-in roles, all of which carry nodes.read, so a
// custom role's decision is taken by the routes' own rules over its
// capabilities, the check the gate makes.
func TestRunnerPoolCandidates_TC1233_25_46(t *testing.T) {
	f := newAPIFixture(t)
	table := authz.NewRoleTable([]authz.RoleDef{
		{ID: "r-123312331233", Name: "App readers", Ops: []authz.Operation{authz.OperationNamed("apps.read")}},
		{ID: "r-123312331234", Name: "Node readers", Ops: []authz.Operation{authz.OperationNamed("apps.read"), authz.OperationNamed("nodes.read")}},
	})
	caps := func(role string) authz.Set {
		return authz.For(authz.Subject{Sub: "s-" + role, Roles: []string{role}, Table: table})
	}
	rules := f.srv.routes().rules
	poolRead, candRead := rules["GET /api/apps/{id}/runner-pool"], rules["GET /api/apps/{id}/runner-pool/candidates"]
	if err := poolRead.check(caps("r-123312331233")); err != nil {
		t.Errorf("TC-1233-25 apps.read alone is refused the pool read: %v", err)
	}
	if err := candRead.check(caps("r-123312331233")); !errors.Is(err, errRouteNotPermitted) {
		t.Errorf("TC-1233-25 apps.read alone reads candidates: %v", err)
	}
	if err := candRead.check(caps("r-123312331234")); err != nil {
		t.Errorf("TC-1233-25 nodes.read is refused candidates: %v", err)
	}

	viewer := f.authenticateAs(t, "s-viewer", "viewer", "viewer")
	member := runnerpools.ViewMember{NodeID: "n1", Hostname: "n1.test", Architecture: "arm64"}
	fv := &fakeViewer{v: runnerpools.View{AppID: opAppID, Arch: "arm64", Members: []runnerpools.ViewMember{member}},
		c: runnerpools.CandidatesView{PoolArch: "arm64", Candidates: []runnerpools.Candidate{
			{NodeID: "n1", Hostname: "n1.test", Architecture: "arm64", Member: true},
			{NodeID: "n2", Hostname: "n2.test", Architecture: "amd64", Excluded: "Node n2 reports amd64; this pool runs arm64."},
		}}}
	f.srv.SetRunnerPools(fv)
	w := f.do(t, http.MethodGet, "/api/apps/"+opAppID+"/runner-pool", "", viewer)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "n2") {
		t.Errorf("TC-1233-25 the pool read = %d %s, want only its members", w.Code, w.Body)
	}
	if w := f.do(t, http.MethodGet, candidatesPath, "", f.authenticateAs(t, "s-none", "none")); w.Code != http.StatusForbidden {
		t.Errorf("TC-1233-25 candidates without nodes.read = %d, want 403", w.Code)
	}
	w = f.do(t, http.MethodGet, candidatesPath, "", viewer)
	want, _ := json.Marshal(fv.c)
	if w.Code != http.StatusOK || !jsonEqual(t, w.Body.Bytes(), want) {
		t.Errorf("TC-1233-25 candidates with nodes.read = %d %s, want %s", w.Code, w.Body, want)
	}

	fv.cErr = runnerpools.ErrNoApp
	if w := f.do(t, http.MethodGet, candidatesPath, "", viewer); w.Code != http.StatusNotFound || coded(t, w).Code != codeAppNotFound {
		t.Errorf("TC-1233-25 absent app = %d %s, want 404", w.Code, w.Body)
	}
	fv.cErr = errors.New("bmc host setting: database is locked")
	w = f.do(t, http.MethodGet, candidatesPath, "", viewer)
	if e := coded(t, w); w.Code != http.StatusInternalServerError || e.Code != codeRunnerPoolsFailed || e.Error != msgRunnerPoolsFailed ||
		strings.Contains(w.Body.String(), "candidates") {
		t.Errorf("TC-1233-46 (c) = %d %s, want 500 %s with no list", w.Code, w.Body, codeRunnerPoolsFailed)
	}
	recs := f.logs.withAttr("code", codeRunnerPoolsFailed)
	if len(recs) == 0 || recs[len(recs)-1].Level != slog.LevelError || !strings.Contains(attrs(recs[len(recs)-1])["err"], "database is locked") {
		t.Errorf("TC-1233-46 (c): want an ERROR record with err")
	}
}
