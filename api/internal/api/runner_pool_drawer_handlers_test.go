package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
)

// The deploy drawer's two routes before the pool's app exists
// (geekdojo/geekdojo-brain#1233, api additions A1 and A3).

const (
	tileDiscoverPath  = "/api/catalog/github-runner-pool/runner-pool/github-app/discover"
	newCandidatesPath = "/api/runner-pool/candidates"
)

// TC-1233-51, the route: the tile discover needs app.set_secret, answers
// 503 unwired, 404 catalog_tile_not_found for a malformed tile ID with no
// call, 404 github_app_not_granted for a tile not granted, each with its own
// sentence and never the app route's "No app has that ID." (F-1233-53),
// decodes strictly,
// passes the tile and an absent installation ID to DiscoverForTile,
// destroys the key, answers the discovery as the app route writes it, maps
// refusals through gitHubAppAnswer (WARN for the owner's, ERROR for
// GitHub's) under tile_id, and never echoes or logs the key.
func TestRunnerPoolTileDiscover_TC1233_51(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticate(t)
	viewer := f.authenticateAs(t, "s-viewer", "viewer", "viewer")
	noID := `{"clientId":"Iv23li1","privateKey":"-----BEGIN RSA PRIVATE KEY-----\n` + poolNeedle + `\n-----END RSA PRIVATE KEY-----\n"}`
	var bodies []string
	do := func(path, body string, c *http.Cookie) (int, codedError, string) {
		w := f.do(t, http.MethodPost, path, body, c)
		bodies = append(bodies, w.Body.String())
		var e codedError
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		return w.Code, e, w.Body.String()
	}

	if code, _, _ := do(tileDiscoverPath, noID, nil); code != http.StatusUnauthorized {
		t.Errorf("TC-1233-51 no session = %d, want 401", code)
	}
	if code, e, _ := do(tileDiscoverPath, noID, viewer); code != http.StatusForbidden || e.Code != "route_not_permitted" {
		t.Errorf("TC-1233-51 without app.set_secret = %d %s, want 403", code, e.Code)
	}
	before := len(f.logs.withAttr("configfault", "true"))
	if code, e, _ := do(tileDiscoverPath, noID, admin); code != http.StatusServiceUnavailable || e.Code != codePoolCredentialsUnavailable {
		t.Errorf("TC-1233-51 unwired = %d %s, want 503", code, e.Code)
	}
	if recs := f.logs.withAttr("configfault", "true"); len(recs) != before+1 || recs[len(recs)-1].Level != slog.LevelError ||
		attrs(recs[len(recs)-1])["tile_id"] != "github-runner-pool" {
		t.Error("TC-1233-51 unwired: want one ERROR configfault record with tile_id")
	}

	pc := &fakePoolCredentials{discovery: ghapp.Discovery{InstallationID: 4242, Scope: ghapp.ScopeOrganization,
		Found: ghapp.FoundOrganizationWithRunnerGroups, FoundSentence: "found"}}
	f.srv.SetPoolCredentials(pc)

	if code, e, _ := do("/api/catalog/Not_A_Tile/runner-pool/github-app/discover", noID, admin); code != http.StatusNotFound ||
		e.Code != codeCatalogTileNotFound || e.Error != msgCatalogTileIDInvalid || pc.tileDiscovers != 0 {
		t.Errorf("TC-1233-51 malformed tile = %d %s %q, %d calls", code, e.Code, e.Error, pc.tileDiscovers)
	}
	if code, e, _ := do(tileDiscoverPath, noID[:len(noID)-1]+`,"acknowledgeResidualPrivilege":true}`, admin); code != http.StatusBadRequest ||
		e.Error != msgGitHubAppRequestInvalid || pc.tileDiscovers != 0 {
		t.Errorf("TC-1233-51 unknown field = %d %q", code, e.Error)
	}

	code, _, body := do(tileDiscoverPath, noID, admin)
	want, _ := json.Marshal(pc.discovery)
	if code != http.StatusOK || !jsonEqual(t, []byte(body), want) {
		t.Errorf("TC-1233-51 success = %d %s, want %s", code, body, want)
	}
	if pc.tileDiscovers != 1 || pc.discovers != 0 || pc.tile != "github-runner-pool" || pc.user != "alice" ||
		pc.gotDiscover.InstallationID != 0 || !strings.Contains(pc.key, poolNeedle) {
		t.Errorf("TC-1233-51 DiscoverForTile got tile %q user %q %+v (%d tile, %d app calls)", pc.tile, pc.user, pc.gotDiscover,
			pc.tileDiscovers, pc.discovers)
	}
	if pc.discoverKey.Len() != 0 {
		t.Error("TC-1233-51 the key was not destroyed after the call")
	}

	for _, c := range []struct {
		err    error
		status int
		code   string
		level  slog.Level
	}{
		{fmt.Errorf("%w: tile github-runner-pool", ghapp.ErrTileNotGranted), http.StatusNotFound, codeGitHubAppNotGranted, slog.LevelWarn},
		// F-1233-53: the grant could not be checked (a store error).
		{fmt.Errorf("%w: tile github-runner-pool: %w", ghapp.ErrTileGrantUnchecked, errors.New("disk I/O error")),
			http.StatusServiceUnavailable, codeGitHubAppGrantUnchecked, slog.LevelError},
		{ghapp.ErrKeyInvalid, http.StatusBadRequest, codeGitHubAppKeyInvalid, slog.LevelWarn},
		{&ghapp.AppPublicError{Slug: "octoapp"}, http.StatusUnprocessableEntity, codeGitHubAppPublic, slog.LevelWarn},
		{&ghapp.GitHubError{Op: "list_installations", Status: 502, Kind: ghapp.ErrUnavailable}, http.StatusServiceUnavailable,
			codeGitHubUnavailable, slog.LevelError},
	} {
		pc.discoverErr = c.err
		a := gitHubAppAnswer(c.err, "")
		code, e, _ := do(tileDiscoverPath, noID, admin)
		if code != c.status || e.Code != c.code || e.Error != a.msg || e.Error == msgAppNotFound {
			t.Errorf("TC-1233-51 %v = %d %s %q, want %d %s", c.err, code, e.Code, e.Error, c.status, c.code)
		}
		recs := f.logs.withAttr("code", c.code)
		if len(recs) == 0 || recs[len(recs)-1].Level != c.level || attrs(recs[len(recs)-1])["tile_id"] != "github-runner-pool" {
			t.Errorf("TC-1233-51 %v: want a %v record with tile_id", c.err, c.level)
		}
	}
	// F-1233-53: the tile's not-granted answer is its own, one mapping for
	// every writer (TC-1233-23), and the app route's ErrNotGranted keeps its.
	if a := gitHubAppAnswer(ghapp.ErrTileNotGranted, ""); a.code != codeGitHubAppNotGranted || a.msg != msgGitHubAppTileNotGranted ||
		!strings.Contains(a.msg, "has not recorded a runner-pool version of this catalog tile") {
		t.Errorf("F-1233-53 tile not granted = %s %q", a.code, a.msg)
	}
	// F-1233-53: a grant that could not be checked has its own 503 answer,
	// never the not-recorded sentence or the binding-save default, and the
	// ERROR record carries the cause.
	unchecked := fmt.Errorf("%w: tile github-runner-pool: %w", ghapp.ErrTileGrantUnchecked, errors.New("disk I/O error"))
	pc.discoverErr = unchecked
	if code, e, _ := do(tileDiscoverPath, noID, admin); code != http.StatusServiceUnavailable || e.Code != codeGitHubAppGrantUnchecked ||
		e.Error != msgGitHubAppTileGrantUnchecked || e.Error == msgGitHubAppTileNotGranted || e.Error == msgGitHubAppSaveFailed ||
		!strings.Contains(e.Error, "could not check whether it has recorded a runner-pool version") ||
		!strings.Contains(e.Error, "the api log names the cause") {
		t.Errorf("F-1233-53 grant unchecked = %d %s %q", code, e.Code, e.Error)
	}
	if recs := f.logs.withAttr("code", codeGitHubAppGrantUnchecked); len(recs) == 0 || recs[len(recs)-1].Level != slog.LevelError ||
		attrs(recs[len(recs)-1])["cause"] != "tile_grant_unchecked" || !strings.Contains(attrs(recs[len(recs)-1])["err"], "disk I/O error") {
		t.Error("F-1233-53 grant unchecked: want an ERROR record with cause tile_grant_unchecked and the store's err")
	}
	if a := gitHubAppAnswer(ghapp.ErrNotGranted, ""); a.code != codeAppNotFound || a.msg != msgAppNotFound {
		t.Errorf("F-1233-53 the app route's not granted = %s %q, want it unchanged", a.code, a.msg)
	}
	for _, b := range append(bodies, logText(f.logs)) {
		if strings.Contains(b, poolNeedle) {
			t.Errorf("TC-1233-51 the key reached a body or the log: %.200s", b)
		}
	}
}

// TC-1233-53, the route: the new-pool candidates read needs nodes.read,
// answers 503 unwired, the service's view as it is, and 500
// runner_pools_failed with the cause logged at ERROR (a BMC host setting
// that cannot be read among them), never a list.
func TestRunnerPoolNewCandidates_TC1233_53(t *testing.T) {
	f := newAPIFixture(t)
	viewer := f.authenticateAs(t, "s-viewer", "viewer", "viewer")
	if w := f.do(t, http.MethodGet, newCandidatesPath, "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("TC-1233-53 no session = %d, want 401", w.Code)
	}
	if w := f.do(t, http.MethodGet, newCandidatesPath, "", f.authenticateAs(t, "s-none", "none")); w.Code != http.StatusForbidden {
		t.Errorf("TC-1233-53 without nodes.read = %d, want 403", w.Code)
	}
	if w := f.do(t, http.MethodGet, newCandidatesPath, "", viewer); w.Code != http.StatusServiceUnavailable ||
		coded(t, w).Code != codeRunnerPoolsUnavailable {
		t.Errorf("TC-1233-53 unwired = %d %s", w.Code, w.Body)
	}

	fv := &fakeViewer{np: runnerpools.NewPoolView{
		Candidates: []runnerpools.Candidate{
			{NodeID: "n1", Hostname: "n1.test", Architecture: "arm64"},
			{NodeID: "bmc", Hostname: "bmc.test", Architecture: "arm64", Excluded: "Node bmc is the cluster's BMC host, so it cannot also be one of its boards."},
			{NodeID: "na", Hostname: "na.test", Excluded: "Node na has not reported its architecture."},
		},
		Reach: runnerpools.DefaultReach(), EgressModes: runnerpools.EgressModes(), MaxMembers: 64, MaxMembersSentence: "at most 64",
	}}
	f.srv.SetRunnerPools(fv)
	w := f.do(t, http.MethodGet, newCandidatesPath, "", viewer)
	want, _ := json.Marshal(newRunnerPoolCandidates{NewPoolView: fv.np, Statements: ghapp.Statements()})
	if w.Code != http.StatusOK || !jsonEqual(t, w.Body.Bytes(), want) || fv.npCalls != 1 {
		t.Errorf("TC-1233-53 = %d %s, want %s", w.Code, w.Body, want)
	}
	// TC-1233-33, F-1233-96: the drawer's first GitHub line, why the App must
	// be private, and the private-group rule arrive before any discover, each
	// with GitHub's page.
	var got struct {
		Statements ghapp.SetupStatements `json:"statements"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	st := got.Statements
	if st.PrivateApp == "" || len(st.PrivateGroup) == 0 {
		t.Errorf("TC-1233-33 A3 statements %+v: want the private-App line and the private-group rules", st)
	}
	for _, d := range []ghapp.DocLink{st.PrivateAppDoc, st.PrivateGroupDoc} {
		if d.Title == "" || !strings.HasPrefix(d.URL, "https://docs.github.com/en/") {
			t.Errorf("F-1233-96 A3 statement link %+v: want a titled docs.github.com page", d)
		}
	}
	for _, key := range []string{`"candidates"`, `"reach"`, `"egressModes"`, `"maxMembers":64`, `"maxMembersSentence"`, `"statements"`} {
		if !strings.Contains(w.Body.String(), key) {
			t.Errorf("TC-1233-53 the answer has no %s", key)
		}
	}

	fv.npErr = errors.New("runnerpools: read the BMC host setting: database is locked")
	w = f.do(t, http.MethodGet, newCandidatesPath, "", viewer)
	if e := coded(t, w); w.Code != http.StatusInternalServerError || e.Code != codeRunnerPoolsFailed || strings.Contains(w.Body.String(), "candidates") {
		t.Errorf("TC-1233-53 a failure = %d %s, want 500 with no list", w.Code, w.Body)
	}
	recs := f.logs.withAttr("code", codeRunnerPoolsFailed)
	if len(recs) == 0 || recs[len(recs)-1].Level != slog.LevelError || !strings.Contains(attrs(recs[len(recs)-1])["err"], "database is locked") {
		t.Error("TC-1233-53 a failure: want an ERROR record with err")
	}
}
