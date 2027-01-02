package api

// TestRunnerPoolSetup_FunctionalDrawer (TC-1233-39, geekdojo/geekdojo-brain#1233)
// proves the deploy drawer's api calls, in the drawer's order, through the
// real routes and the real wiring: the real runnerpools.Service and
// *runnerpools.Grant over a real runnerpools.Store that the real catalogsync
// recorder recorded the runner-pool tile into, passed to ghapp.Service as
// its ghapp.Grants as main.go passes it; the real job runner with the pool's
// own workflows; and the same real secrets.Service, ghapp.Service and
// httptest GitHub as TestRunnerPoolSetup_Functional. The steps:
//
//  1. A3 new-pool candidates: the BMC host is excluded, and the
//     coordinator's node is not;
//  2. A1 tile discover with no installation ID: it finds the App's one
//     installation, and nothing is stored;
//  3. A1 preview of a group selection;
//  4. catalog install of the tile on the coordinator's node;
//  5. PUT bind with the discovered installation ID;
//  6. runner_pool.set_members, the coordinator's node among the members;
//  7. runner_pool.set_limit N, the number of nodes picked;
//  8. Status passes;
//  9. a public App is refused github_app_public on the tile discover and on
//     the app discover, and no entry is stored for it;
//  10. no response body or log record holds the key.
//
// TestRunnerPoolSetup_Functional then walks the pool page's path: drift,
// the keyless discover, confirm, and the public App on the PUT. Neither
// proves GitHub's real answers, which the bench case TC-1233-40 does. Both
// run in CI with the package's tests; to run them alone:
//
//	go test ./api/internal/api -run TestRunnerPoolSetup_Functional

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/oklog/ulid/v2"
)

// The drawer walk's cluster: the coordinator's node, a second compute node,
// the configured BMC host and a firewall.
const (
	drTile  = "github-runner-pool"
	drCoord = "n1"
	drNode  = "n2"
	drBMC   = "bmc-host"
	drFW    = "fw"
)

// drBMCHost is the configured BMC host setting, as bmcHostSetting reads
// bmc.host_node_id in main.
type drBMCHost struct{}

func (drBMCHost) Host(context.Context) (string, error) { return drBMC, nil }

func (drBMCHost) FormerHosts(context.Context) ([]string, error) { return nil, nil }

// drNoStarter fails the test if a runner is started: no step here reserves
// a board.
type drNoStarter struct{ t *testing.T }

func (s drNoStarter) Admit(context.Context, string, proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, error) {
	s.t.Error("a runner worker was admitted")
	return proto.RunnerWorkerAdmitAck{}, errors.New("test: no runner admissions")
}

func (s drNoStarter) Start(context.Context, runnerstart.Request) (runnerstart.Result, error) {
	s.t.Error("a runner was started")
	return runnerstart.Result{}, errors.New("test: no runner starts")
}

// drNoCleanup fails the test if a runner is released or retired: no step
// here reserves a board, so there is none to take down, and none is kept.
type drNoCleanup struct{ t *testing.T }

func (c drNoCleanup) Release(context.Context, string, string) (uint64, error) {
	c.t.Error("a runner was released")
	return 0, errors.New("test: no runner releases")
}

func (c drNoCleanup) Retire(context.Context, string, string) (uint64, error) {
	c.t.Error("a runner was retired")
	return 0, errors.New("test: no runner retires")
}

func (drNoCleanup) ResubmitKept(context.Context, string) error { return nil }

// drPoolTile is an available runner-pool tile, built as the catalog
// publishes one: the capability, the runnerPool block with a digest-pinned
// coordinator and worker for both architectures, and a compose running the
// coordinator image.
func drPoolTile() tileschema.BundleTile {
	pin := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	binding := func(image, c string) tileschema.ImageBinding {
		return tileschema.ImageBinding{Image: image + "@" + pin(c), Platforms: []tileschema.PlatformDigest{
			{Arch: "arm64", Digest: "sha256:" + strings.Repeat(c, 63) + "1"}, {Arch: "amd64", Digest: "sha256:" + strings.Repeat(c, 63) + "2"},
		}}
	}
	coordinator := binding("ghcr.io/geekdojo/runner-coordinator:1", "e")
	return tileschema.BundleTile{
		Tile: tileschema.Tile{ID: drTile, Name: "GitHub Actions runner pool", Tagline: "t", Description: "d",
			Collection: tileschema.CollectionEssentials, Arch: "both", ExposureDefault: "lan-only", RAMFloorMB: 256,
			Status: tileschema.StatusAvailable, Requires: []string{tileschema.CapabilityRunnerPool},
			RunnerPool: &tileschema.RunnerPool{Coordinator: coordinator, Worker: binding("ghcr.io/geekdojo/runner-worker:1", "c")}},
		Compose: "services:\n  coordinator:\n    image: " + coordinator.Image + "\n",
		Safety:  tileschema.SafetyFacts{Images: []string{coordinator.Image}},
	}
}

// drWire wires the runner pool as main does, over the fixture's stores: the
// pool store, the catalog that records the tile into it, the grant over
// both, the pool service on the fixture's job runner, and ghapp.Service over
// that grant, with the reservation ledger and holds as main wires them and
// no worker path. It answers the walk.
func drWire(t *testing.T, f *apiFixture) *suWalk {
	t.Helper()
	log := slog.New(f.logs)
	store, err := runnerpools.OpenStore(f.ctx, filepath.Join(t.TempDir(), "rasputin.db"), time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cat, err := catalogsync.New(t.TempDir(), stubVerifier{}, tileschema.Bundle{SchemaVersion: tileschema.ContractMajor, Version: 5,
		PublishedAt: "2027-01-01T00:00:00Z", Tiles: []tileschema.BundleTile{drPoolTile()}}, store)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetCatalogSync(cat, nil)
	grant, err := runnerpools.NewGrant(runnerpools.GrantDeps{Bindings: store, Pending: cat.PendingVersions, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	newID := func() string { return ulid.Make().String() }
	holds, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: f.appsStore, BMC: drBMCHost{}, Grant: grant,
		Stop: noStops{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := runnerpools.NewLedger(runnerpools.LedgerDeps{Store: store, Held: holds, NewID: newID, Now: time.Now,
		Hold: time.Second, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := runnerpools.New(runnerpools.Deps{Store: store, Apps: f.appsStore, Nodes: f.inv, BMC: drBMCHost{},
		Workers: runnerpools.NoWorkerPath{}, Grant: grant, Jobs: f.runner, JobStatus: f.jobsStore, Ledger: ledger,
		Cleanup: drNoCleanup{t}, Starter: drNoStarter{t}, NewID: newID, Now: time.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range runnerpools.Workflows(svc) {
		f.runner.Register(w)
	}
	f.srv.SetRunnerPools(svc)
	now := time.Now().UTC()
	for _, n := range []proto.Node{
		{ID: drCoord, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: drNode, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: drBMC, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: drFW, Role: proto.RoleFirewall, Architecture: "arm64"},
	} {
		n.Hostname, n.FirstSeen, n.LastSeen = n.ID+".test", now, now
		if err := f.inv.Insert(f.ctx, &n); err != nil {
			t.Fatal(err)
		}
	}
	return newSuWalk(t, f, grant)
}

// runJob submits kind with spec through POST /api/jobs and answers the
// finished job.
func (w *suWalk) runJob(kind string, spec map[string]any) *jobs.Job {
	w.t.Helper()
	code, b := w.call(http.MethodPost, "/api/jobs", map[string]any{"kind": kind, "spec": spec})
	var j jobs.Job
	if err := json.Unmarshal(b, &j); code != http.StatusCreated || err != nil {
		w.t.Fatalf("%s = %d %s", kind, code, b)
	}
	return w.f.job(w.t, j.ID)
}

func TestRunnerPoolSetup_FunctionalDrawer(t *testing.T) {
	f := newAPIFixture(t)
	w := drWire(t, f)
	tileDiscover := "/api/catalog/" + drTile + "/runner-pool/github-app/discover"
	keyed := func(extra map[string]any) map[string]any {
		out := map[string]any{"clientId": suClientID, "privateKey": w.keyPEM}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	selection := map[string]any{"scope": "organization", "privateRunnerGroupId": suGroup, "scaleSetName": "rp"}

	// 1. A3: the BMC host and the firewall are excluded; the coordinator's
	// node and the other compute node are not.
	code, b := w.call(http.MethodGet, "/api/runner-pool/candidates", nil)
	var np runnerpools.NewPoolView
	if err := json.Unmarshal(b, &np); code != http.StatusOK || err != nil {
		t.Fatalf("step 1: %d %s", code, b)
	}
	excluded := map[string]string{}
	for _, c := range np.Candidates {
		excluded[c.NodeID] = c.Excluded
	}
	if len(excluded) != 4 || excluded[drCoord] != "" || excluded[drNode] != "" || !strings.Contains(excluded[drBMC], "BMC host") ||
		excluded[drFW] == "" {
		t.Fatalf("step 1: exclusions %q", excluded)
	}

	// 2. A1 with no installation ID finds the App's one installation, and
	// stores nothing.
	d := w.discover(tileDiscover, keyed(nil))
	if d.InstallationID != suInstall || d.Scope != "organization" || d.Found != "organization_with_runner_groups" ||
		len(d.RunnerGroups) != 1 || d.RunnerGroups[0].ID != suGroup || d.Preview != nil {
		t.Fatalf("step 2: %+v", d)
	}

	// 3. A1 previews the selection.
	d = w.discover(tileDiscover, keyed(selection))
	if d.Preview == nil || d.PreviewRefusal != nil || len(d.Preview.Members) != 2 || d.Preview.Members[0].FullName != "octo-org/api" {
		t.Fatalf("step 3: %+v", d.Preview)
	}

	// 4. Catalog install on the coordinator's node; discovery stored nothing
	// for it.
	code, b = w.call(http.MethodPost, "/api/catalog/"+drTile+"/install", map[string]any{"targetNode": drCoord})
	var app struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(b, &app); code != http.StatusCreated || err != nil || app.ID == "" {
		t.Fatalf("step 4: %d %s", code, b)
	}
	if w.stored(app.ID) || w.status(app.ID).Bound {
		t.Fatal("step 4: discovery stored a binding")
	}

	// 5. PUT with the discovered installation ID.
	put := keyed(selection)
	put["installationId"], put["acknowledgeResidualPrivilege"] = d.InstallationID, true
	if code, b := w.call(http.MethodPut, "/api/apps/"+app.ID+"/runner-pool/github-app", put); code != http.StatusOK {
		t.Fatalf("step 5: %d %s", code, b)
	}
	if !w.stored(app.ID) {
		t.Fatal("step 5: no binding stored")
	}

	// 6. and 7. set_members with the coordinator's node, then set_limit to
	// the number of nodes picked.
	picked := []string{drCoord, drNode}
	if j := w.runJob(runnerpools.SetMembersKind, map[string]any{"appId": app.ID, "arch": "arm64", "nodeIds": picked}); j.Status != jobs.StatusSucceeded {
		t.Fatalf("step 6: %s %s", j.Status, j.Error)
	}
	if j := w.runJob(runnerpools.SetLimitKind, map[string]any{"appId": app.ID, "maxRunning": len(picked)}); j.Status != jobs.StatusSucceeded {
		t.Fatalf("step 7: %s %s", j.Status, j.Error)
	}
	code, b = w.call(http.MethodGet, "/api/apps/"+app.ID+"/runner-pool", nil)
	var v runnerpools.View
	if err := json.Unmarshal(b, &v); code != http.StatusOK || err != nil {
		t.Fatalf("steps 6 and 7: the pool = %d %s", code, b)
	}
	members := map[string]bool{}
	for _, m := range v.Members {
		members[m.NodeID] = true
	}
	if len(members) != 2 || !members[drCoord] || !members[drNode] || v.Arch != "arm64" || v.MaxRunning != len(picked) || !v.Grant.Granted {
		t.Fatalf("steps 6 and 7: the pool %+v", v)
	}

	// 8. Status passes.
	if s := w.status(app.ID); !s.Bound || s.Check == nil || !s.Check.OK || s.RunsOn.Private != "rp" {
		t.Fatalf("step 8: %+v", s)
	}

	// 9. A public App is refused on both discover routes, and nothing is
	// stored for it.
	w.gh.set(func(g *suGitHub) { g.public = true })
	if code, b := w.call(http.MethodPost, tileDiscover, keyed(nil)); !refusedPublic(code, b) {
		t.Errorf("step 9, the tile discover: %d %s", code, b)
	}
	code, b = w.call(http.MethodPost, "/api/catalog/"+drTile+"/install", map[string]any{"targetNode": drCoord, "name": "runners-b"})
	var second struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(b, &second); code != http.StatusCreated || err != nil || second.ID == "" {
		t.Fatalf("step 9, the second install: %d %s", code, b)
	}
	keyedID := keyed(nil)
	keyedID["installationId"] = suInstall
	if code, b := w.call(http.MethodPost, "/api/apps/"+second.ID+"/runner-pool/github-app/discover", keyedID); !refusedPublic(code, b) {
		t.Errorf("step 9, the app discover: %d %s", code, b)
	}
	if w.stored(second.ID) || w.status(second.ID).Bound {
		t.Error("step 9: a public App's entry was stored")
	}

	// 10. No body or log record holds the key.
	w.noSecretReached("step 10")
}
