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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/appsecret"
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
// that grant, with the reservation ledger and holds as main wires them (the
// holds also answer what runs on each node in GET /api/nodes) and no worker
// path. It answers the walk.
func drWire(t *testing.T, f *apiFixture) *suWalk {
	t.Helper()
	return drWireWith(t, f, drBMCHost{})
}

// drWireWith is drWire over the BMC host setting bmc.
func drWireWith(t *testing.T, f *apiFixture, bmc runnerpools.BMCHost) *suWalk {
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
	holds, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: f.appsStore, BMC: bmc, Grant: grant,
		Stop: noStops{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := runnerpools.NewLedger(runnerpools.LedgerDeps{Store: store, Held: holds, NewID: newID, Now: time.Now,
		Hold: time.Second, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := runnerpools.New(runnerpools.Deps{Store: store, Apps: f.appsStore, Nodes: f.inv, BMC: bmc,
		Workers: runnerpools.NoWorkerPath{}, Grant: grant, Jobs: f.runner, JobStatus: f.jobsStore, Ledger: ledger,
		Cleanup: drNoCleanup{t}, Starter: drNoStarter{t}, NewID: newID, Now: time.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range runnerpools.Workflows(svc) {
		f.runner.Register(w)
	}
	f.srv.SetRunnerPools(svc)
	f.srv.SetNodeClaims(holds)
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

// TestRunnerPoolDrawer_Functional (TC-1233-63 and TC-1233-64,
// geekdojo/geekdojo-brain#1233) walks the deploy drawer in the pinned
// headless Chrome, over the built console export served by the api's real
// Server.Handler() at the fixture's allowed origin (drOrigin), on the same wiring as
// TestRunnerPoolSetup_FunctionalDrawer plus the real app.deploy workflow and
// a fake node agent that answers it. The walk opens /app-catalog, clicks the
// runner pool tile, clicks ALL, pastes the client ID and the key, waits for
// the scope box, and clicks DEPLOY once. It proves:
//
//   - TC-1233-63: the drawer reaches its done state; through the api the
//     binding is stored, the pool's members and limit equal the N nodes
//     picked, and the deploy job succeeded; the key is in no DOM snapshot,
//     response body or log record; no discover left before both fields were
//     filled.
//   - TC-1233-64: with the BMC host setting failing from after the node list
//     was read and the install answered, DEPLOY stops at SET THE NODES with
//     the api's sentence; no set_limit or deploy job exists, the pool has no
//     members and a limit of 0, and the coordinator was never started. With the setting fixed, one
//     RETRY reaches done, and the api saw exactly one PUT of the binding.
//
// It proves neither GitHub's real answers (the bench's TC-1233-40) nor a
// real node's deploy. The session is a console session the fixture creates,
// as every test in this package gets one (apiFixture.authenticate), set in
// the browser as its __Host- cookie; it never signs in. Run it:
//
//	(cd ui && npm ci && npm run build)
//	RASPUTIN_CONSOLE_FUNCTIONAL=1 RASPUTIN_CONSOLE_UI_DIR=$PWD/ui/out \
//	RASPUTIN_IDENTITY_HOME=<install-identity.sh's home> \
//	go test ./api/internal/api -run '^TestRunnerPoolDrawer_Functional' -v
//
// RASPUTIN_CONSOLE_FUNCTIONAL=required (what CI sets) turns a missing export
// or browser into a failure.
func TestRunnerPoolDrawer_Functional(t *testing.T) {
	dir, _ := consoleExport(t)
	t.Run("TC-1233-63 one DEPLOY reaches done", func(t *testing.T) {
		d := newDrawerWalk(t, dir)
		d.open()
		d.fill()
		d.clickButton("DEPLOY")
		d.waitFor(`document.querySelector('[data-panel="done"]') !== null`, "the done state")
		d.snapshot("done")
		d.assertDeployed()
		if n := d.puts(); n != 1 {
			t.Errorf("the api saw %d PUTs of the binding, want 1", n)
		}
		d.noKeyAnywhere()
	})
	t.Run("TC-1233-64 a failed step and one RETRY", func(t *testing.T) {
		d := newDrawerWalk(t, dir)
		d.open()
		d.fill()
		// F-1233-56: the setting fails after the node list was read, and
		// after the install, which reads it for the coordinator rule (#781):
		// it goes down once the install has answered, before the browser
		// sees that answer, so step 3 is the first step to read it.
		d.rec.mu.Lock()
		d.rec.afterInstall = func() { d.bmc.down.Store(true) }
		d.rec.mu.Unlock()
		d.clickButton("DEPLOY")
		d.waitFor(`document.querySelector('[data-step="members"][data-state="failed"]') !== null`, "SET THE NODES failed")
		d.snapshot("stopped")
		why := d.eval(`document.querySelector('[data-step="members"] [data-why]')?.textContent ?? ''`)
		if why != msgBMCHostUnreadForWalk {
			t.Errorf("step 3 says %q, want the api's %q", why, msgBMCHostUnreadForWalk)
		}
		app := d.appID()
		for _, kind := range []string{runnerpools.SetLimitKind, "app.deploy"} {
			js, err := d.f.jobsStore.ListAllJobsByKind(d.f.ctx, kind)
			if err != nil || len(js) != 0 {
				t.Errorf("a %s job exists after step 3 failed: %d %v", kind, len(js), err)
			}
		}
		if v := d.pool(app); len(v.Members) != 0 || v.MaxRunning != 0 {
			t.Errorf("after step 3 failed the pool has %d members and limit %d", len(v.Members), v.MaxRunning)
		}
		if n := len(d.deploys); n != 0 {
			t.Errorf("the coordinator was started %d times", n)
		}
		d.bmc.down.Store(false)
		d.clickButton("↻ RETRY FROM SET THE NODES")
		d.waitFor(`document.querySelector('[data-panel="done"]') !== null`, "the done state after RETRY")
		d.snapshot("done")
		d.assertDeployed()
		if n := d.puts(); n != 1 {
			t.Errorf("the api saw %d PUTs of the binding, want exactly 1", n)
		}
		d.noKeyAnywhere()
	})
}

// drHoldEnv names a directory for a held walk: set, TestRunnerPoolDrawer_Hold
// opens the drawer's fixture in a visible Chrome for Testing window for a
// person to walk, and writes the fake GitHub App's client ID and key there.
const drHoldEnv = "RASPUTIN_DRAWER_WALK_HOLD"

// TestRunnerPoolDrawer_Hold is not a test: it holds the walk's fixture (the
// real api and console export over the fake GitHub, the fake node agents
// and the fixture's console session) open in a visible Chrome for Testing
// window, at drOrigin/app-catalog, until that window is closed, so a person
// can walk the drawer and the pool page. The fake GitHub App's client ID is
// in $RASPUTIN_DRAWER_WALK_HOLD/client-id.txt and its throwaway key in
// key.pem there, to paste or drop onto the key field. Every compute node's
// agent answers, so any coordinator deploys. Run it:
//
//	(cd ui && npm ci && npm run build)
//	RASPUTIN_CONSOLE_FUNCTIONAL=1 RASPUTIN_CONSOLE_UI_DIR=$PWD/ui/out \
//	RASPUTIN_IDENTITY_HOME=<install-identity.sh's home> RASPUTIN_DRAWER_WALK_HOLD=<dir> \
//	go test ./api/internal/api -run '^TestRunnerPoolDrawer_Hold$' -v -timeout 0
func TestRunnerPoolDrawer_Hold(t *testing.T) {
	out := os.Getenv(drHoldEnv)
	if out == "" {
		t.Skip("set " + drHoldEnv + "=<dir> to hold the drawer walk open for a person")
	}
	dir, _ := consoleExport(t)
	d := newDrawerWalkOn(t, dir, []string{drCoord, drNode, drBMC}, chromedp.Flag("headless", false),
		chromedp.WindowSize(1400, 1000))
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"client-id.txt": suClientID + "\n", "key.pem": d.w.keyPEM} {
		if err := os.WriteFile(filepath.Join(out, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.tab.visit(t, drOrigin+"/app-catalog", nil)
	t.Logf("walk %s/app-catalog in the window that opened; the client ID and key are in %s; close the window to stop", drOrigin, out)
	<-d.tab.ctx.Done()
}

// msgBMCHostUnreadForWalk is the sentence runnerpools answers when the BMC
// host setting cannot be read (candidates.go msgBMCHostUnread), as the
// drawer must show it.
const msgBMCHostUnreadForWalk = "The boards were not changed, because the cluster's BMC host setting could not be read. Try again; the api log names the cause."

// drOrigin is the origin the walk visits: the one the fixture's origin
// allowlist holds (apiFixture's auth.Config RPOrigins), so the api's Origin
// checks run and pass as they do for the console on a cluster.
const (
	drHost   = "localhost:3000"
	drOrigin = "http://" + drHost
)

// drSwitchBMC is the BMC host setting, readable until down is set.
type drSwitchBMC struct{ down atomic.Bool }

func (b *drSwitchBMC) Host(context.Context) (string, error) {
	if b.down.Load() {
		return "", errors.New("test: the BMC host setting store is failing")
	}
	return drBMC, nil
}

// FormerHosts is the former-host list (#781), kept in the same failing
// store: down fails it too, and otherwise no node was ever moved off.
func (b *drSwitchBMC) FormerHosts(context.Context) ([]string, error) {
	if b.down.Load() {
		return nil, errors.New("test: the BMC host setting store is failing")
	}
	return nil, nil
}

// drRecorder records what the browser sent the api: the order of discovers
// and whether each carried both fields (never the values), the binding PUTs,
// and every response body, for the needle search. A websocket upgrade passes
// through unrecorded.
type drRecorder struct {
	next http.Handler

	mu        sync.Mutex
	discovers []bool // each discover: did it carry a client ID and a key
	puts      int
	bodies    []string
	// afterInstall, when set, runs once a catalog install has answered 2xx
	// and before that answer reaches the browser.
	afterInstall func()
}

func (r *drRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Upgrade") != "" {
		r.next.ServeHTTP(w, req)
		return
	}
	if req.Body != nil && strings.HasPrefix(req.URL.Path, "/api/") {
		raw, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(raw))
		r.mu.Lock()
		if strings.HasSuffix(req.URL.Path, "/github-app/discover") {
			var b struct {
				ClientID   string `json:"clientId"`
				PrivateKey string `json:"privateKey"`
			}
			_ = json.Unmarshal(raw, &b)
			r.discovers = append(r.discovers, b.ClientID != "" && b.PrivateKey != "")
		}
		if req.Method == http.MethodPut && strings.HasSuffix(req.URL.Path, "/runner-pool/github-app") {
			r.puts++
		}
		r.mu.Unlock()
	}
	rec := httptest.NewRecorder()
	r.next.ServeHTTP(rec, req)
	r.mu.Lock()
	r.bodies = append(r.bodies, rec.Body.String())
	after := r.afterInstall
	if after != nil && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/install") && rec.Code/100 == 2 {
		r.afterInstall = nil
	} else {
		after = nil
	}
	r.mu.Unlock()
	if after != nil {
		after()
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// drawerWalk is one browser walk of the drawer over its own api.
type drawerWalk struct {
	t       *testing.T
	f       *apiFixture
	w       *suWalk
	bmc     *drSwitchBMC
	rec     *drRecorder
	tab     *walkTab
	deploys chan proto.AppDeployCmd
	doms    map[string]string
}

func newDrawerWalk(t *testing.T, dir string, opts ...chromedp.ExecAllocatorOption) *drawerWalk {
	t.Helper()
	return newDrawerWalkOn(t, dir, []string{drCoord}, opts...)
}

// newDrawerWalkOn is newDrawerWalk with the agents of nodes answering.
func newDrawerWalkOn(t *testing.T, dir string, nodes []string, opts ...chromedp.ExecAllocatorOption) *drawerWalk {
	t.Helper()
	f := newAPIFixture(t)
	f.srv.SetUIDir(dir)
	bmc := &drSwitchBMC{}
	w := drWireWith(t, f, bmc)
	d := &drawerWalk{t: t, f: f, w: w, bmc: bmc, doms: map[string]string{}, deploys: make(chan proto.AppDeployCmd, 16)}
	drDeployOn(t, f, nodes, d.deploys)

	d.rec = &drRecorder{next: f.srv.Handler()}
	srv := httptest.NewServer(d.rec)
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Chrome reaches drOrigin at the test server; nothing listens on its port.
	browser := startWalkBrowser(t, consoleFuncEnv, append([]chromedp.ExecAllocatorOption{
		chromedp.Flag("host-resolver-rules", "MAP "+drHost+" 127.0.0.1:"+port)}, opts...)...)
	d.tab = newWalkTab(t, browser, "")
	// The fixture's console session, as the browser holds it after sign-in.
	// localhost is a secure context, so the browser keeps and sends a
	// Secure __Host- cookie over its plain HTTP.
	if _, err := chromedp.Call(d.tab.ctx, network.SetCookie, network.SetCookieParams{Name: w.c.Name, Value: w.c.Value,
		URL: drOrigin + "/", Path: "/", Secure: new(true), HTTPOnly: new(true),
		SameSite: network.CookieSameSiteLax}); err != nil {
		t.Fatalf("set the session cookie: %v", err)
	}
	return d
}

// drDeployOn registers the real app.deploy workflow and answers each node's
// agent subjects as a healthy agent: the volumes check and the pull every
// compose change makes first, and the deploy, which it reports on deploys.
func drDeployOn(t *testing.T, f *apiFixture, nodes []string, deploys chan<- proto.AppDeployCmd) {
	t.Helper()
	seed, err := appsecret.NewSeed(bytes.Repeat([]byte{7}, appsecret.SeedLen), appsecret.DerivationVersion)
	if err != nil {
		t.Fatal(err)
	}
	src, err := appsecret.NewHKDFSource(seed)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := apps.DeployWorkflow(f.appsStore, f.inv, f.nc, nil, src, apps.AppIdentity{}, testPlatformValues(t), testSSOClients(t, f.appsStore))
	if err != nil {
		t.Fatal(err)
	}
	f.runner.Register(wf)
	answer := func(subject string, ack func(m *nats.Msg) any) {
		sub, err := f.nc.Subscribe(subject, func(m *nats.Msg) {
			b, _ := json.Marshal(ack(m))
			_ = m.Respond(b)
		})
		if err != nil {
			t.Fatalf("agent %s: %v", subject, err)
		}
		t.Cleanup(func() { _ = sub.Unsubscribe() })
	}
	for _, node := range nodes {
		answer(proto.AppVolumesCheckSubject(node), func(*nats.Msg) any {
			return proto.AppVolumesCheckAck{OK: true, Declared: []string{}, Dropped: []proto.AppDroppedVolume{}}
		})
		answer(proto.AppPullSubject(node), func(*nats.Msg) any { return proto.AppPullAck{OK: true} })
		answer(proto.AppDeploySubject(node), func(m *nats.Msg) any {
			var cmd proto.AppDeployCmd
			_ = json.Unmarshal(m.Data, &cmd)
			select {
			case deploys <- cmd:
			default: // a held walk deploys as often as the owner clicks
			}
			return proto.AppDeployAck{OK: true, Status: proto.AppStatusRunning}
		})
	}
}

// eval answers the string expression js in the page.
func (d *drawerWalk) eval(js string) string {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(d.tab.ctx, walkStepTimeout)
	defer cancel()
	out, err := chromedp.Run(ctx, chromedp.Evaluate[string](js))
	if err != nil {
		d.t.Fatalf("evaluate %s: %v", js, err)
	}
	return out
}

// waitFor waits until the boolean expression js holds in the page. The
// bound is walkStepTimeout, which decides no outcome: a fact the page never
// reaches fails, naming what.
func (d *drawerWalk) waitFor(js, what string) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(d.tab.ctx, walkStepTimeout)
	defer cancel()
	if _, err := chromedp.Run(ctx, chromedp.Poll[bool](js, chromedp.WithPollingMutation())); err != nil {
		d.t.Fatalf("the drawer never reached %s: %v\n%s", what, err, d.eval(`document.body.innerText`))
	}
}

// clickButton clicks the enabled button whose text is label.
func (d *drawerWalk) clickButton(label string) {
	d.t.Helper()
	q, _ := json.Marshal(label)
	find := `[...document.querySelectorAll('button')].find((b) => b.textContent.trim() === ` + string(q) + ` && !b.disabled)`
	d.waitFor(find+` !== undefined`, label+" enabled")
	d.eval(`(() => { ` + find + `.click(); return ''; })()`)
}

// paste pastes text into the field labelled label, as the browser fires a
// paste from the clipboard.
func (d *drawerWalk) paste(label, text string) {
	d.t.Helper()
	l, _ := json.Marshal(`[aria-label="` + label + `"]`)
	v, _ := json.Marshal(text)
	d.eval(`(() => { const el = document.querySelector(` + string(l) + `); el.focus(); const dt = new DataTransfer();
dt.setData('text/plain', ` + string(v) + `);
el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true })); return ''; })()`)
}

// snapshot keeps the DOM, with every field's value, for the needle search.
func (d *drawerWalk) snapshot(name string) {
	d.t.Helper()
	d.doms[name] = d.eval(`document.documentElement.outerHTML + '\n' +
[...document.querySelectorAll('input, textarea')].map((e) => e.value).join('\n')`)
}

// open loads the catalog and opens the runner pool tile's drawer.
func (d *drawerWalk) open() {
	d.t.Helper()
	d.tab.visit(d.t, drOrigin+"/app-catalog", nil)
	d.waitFor(`document.querySelector('button[aria-label="Install GitHub Actions runner pool"]') !== null`, "the catalog's tile")
	d.eval(`(() => { document.querySelector('button[aria-label="Install GitHub Actions runner pool"]').click(); return ''; })()`)
	d.waitFor(`(() => { const a = document.querySelector('[aria-label="ALL ARM64"]'); return !!a && !a.disabled; })()`, "the node list")
	d.snapshot("opened")
}

// fill checks the coordinator defaults to n1 and cannot be the BMC host,
// clicks ALL, pastes the client ID and then the key, and waits for the scope
// box and an enabled DEPLOY. No discover may leave before the key. (The
// fixture's nodes all joined at one instant, so the catalog's default target
// alone would be the first by ID, the BMC host; the drawer's default passes
// over it.)
func (d *drawerWalk) fill() {
	d.t.Helper()
	if got := d.eval(`document.querySelector('[aria-label="Coordinator node"]').value`); got != drCoord {
		d.t.Errorf("the coordinator defaults to %q, want %q: never the BMC host %q", got, drCoord, drBMC)
	}
	// The BMC host is listed and cannot take the coordinator, with A3's
	// coordinatorExclusion, the sentence the catalog install refuses with.
	if got := d.eval(`(() => { const o = [...document.querySelector('[aria-label="Coordinator node"]').options].find((o) => o.value === '` + drBMC + `');
return (o ? String(o.disabled) : 'absent') + '|' + (document.querySelector('[data-coordinator-refused="` + drBMC + `"]')?.textContent ?? ''); })()`); got != "true|Node "+drBMC+" is the cluster's BMC host, so the runner pool's coordinator cannot run on it." {
		d.t.Errorf("the BMC host's coordinator option reads %q", got)
	}
	d.eval(`(() => { document.querySelector('[aria-label="ALL ARM64"]').click(); return ''; })()`)
	d.paste("Client ID", suClientID)
	d.snapshot("client ID")
	d.rec.mu.Lock()
	early := len(d.rec.discovers)
	d.rec.mu.Unlock()
	if early != 0 {
		d.t.Errorf("%d discovers left before the key was pasted", early)
	}
	d.paste("Private key", d.w.keyPEM)
	d.waitFor(`(() => { const s = document.querySelector('[data-panel="scope"]'); return !!s && s.textContent.includes('octo-org/api'); })()`, "the scope box")
	d.waitFor(`[...document.querySelectorAll('button')].some((b) => b.textContent.trim() === 'DEPLOY' && !b.disabled)`, "an enabled DEPLOY")
	d.snapshot("filled")
	d.rec.mu.Lock()
	defer d.rec.mu.Unlock()
	for i, both := range d.rec.discovers {
		if !both {
			d.t.Errorf("discover %d left without both the client ID and the key", i+1)
		}
	}
}

// appID is the one app the walk added.
func (d *drawerWalk) appID() string {
	d.t.Helper()
	list, err := d.f.appsStore.List(d.f.ctx)
	if err != nil || len(list) != 1 {
		d.t.Fatalf("apps = %d %v, want the one the drawer added", len(list), err)
	}
	return list[0].ID
}

// pool reads the app's pool view through the api.
func (d *drawerWalk) pool(app string) runnerpools.View {
	d.t.Helper()
	code, b := d.w.call(http.MethodGet, "/api/apps/"+app+"/runner-pool", nil)
	var v runnerpools.View
	if err := json.Unmarshal(b, &v); code != http.StatusOK || err != nil {
		d.t.Fatalf("the pool = %d %s", code, b)
	}
	return v
}

// assertDeployed checks through the api what done means: the binding
// stored, the members and limit equal to the two nodes ALL picked (the BMC
// host and the firewall are not pickable), and the deploy job succeeded.
func (d *drawerWalk) assertDeployed() {
	d.t.Helper()
	app := d.appID()
	if !d.w.stored(app) || !d.w.status(app).Bound {
		d.t.Error("no binding is stored")
	}
	v := d.pool(app)
	members := map[string]bool{}
	for _, m := range v.Members {
		members[m.NodeID] = true
	}
	if len(members) != 2 || !members[drCoord] || !members[drNode] || v.MaxRunning != 2 {
		d.t.Errorf("the pool has members %v and limit %d, want n1 and n2 and 2", members, v.MaxRunning)
	}
	js, err := d.f.jobsStore.ListAllJobsByKind(d.f.ctx, "app.deploy")
	if err != nil || len(js) != 1 || js[0].Status != jobs.StatusSucceeded {
		d.t.Errorf("deploy jobs = %d %v", len(js), err)
	}
	if n := len(d.deploys); n != 1 {
		d.t.Errorf("the coordinator was started %d times, want 1", n)
	}
	if got := d.eval(`document.querySelector('[data-panel="done"]')?.textContent ?? ''`); !strings.Contains(got, "2 arm64 nodes, up to 2 jobs at once.") {
		d.t.Errorf("the done state says %q", got)
	}
}

// puts is the number of binding PUTs the api saw.
func (d *drawerWalk) puts() int {
	d.rec.mu.Lock()
	defer d.rec.mu.Unlock()
	return d.rec.puts
}

// noKeyAnywhere fails when the key's needle is in a DOM snapshot, a
// response body or a log record.
func (d *drawerWalk) noKeyAnywhere() {
	d.t.Helper()
	for name, dom := range d.doms {
		if strings.Contains(dom, d.w.needle) {
			d.t.Errorf("the key is in the DOM at %s", name)
		}
	}
	d.rec.mu.Lock()
	d.w.bodies = append(d.w.bodies, d.rec.bodies...)
	d.rec.mu.Unlock()
	d.w.noSecretReached("the drawer walk")
}
