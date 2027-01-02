package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// fakeNodeClaims is the runner-pool holds for the api's tests
// (geekdojo/geekdojo-brain#1229): it records the capabilities it receives
// and, as the real service does, sets a running list only for apps.read.
type fakeNodeClaims struct {
	updater.PoolHolds
	mu      sync.Mutex
	caps    []authz.Set
	running []proto.NodeWorkload
	busy    map[string]runnerpools.BoardUse
	err     error
	busyErr error
}

func (f *fakeNodeClaims) ApplyRunning(_ context.Context, caps authz.Set, nodes []*proto.Node) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.caps = append(f.caps, caps)
	if !caps.HasOp(authz.OperationNamed("apps.read")) {
		return nil
	}
	if f.err != nil {
		for _, n := range nodes {
			n.Running = f.running // a partial write the handler must drop
		}
		return f.err
	}
	for _, n := range nodes {
		n.Running = f.running
	}
	return nil
}

func (f *fakeNodeClaims) Busy(context.Context, []string) (map[string]runnerpools.BoardUse, error) {
	return f.busy, f.busyErr
}

// BMCHostRefusals answers no coordinator anywhere
// (geekdojo/geekdojo-brain#1233; the real rule is tested in bmc_coordinator_1233_test.go).
func (f *fakeNodeClaims) BMCHostRefusals(context.Context, []string) (map[string]string, error) {
	return nil, nil
}

// CoordinatorRefusal answers that no node is the BMC host.
func (f *fakeNodeClaims) CoordinatorRefusal(context.Context, string) (string, error) {
	return "", nil
}

func (f *fakeNodeClaims) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.caps)
}

func insertNodes(t *testing.T, f *apiFixture, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := f.inv.Insert(f.ctx, &proto.Node{ID: id, Role: proto.RoleCompute, Architecture: "arm64", Hostname: id + ".test",
			FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
}

// TC-1229-55: GET /api/nodes carries running for apps.read; GET
// /api/nodes/{id} is unchanged.
func TestNodesRunning_TC1229_55(t *testing.T) {
	f := newAPIFixture(t)
	insertNodes(t, f, "c6")
	admin := f.authenticate(t)
	list := func(c *http.Cookie) string {
		w := f.do(t, http.MethodGet, "/api/nodes", "", c)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/nodes = %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	get := func() string { return f.do(t, http.MethodGet, "/api/nodes/c6", "", admin).Body.String() }
	mainList, mainGet := list(admin), get()
	if strings.Contains(mainList, "running") {
		t.Fatalf("TC-1229-55 unwired body has running: %s", mainList)
	}
	fc := &fakeNodeClaims{running: []proto.NodeWorkload{{Kind: proto.NodeWorkloadApp, AppID: "a1", Name: "gitea"},
		{Kind: proto.NodeWorkloadRunnerPool, AppID: "a2", Name: "ci-runners", JobRunning: true}}}
	f.srv.SetNodeClaims(fc)
	var nodes []proto.Node
	if err := json.Unmarshal([]byte(list(admin)), &nodes); err != nil || len(nodes) != 1 || len(nodes[0].Running) != 2 || !nodes[0].Running[1].JobRunning {
		t.Errorf("TC-1229-55 apps.read: %+v, %v", nodes, err)
	}
	if !fc.caps[0].HasOp(authz.OperationNamed("apps.read")) {
		t.Error("TC-1229-55 the admin's capabilities were not passed")
	}
	// A principal without apps.read, straight to the handler (no built-in
	// role reads nodes without reading apps): the holds get its
	// capabilities, and the body is today's.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Sub: "s-no-apps", Name: "n"}))
	f.srv.handleListNodes(w, req)
	if w.Body.String() != mainList || fc.caps[1].HasOp(authz.OperationNamed("apps.read")) {
		t.Errorf("TC-1229-55 without apps.read: %s, caps %v", w.Body, fc.caps[1])
	}
	fc.err = errors.New("database is locked")
	if got := list(admin); got != mainList {
		t.Errorf("TC-1229-55 a failed read: %s, want today's body", got)
	}
	var warns int
	for _, r := range f.records(slog.LevelWarn, "what runs on each node could not be read") {
		if a := attrs(r); a["event"] == "node_running_unread" && a["component"] == "api" {
			warns++
		}
	}
	if warns != 1 {
		t.Errorf("TC-1229-55 %d node_running_unread WARNs, want 1", warns)
	}
	before := fc.calls()
	if got := get(); got != mainGet || fc.calls() != before {
		t.Errorf("TC-1229-55 GET /api/nodes/{id} changed (%s) or called the holds", got)
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "proto", "inventory.go"))
	if err != nil {
		t.Fatal(err)
	}
	// The field's comment, as one line of prose.
	code := string(src)
	end := strings.Index(code, "\tRunning []NodeWorkload")
	start := strings.LastIndex(code[:end], "\t// Running is")
	comment := strings.Join(strings.Fields(strings.ReplaceAll(code[start:end], "//", "")), " ")
	for _, want := range []string{`never "nothing runs here"`, "GET /api/nodes/{id}", "on the bus", "without apps.read", "a read that failed"} {
		if !strings.Contains(comment, want) {
			t.Errorf("TC-1229-55 the Running field comment does not name %q", want)
		}
	}
}

// TC-1229-39 (i): GET /api/bmc/config warns about each board running a
// pool's CI job; bmc.read is enough, and a failed read omits the field.
func TestBMCConfig_TC1229_39_HostJobWarnings(t *testing.T) {
	f := newAPIFixture(t)
	insertNodes(t, f, "x", "y")
	viewer := f.authenticateAs(t, "s-viewer", "viewer", "viewer") // bmc.read is enough
	body := func() map[string]any {
		w := f.do(t, http.MethodGet, "/api/bmc/config", "", viewer)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/bmc/config = %d %s", w.Code, w.Body)
		}
		var m map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	if _, ok := body()["hostJobWarnings"]; ok {
		t.Error("TC-1229-42 unwired: hostJobWarnings present")
	}
	fc := &fakeNodeClaims{busy: map[string]runnerpools.BoardUse{"x": {PoolID: "p", Phase: "started"}}}
	f.srv.SetNodeClaims(fc)
	w, _ := body()["hostJobWarnings"].(map[string]any)
	if len(w) != 1 || w["x"] != "Making x the BMC host ends the CI job running on it now. GitHub marks that job failed, which can take about 10 minutes." {
		t.Errorf("TC-1229-39(i) warnings %v", w)
	}
	fc.busy = nil
	if _, ok := body()["hostJobWarnings"]; ok {
		t.Error("TC-1229-39(i) no busy board: hostJobWarnings present")
	}
	fc.busyErr = errors.New("database is locked")
	if _, ok := body()["hostJobWarnings"]; ok {
		t.Error("TC-1229-39(i) a failed read: hostJobWarnings present")
	}
}

// TC-1229-42 (the api): with the real holds and no app or BMC host set,
// GET /api/nodes for apps.read is main's body plus "running":[]; with an app set,
// the only added key is running with an app entry. GET /api/bmc/config has
// no warnings.
func TestNodesRunning_TC1229_42_NoPool(t *testing.T) {
	f := newAPIFixture(t)
	insertNodes(t, f, "c6")
	admin := f.authenticate(t)
	mainList := f.do(t, http.MethodGet, "/api/nodes", "", admin).Body.String()
	mainBMC := f.do(t, http.MethodGet, "/api/bmc/config", "", admin).Body.String()
	store, err := runnerpools.OpenStore(f.ctx, filepath.Join(f.dir, "rasputin-1229.db"), time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	holds, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: f.appsStore, BMC: noHost{},
		Grant: notPool{}, Stop: noStops{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetNodeClaims(holds)
	// The read covers c6 and nothing runs there: the only change from main's
	// body is "running":[] (listed, empty), never an absent or null field.
	if got := f.do(t, http.MethodGet, "/api/nodes", "", admin).Body.String(); got != strings.Replace(mainList, `"status":"online"}`, `"status":"online","running":[]}`, 1) {
		t.Errorf("TC-1229-42 GET /api/nodes\n got %s\nwant main's body with running:[]\n main %s", got, mainList)
	}
	if got := f.do(t, http.MethodGet, "/api/bmc/config", "", admin).Body.String(); got != mainBMC {
		t.Errorf("TC-1229-42 GET /api/bmc/config\n got %s\nwant %s", got, mainBMC)
	}
	now := time.Now().UTC()
	if err := f.appsStore.Create(f.ctx, &apps.App{ID: "01J9ZK3Q0M8X7Y6W5V4T3S2H99", Name: "gitea", ComposeYAML: "services:\n  g:\n    image: g\n",
		TargetNode: "c6", LastStatus: proto.AppStatusStopped, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	var got, want []map[string]any
	_ = json.Unmarshal(f.do(t, http.MethodGet, "/api/nodes", "", admin).Body.Bytes(), &got)
	_ = json.Unmarshal([]byte(mainList), &want)
	running, _ := got[0]["running"].([]any)
	delete(got[0], "running")
	gj, _ := json.Marshal(got)
	wj, _ := json.Marshal(want)
	if string(gj) != string(wj) || len(running) != 1 || running[0].(map[string]any)["kind"] != "app" {
		t.Errorf("TC-1229-42 with an app: running %v; rest\n got %s\nwant %s", running, gj, wj)
	}
}

type noHost struct{}

// noStops is a stop path these tests never take.
type noStops struct{}

func (noStops) StopJobs(context.Context, string, string) (runnerpools.StopOutcome, error) {
	return runnerpools.StopOutcome{}, errors.New("not in this test")
}

func (noHost) Host(context.Context) (string, error) { return "", nil }

func (noHost) FormerHosts(context.Context) ([]string, error) { return nil, nil }

type notPool struct{}

func (notPool) Check(context.Context, *apps.App) (runnerpools.Binding, error) {
	return runnerpools.Binding{}, &runnerpools.GrantRefusal{Err: runnerpools.ErrNotRunnerPool, Reason: "not a runner pool"}
}

// TC-1229-48: the fleet preview marks a busy target waiting, with its
// sentence, picks a free canary as the plan step does, holds nothing, and
// accepts a busy canary override.
func TestSystemUpdatePlan_TC1229_48_PreviewMarksBusy(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	now := time.Now().UTC()
	for _, id := range []string{"c1", "c2", "c3", "c4"} {
		if err := f.inv.Insert(f.ctx, &proto.Node{ID: id, Hostname: id, Role: proto.RoleCompute, Architecture: "arm64", FirstSeen: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.srv.updater.CreateBundle(f.ctx, bundleRow("sha-arm64", "2026.11.9", "rasputin-rpi-arm64", 0)); err != nil {
		t.Fatal(err)
	}
	const body = `{"version":"2026.11.9","component":"os"}`
	mainPlan := f.do(t, http.MethodPost, "/api/updates/system/plan", body, c).Body.String()
	path := filepath.Join(f.dir, "rasputin-1229.db")
	store, err := runnerpools.OpenStore(f.ctx, path, time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	holds, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: f.appsStore, BMC: noHost{},
		Grant: notPool{}, Stop: noStops{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetNodeClaims(holds)
	if got := f.do(t, http.MethodPost, "/api/updates/system/plan", body, c).Body.String(); got != mainPlan {
		t.Errorf("TC-1229-42 preview with no pool\n got %s\nwant %s", got, mainPlan)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`INSERT INTO runner_pool_reservations (attempt_id, pool_id, app_id, node_id, target_key, phase,
        node_clean, generation, node_generation, compose_sha256, admission, created_at, updated_at)
        VALUES ('att-1', 'pool-1', 'app-1', 'c1', 'group:1', 'started', 0, 1, 1, '', '{}', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	preview := func(body string) proto.SystemUpdatePlan {
		w := f.do(t, http.MethodPost, "/api/updates/system/plan", body, c)
		if w.Code != http.StatusOK {
			t.Fatalf("preview = %d %s", w.Code, w.Body)
		}
		var keys map[string]json.RawMessage
		_ = json.Unmarshal(w.Body.Bytes(), &keys)
		var mainKeys map[string]json.RawMessage
		_ = json.Unmarshal([]byte(mainPlan), &mainKeys)
		for k := range keys {
			if _, ok := mainKeys[k]; !ok {
				t.Errorf("TC-1229-48 the preview gained a key %q", k)
			}
		}
		var p proto.SystemUpdatePlan
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		return p
	}
	p := preview(body)
	if len(p.Skipped) != 0 || !p.Targets[0].WaitsForJob || p.Targets[0].WaitDetail != "Waiting for the CI job on c1 to finish." ||
		p.Targets[0].Canary || !p.Targets[1].Canary || p.Targets[1].WaitsForJob {
		t.Errorf("TC-1229-48 preview %+v", p.Targets)
	}
	if held := holds.Held(); len(held) != 0 {
		t.Errorf("TC-1229-48 the preview held %v", held)
	}
	p = preview(`{"version":"2026.11.9","component":"os","canaryNodes":["c1"]}`)
	if !p.Targets[0].Canary || !p.Targets[0].WaitsForJob ||
		p.Targets[0].WaitDetail != "The canary c1 is waiting for its CI job to finish; the rest of its group waits for it." {
		t.Errorf("TC-1229-48 busy override %+v", p.Targets[0])
	}
	for i := 0; i < reflect.TypeOf(proto.SystemUpdateSpec{}).NumField(); i++ {
		if n := reflect.TypeOf(proto.SystemUpdateSpec{}).Field(i).Name; strings.Contains(strings.ToLower(n), "preview") {
			t.Errorf("TC-1229-48 SystemUpdateSpec has a preview field %s", n)
		}
	}
}

// TC-1229-65 (the route): GET /api/updates/system/{id}/waiting needs
// updates.read and answers the view; a run that is not open gives no boards.
func TestFleetWaiting_TC1229_65_Route(t *testing.T) {
	f := newAPIFixture(t)
	path := "/api/updates/system/no-such-run/waiting"
	if w := f.do(t, http.MethodGet, path, "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("TC-1229-65 no session = %d", w.Code)
	}
	if w := f.do(t, http.MethodGet, path, "", f.authenticateAs(t, "s-none", "none")); w.Code != http.StatusForbidden {
		t.Errorf("TC-1229-65 without updates.read = %d", w.Code)
	}
	f.srv.SetNodeClaims(&fakeNodeClaims{})
	w := f.do(t, http.MethodGet, path, "", f.authenticateAs(t, "s-viewer", "viewer", "viewer"))
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"boards":[]}` {
		t.Errorf("TC-1229-65 viewer = %d %s", w.Code, w.Body)
	}
}
