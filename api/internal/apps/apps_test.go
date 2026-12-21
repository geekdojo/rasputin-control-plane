package apps

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenStore(context.Background(), filepath.Join(dir, "apps.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// testAppID is the app the saga tests seed, and otherAppID a second one. Every
// app.* spec parser refuses an appId that is not shaped like an app id, so
// both are real ULIDs.
const (
	testAppID  = "01J8Z3K5QW6X7Y8Z9A0B1C2D3A"
	otherAppID = "01J8Z3K5QW6X7Y8Z9A0B1C2D3G"
)

// makeApp builds an app suitable for Store.Create. Important gotcha: Create
// persists only declarative fields (ID/Name/ComposeYAML/TargetNode/LastStatus
// /Created/Updated). LastDetail/LastDeployed/LastStopped/LastStatusAt are
// populated by RecordStatus. Fixtures must mirror this two-step shape.
func makeApp(id, name string) *App {
	now := time.Now().UTC()
	return &App{
		ID:          id,
		Name:        name,
		ComposeYAML: "services: {}",
		TargetNode:  "node-test",
		LastStatus:  proto.AppStatusUnknown,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
}

func TestStore_ExposeLAN_RoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	// Default: tailnet-only (false) round-trips.
	def := makeApp("a-def", "tailnetonly")
	if err := s.Create(ctx, def); err != nil {
		t.Fatalf("Create default: %v", err)
	}
	if got, _ := s.Get(ctx, "a-def"); got == nil || got.ExposeLAN {
		t.Errorf("default ExposeLAN = %v, want false", got.ExposeLAN)
	}

	// Explicit opt-in (true) round-trips.
	on := makeApp("a-on", "lanexposed")
	on.ExposeLAN = true
	if err := s.Create(ctx, on); err != nil {
		t.Fatalf("Create opted-in: %v", err)
	}
	if got, _ := s.Get(ctx, "a-on"); got == nil || !got.ExposeLAN {
		t.Errorf("opted-in ExposeLAN = %v, want true", got.ExposeLAN)
	}
}

// ============================================================================
// Store: Create / Get / GetByName
// ============================================================================

func TestStore_CreateAndGet(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	want := makeApp("a-1", "minecraft")
	if err := s.Create(ctx, want); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := s.Get(ctx, "a-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got == nil {
		t.Fatal("Get returned nil for known id")
	}
	if got.Name != "minecraft" || got.TargetNode != "node-test" {
		t.Errorf("scalar mismatch: %+v", got)
	}
	if got.LastStatus != proto.AppStatusUnknown {
		t.Errorf("LastStatus: got %q", got.LastStatus)
	}
	// Create does NOT populate status-related fields:
	if got.LastDetail != "" || got.LastStatusAt != nil || got.LastDeployed != nil || got.LastStopped != nil {
		t.Errorf("Create should leave status-derived fields zero, got %+v", got)
	}
}

func TestStore_GetByName(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Create(ctx, makeApp("a-1", "minecraft")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := s.GetByName(ctx, "minecraft")
	if err != nil {
		t.Fatalf("GetByName: %v", err)
	}
	if got == nil || got.ID != "a-1" {
		t.Errorf("GetByName: got %+v", got)
	}

	none, err := s.GetByName(ctx, "no-such")
	if err != nil {
		t.Fatalf("GetByName unknown: %v", err)
	}
	if none != nil {
		t.Errorf("want nil for unknown, got %+v", none)
	}
}

func TestStore_Create_DuplicateNameIsError(t *testing.T) {
	// The schema has a UNIQUE on name.
	ctx := context.Background()
	s := newStore(t)
	if err := s.Create(ctx, makeApp("a", "minecraft")); err != nil {
		t.Fatalf("first Create: %v", err)
	}
	if err := s.Create(ctx, makeApp("b", "minecraft")); err == nil {
		t.Error("duplicate name: want error, got nil")
	}
}

// ============================================================================
// Store: every install-time column survives the round trip
// ============================================================================

// This replaces the old Store.Update tests, which were its only callers.
// Update wrote three columns and silently dropped the rest, and that is how it
// went unnoticed: a test set a published port through it, the port was never
// written, and the assertion passed anyway. The property actually worth holding
// is that nothing an install decides is lost between Create and Get — so assert
// that directly, on every column, and let a field added later fail here rather
// than on a bench.
func TestStore_CreateKeepsEveryInstallTimeColumn(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	a := makeApp("a", "name1")
	a.PublishedPort = 8096
	a.SourceTile = "jellyfin"
	a.DeployBudgetSeconds = 900
	a.ExposeLAN = true
	if err := s.Create(ctx, a); err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := s.Get(ctx, "a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got == nil {
		t.Fatal("Get returned nothing for an app that was just created")
	}
	if got.PublishedPort != 8096 {
		t.Errorf("PublishedPort = %d, want 8096", got.PublishedPort)
	}
	if got.SourceTile != "jellyfin" {
		t.Errorf("SourceTile = %q, want %q", got.SourceTile, "jellyfin")
	}
	if got.DeployBudgetSeconds != 900 {
		t.Errorf("DeployBudgetSeconds = %d, want 900", got.DeployBudgetSeconds)
	}
	if !got.ExposeLAN {
		t.Error("ExposeLAN = false, want true")
	}
	if got.Name != "name1" || got.TargetNode != "node-test" || got.ComposeYAML != "services: {}" {
		t.Errorf("Create lost a basic field: %+v", got)
	}
}

// An app installed before the budget column existed reads back as 0, which
// proto.AppDeployWorkFor maps to the default. Zero must never mean zero
// patience.
func TestStore_UndeclaredBudgetReadsBackAsZero(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Create(ctx, makeApp("a", "name1")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, _ := s.Get(ctx, "a")
	if got.DeployBudgetSeconds != 0 {
		t.Fatalf("DeployBudgetSeconds = %d, want 0", got.DeployBudgetSeconds)
	}
	if want := proto.AppDeployWork; proto.AppDeployWorkFor(got.DeployBudgetSeconds) != want {
		t.Errorf("an undeclared budget must resolve to the default %s", want)
	}
}

// ============================================================================
// Store: Delete
// ============================================================================

func TestStore_Delete(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Create(ctx, makeApp("a", "x")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := s.Delete(ctx, "a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	got, _ := s.Get(ctx, "a")
	if got != nil {
		t.Errorf("after Delete: got %+v", got)
	}
}

func TestStore_Delete_UnknownIsErrNoRows(t *testing.T) {
	s := newStore(t)
	err := s.Delete(context.Background(), "ghost")
	if !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("want sql.ErrNoRows, got %v", err)
	}
}

// ============================================================================
// Store: List
// ============================================================================

func TestStore_List_OrderedByCreatedAt(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	base := time.Now().UTC()
	for i, id := range []string{"c", "a", "b"} {
		app := makeApp(id, "n-"+id)
		app.CreatedAt = base.Add(time.Duration(i) * time.Second)
		app.UpdatedAt = app.CreatedAt
		if err := s.Create(ctx, app); err != nil {
			t.Fatalf("Create %s: %v", id, err)
		}
	}
	got, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3, got %d", len(got))
	}
	// Ordered ASC by created_at → insertion order: c, a, b.
	if got[0].ID != "c" || got[1].ID != "a" || got[2].ID != "b" {
		t.Errorf("List order: %s %s %s", got[0].ID, got[1].ID, got[2].ID)
	}
}

func TestStore_List_Empty(t *testing.T) {
	s := newStore(t)
	got, err := s.List(context.Background())
	if err != nil {
		t.Fatalf("List empty: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("want empty, got %d", len(got))
	}
}

// ============================================================================
// Store: RecordStatus — the side that Create does NOT write.
// ============================================================================

func TestStore_RecordStatus_FailedSetsDetailButNotDeployStop(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Create(ctx, makeApp("a", "x")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	now := time.Now().UTC()
	if err := s.RecordStatus(ctx, "a", proto.AppStatusFailed, "container exit 1", now); err != nil {
		t.Fatalf("RecordStatus: %v", err)
	}
	got, _ := s.Get(ctx, "a")
	if got.LastStatus != proto.AppStatusFailed {
		t.Errorf("LastStatus: %q", got.LastStatus)
	}
	if got.LastDetail != "container exit 1" {
		t.Errorf("LastDetail: %q", got.LastDetail)
	}
	if got.LastStatusAt == nil || got.LastStatusAt.UnixMilli() != now.UnixMilli() {
		t.Errorf("LastStatusAt: %v", got.LastStatusAt)
	}
	if got.LastDeployed != nil {
		t.Errorf("Failed status should not set LastDeployed, got %v", got.LastDeployed)
	}
	if got.LastStopped != nil {
		t.Errorf("Failed status should not set LastStopped, got %v", got.LastStopped)
	}
}

func TestStore_RecordStatus_RunningSetsLastDeployed(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Create(ctx, makeApp("a", "x")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	now := time.Now().UTC()
	if err := s.RecordStatus(ctx, "a", proto.AppStatusRunning, "", now); err != nil {
		t.Fatalf("RecordStatus: %v", err)
	}
	got, _ := s.Get(ctx, "a")
	if got.LastStatus != proto.AppStatusRunning {
		t.Errorf("LastStatus: %q", got.LastStatus)
	}
	if got.LastDeployed == nil || got.LastDeployed.UnixMilli() != now.UnixMilli() {
		t.Errorf("Running should set LastDeployed, got %v", got.LastDeployed)
	}
	if got.LastStopped != nil {
		t.Errorf("Running should not set LastStopped, got %v", got.LastStopped)
	}
}

func TestStore_RecordStatus_StoppedSetsLastStopped(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.Create(ctx, makeApp("a", "x")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	now := time.Now().UTC()
	if err := s.RecordStatus(ctx, "a", proto.AppStatusStopped, "", now); err != nil {
		t.Fatalf("RecordStatus: %v", err)
	}
	got, _ := s.Get(ctx, "a")
	if got.LastStopped == nil {
		t.Error("Stopped should set LastStopped")
	}
	if got.LastDeployed != nil {
		t.Errorf("Stopped should not set LastDeployed, got %v", got.LastDeployed)
	}
}

func TestStore_RecordStatus_UnknownAppIsErrNoRows(t *testing.T) {
	s := newStore(t)
	err := s.RecordStatus(context.Background(), "ghost", proto.AppStatusRunning, "", time.Now())
	if !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("want sql.ErrNoRows, got %v", err)
	}
}

// ============================================================================
// joinCols helper
// ============================================================================

func TestJoinCols(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{}, ""},
		{[]string{"a"}, "a"},
		{[]string{"a", "b"}, "a, b"},
		{[]string{"a", "b", "c"}, "a, b, c"},
	}
	for _, tc := range cases {
		if got := joinCols(tc.in); got != tc.want {
			t.Errorf("joinCols(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// ============================================================================
// Pure helpers from jobs.go (don't need NATS or inventory).
// ============================================================================

func TestParseSpec(t *testing.T) {
	got, err := parseSpec(json.RawMessage(`{"appId":"` + testAppID + `"}`))
	if err != nil {
		t.Fatalf("parseSpec: %v", err)
	}
	if got.AppID != testAppID {
		t.Errorf("AppID: %q", got.AppID)
	}

	if _, err := parseSpec(json.RawMessage(`{}`)); err == nil {
		t.Error("missing appId: want error")
	}
	if _, err := parseSpec(json.RawMessage(`not-json`)); err == nil {
		t.Error("bad JSON: want error")
	}
}

func TestComputeNodeStatus(t *testing.T) {
	now := time.Now()
	cases := []struct {
		gap  time.Duration
		want proto.NodeStatus
	}{
		{0, proto.StatusOnline},
		{29 * time.Second, proto.StatusOnline},
		{30 * time.Second, proto.StatusStale},
		{119 * time.Second, proto.StatusStale},
		{2 * time.Minute, proto.StatusOffline},
		{1 * time.Hour, proto.StatusOffline},
	}
	for _, tc := range cases {
		got := computeNodeStatus(now.Add(-tc.gap))
		if got != tc.want {
			t.Errorf("computeNodeStatus(gap=%v) = %q, want %q", tc.gap, got, tc.want)
		}
	}
}

// ============================================================================
// loadApp + deployLoad/stopLoad — exercisable without NATS because they only
// read from the store/inventory and write to the log. Everything past that
// (deployPush/stopPush) calls nc.RequestWithContext which needs a real bus.
// ============================================================================

// newInventory is a tiny helper that mirrors apps' fixture but for inventory.
func newInventory(t *testing.T) *inventory.Store {
	t.Helper()
	dir := t.TempDir()
	inv, err := inventory.OpenStore(context.Background(), filepath.Join(dir, "inv.db"))
	if err != nil {
		t.Fatalf("inventory OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = inv.Close() })
	return inv
}

func newStepCtx(spec string) *jobs.StepCtx {
	return &jobs.StepCtx{
		Ctx:   context.Background(),
		JobID: "job-test",
		Spec:  json.RawMessage(spec),
		// Log is captured as a no-op so deployLoad/stopLoad's sc.Log call
		// doesn't panic. NATS is not used in these tests.
		Log: func(level, message string) {},
	}
}

func TestLoadApp_Happy(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	inv := newInventory(t)

	// Register a compute node and a corresponding app.
	if err := inv.Insert(ctx, &proto.Node{
		ID:        "n-x",
		Role:      proto.RoleCompute,
		Hostname:  "x.test",
		FirstSeen: time.Now().UTC(),
		LastSeen:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("inv insert: %v", err)
	}
	a := makeApp(testAppID, "minecraft")
	a.TargetNode = "n-x"
	if err := store.Create(ctx, a); err != nil {
		t.Fatalf("Create app: %v", err)
	}

	sc := newStepCtx(`{"appId":"` + testAppID + `"}`)
	got, err := loadApp(sc, store, inv)
	if err != nil {
		t.Fatalf("loadApp: %v", err)
	}
	if got == nil || got.ID != testAppID {
		t.Errorf("loadApp got %+v", got)
	}
}

func TestLoadApp_ErrorCases(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	inv := newInventory(t)
	const noNodeAppID, wrongRoleAppID = "01J8Z3K5QW6X7Y8Z9A0B1C2D3B", "01J8Z3K5QW6X7Y8Z9A0B1C2D3C"

	// Set up: app with target node that isn't in inventory yet.
	if err := store.Create(ctx, &App{
		ID:          noNodeAppID,
		Name:        "no-node",
		ComposeYAML: "x",
		TargetNode:  "missing-node",
		LastStatus:  proto.AppStatusUnknown,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// And another with target node that exists but with wrong role.
	if err := inv.Insert(ctx, &proto.Node{
		ID: "fw", Role: proto.RoleFirewall, FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("inv insert: %v", err)
	}
	if err := store.Create(ctx, &App{
		ID:          wrongRoleAppID,
		Name:        "wrong-role",
		ComposeYAML: "x",
		TargetNode:  "fw",
		LastStatus:  proto.AppStatusUnknown,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	cases := []struct {
		name      string
		spec      string
		wantMatch string
	}{
		{"bad spec", `{}`, "appId"},
		{"unknown app", `{"appId":"` + missingAppID + `"}`, "not found"},
		{"target node not registered", `{"appId":"` + noNodeAppID + `"}`, "not registered"},
		{"target node has wrong role", `{"appId":"` + wrongRoleAppID + `"}`, "apps run on compute nodes only"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc := newStepCtx(tc.spec)
			_, err := loadApp(sc, store, inv)
			if err == nil {
				t.Fatalf("want error containing %q, got nil", tc.wantMatch)
			}
			if !strings.Contains(err.Error(), tc.wantMatch) {
				t.Errorf("error: got %q, want substring %q", err.Error(), tc.wantMatch)
			}
		})
	}
}

func TestDeployLoad_And_StopLoad_HappyPath(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	inv := newInventory(t)
	// Compute, not controlplane: apps are refused on the controlplane node, so
	// a happy path targeting one would be asserting the bug.
	if err := inv.Insert(ctx, &proto.Node{
		ID: "n", Role: proto.RoleCompute, FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("inv insert: %v", err)
	}
	a := makeApp(testAppID, "x")
	a.TargetNode = "n"
	if err := store.Create(ctx, a); err != nil {
		t.Fatalf("Create: %v", err)
	}

	sc := newStepCtx(`{"appId":"` + testAppID + `"}`)

	dRaw, err := deployLoad(store, inv)(sc)
	if err != nil {
		t.Fatalf("deployLoad: %v", err)
	}
	if !strings.Contains(string(dRaw), `"appId":"`+testAppID+`"`) {
		t.Errorf("deployLoad result: %s", dRaw)
	}

	sRaw, err := stopLoad(store, inv)(sc)
	if err != nil {
		t.Fatalf("stopLoad: %v", err)
	}
	if !strings.Contains(string(sRaw), `"appId":"`+testAppID+`"`) {
		t.Errorf("stopLoad result: %s", sRaw)
	}
}

func TestReconcileList_ReturnsCount(t *testing.T) {
	// reconcileList just lists and returns the count. No NATS, no inventory.
	ctx := context.Background()
	store := newStore(t)
	for _, id := range []string{"a", "b"} {
		if err := store.Create(ctx, makeApp(id, "name-"+id)); err != nil {
			t.Fatalf("Create %s: %v", id, err)
		}
	}
	sc := newStepCtx(`{}`)
	raw, err := reconcileList(store)(sc)
	if err != nil {
		t.Fatalf("reconcileList: %v", err)
	}
	if !strings.Contains(string(raw), `"count":2`) {
		t.Errorf("reconcileList payload: %s", raw)
	}
}

func TestWorkflowShapes(t *testing.T) {
	// nil deps are fine — we only inspect the Workflow struct shape.
	for _, c := range []struct {
		name string
		w    func() interface { /* jobs.Workflow */
		}
	}{} {
		_ = c
	}
	// Direct calls — checking Kind + step names. Even with nil deps the
	// closures are constructed lazily and never invoked here.
	d := wf(t)(DeployWorkflow(nil, nil, nil, nil, testSource(t), AppIdentity{}, testPlatform(t), ssoFor(nil)))
	if d.Kind != "app.deploy" {
		t.Errorf("DeployWorkflow Kind: %q", d.Kind)
	}
	// sso_client before push (geekdojo/geekdojo-brain#1027).
	if len(d.Steps) != 4 || d.Steps[0].Name != "load" || d.Steps[1].Name != "sso_client" || d.Steps[2].Name != "push" || d.Steps[3].Name != "leaf" {
		t.Errorf("DeployWorkflow steps: %+v", d.Steps)
	}

	s := StopWorkflow(nil, nil, nil)
	if s.Kind != "app.stop" {
		t.Errorf("StopWorkflow Kind: %q", s.Kind)
	}

	r := wf(t)(ReconcileWorkflow(nil, nil, nil, nil, testPlatform(t), &fakeSubmitter{}))
	if r.Kind != "apps.reconcile" {
		t.Errorf("ReconcileWorkflow Kind: %q", r.Kind)
	}
}

// SetExposeLAN's two failure paths (#197). Both are unreachable through the
// PATCH handler, which checks Get first and holds an open store — which is
// exactly why they need testing here: an unreachable error path is one nobody
// notices has stopped working.
func TestSetExposeLAN_Errors(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	app := makeApp("app-1", "kuma")
	if err := s.Create(ctx, app); err != nil {
		t.Fatal(err)
	}

	// The happy path first, so the not-found case below cannot pass simply
	// because the statement never worked.
	if err := s.SetExposeLAN(ctx, "app-1", true, time.Now().UTC()); err != nil {
		t.Fatalf("set on an existing app: %v", err)
	}
	got, err := s.Get(ctx, "app-1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExposeLAN {
		t.Fatal("exposeLan not persisted")
	}

	// An unknown id must be sql.ErrNoRows, not a silent success. A caller that
	// reads "no error" for an app that does not exist reports a revocation it
	// never made.
	if err := s.SetExposeLAN(ctx, "does-not-exist", false, time.Now().UTC()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown id: want sql.ErrNoRows, got %v", err)
	}

	// And a dead database is an error rather than a lie.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetExposeLAN(ctx, "app-1", false, time.Now().UTC()); err == nil {
		t.Fatal("a closed store must not report success")
	}
}
