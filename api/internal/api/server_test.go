package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bmccert"
	"github.com/geekdojo/rasputin-control-plane/api/internal/busauth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bustls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/console"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac/credmactest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/firewall"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/metrics"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// ============================================================================
// Embedded NATS
// ============================================================================

func embeddedNATS(t *testing.T) *nats.Conn {
	t.Helper()
	opts := &server.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true}
	ns, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(2 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(func() {
		ns.Shutdown()
		ns.WaitForShutdown()
	})
	nc, err := nats.Connect("", nats.InProcessServer(ns))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { nc.Close() })
	return nc
}

// ============================================================================
// Fixture — builds a complete Server with file-backed stores
// ============================================================================

type apiFixture struct {
	ctx context.Context
	// bmcCA is the controlplane CA the real BMC certificate request signer
	// signs under (geekdojo/geekdojo-brain#1065).
	bmcCA           *tlsca.CA
	dir             string
	srv             *Server
	handler         http.Handler
	authSvc         *auth.Service
	authStore       *auth.Store
	sessions        *auth.ConsoleSessions
	accounts        *auth.AccountSessions
	jobsStore       *jobs.Store
	runner          *jobs.Runner
	inv             *inventory.Store
	fw              *firewall.Store
	fwSvc           *firewall.Service
	appsStore       *apps.Store
	metricsStore    *metrics.Store
	updStore        *updater.Store
	verifier        *updater.Verifier
	bundleDir       string
	mesh            *mesh.Service
	meshFake        *fakeMeshClient
	bmcSvc          *bmc.Service
	setupSvc        *setup.Service
	console         *console.Store
	nc              *nats.Conn
	busKey          *bustls.Key
	logs            *logCapture
	opSecrets       *fakeOperatorSecrets
	secretState     *fakeAppStoreState
	secretDeleter   *fakeAppSecretDeleter
	hasFirewallNode bool
	// meEvents is the auth service's /ws/me hub, as main.go wires one
	// (geekdojo/geekdojo-brain#1022); nil under newAPIFixtureNoMeEvents.
	meEvents *auth.MeEvents
	// audit is the real audit record the gate and the runner write
	// (geekdojo/geekdojo-brain#322), auditDB its database, auditLogs the
	// Recorder's log, and auditFail makes every write fail, as an
	// unavailable record does.
	audit     *audit.Recorder
	auditDB   string
	auditLogs *logCapture
	auditFail *failSwitch
}

// fakeMeshClient is a minimal in-memory mesh Client implementation just
// good enough for the API tests to exercise mesh-related handlers without
// going through the real Headscale REST layer.
type fakeMeshClient struct {
	users       map[string]bool
	keys        map[string]mesh.HSPreAuthKey
	nodes       map[string]mesh.HSNode
	createCalls int
	createErr   error
	deleteErr   error
	lastCreate  mesh.CreatePreAuthKeyInput
	expired     []string
	listErr     error
}

func newFakeMeshClient() *fakeMeshClient {
	return &fakeMeshClient{
		users: map[string]bool{},
		keys:  map[string]mesh.HSPreAuthKey{},
		nodes: map[string]mesh.HSNode{},
	}
}

func (f *fakeMeshClient) Backend() string                              { return "fake" }
func (f *fakeMeshClient) EnsureUser(_ context.Context, n string) error { f.users[n] = true; return nil }
func (f *fakeMeshClient) ExpirePreAuthKey(_ context.Context, id string) error {
	f.expired = append(f.expired, id)
	return nil
}
func (f *fakeMeshClient) ListPreAuthKeys(_ context.Context, _ string) ([]mesh.HSPreAuthKey, error) {
	return nil, nil
}
func (f *fakeMeshClient) ListNodes(_ context.Context) ([]mesh.HSNode, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]mesh.HSNode, 0, len(f.nodes))
	for _, n := range f.nodes {
		out = append(out, n)
	}
	return out, nil
}
func (f *fakeMeshClient) SetNodeRoutes(_ context.Context, _ string, _ []string) error { return nil }
func (f *fakeMeshClient) DeleteNode(_ context.Context, nodeID string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.nodes, nodeID)
	return nil
}
func (f *fakeMeshClient) ExpireNode(context.Context, string) error         { return nil }
func (f *fakeMeshClient) RenameNode(context.Context, string, string) error { return nil }
func (f *fakeMeshClient) CreatePreAuthKey(_ context.Context, in mesh.CreatePreAuthKeyInput) (string, string, error) {
	f.createCalls++
	f.lastCreate = in
	if f.createErr != nil {
		return "", "", f.createErr
	}
	return "hsid-" + in.User, "plain-" + in.User, nil
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	return newAPIFixtureMe(t, auth.NewMeEvents())
}

// newAPIFixtureNoMeEvents is the fixture with no /ws/me hub wired: a
// wiring defect /ws/me answers 503 to.
func newAPIFixtureNoMeEvents(t *testing.T) *apiFixture {
	t.Helper()
	return newAPIFixtureMe(t, nil)
}

func newAPIFixtureMe(t *testing.T, meEvents *auth.MeEvents) *apiFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	nc := embeddedNATS(t)

	open := func(name string) string { return filepath.Join(dir, name) }

	invStore, err := inventory.OpenStore(ctx, open("inv.db"))
	if err != nil {
		t.Fatalf("inventory: %v", err)
	}
	t.Cleanup(func() { _ = invStore.Close() })

	jobStore, err := jobs.OpenStore(ctx, open("jobs.db"))
	if err != nil {
		t.Fatalf("jobs: %v", err)
	}
	t.Cleanup(func() { _ = jobStore.Close() })

	appStore, err := apps.OpenStore(ctx, open("apps.db"))
	if err != nil {
		t.Fatalf("apps: %v", err)
	}
	t.Cleanup(func() { _ = appStore.Close() })

	fwStore, err := firewall.OpenStore(ctx, open("fw.db"))
	if err != nil {
		t.Fatalf("fw: %v", err)
	}
	t.Cleanup(func() { _ = fwStore.Close() })

	mtrStore, err := metrics.OpenStore(ctx, open("metrics.db"))
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	t.Cleanup(func() { _ = mtrStore.Close() })

	updStore, err := updater.OpenStore(ctx, open("updater.db"))
	if err != nil {
		t.Fatalf("updater: %v", err)
	}
	t.Cleanup(func() { _ = updStore.Close() })

	authStore, err := auth.OpenStore(ctx, open("auth.db"))
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	t.Cleanup(func() { _ = authStore.Close() })

	bmcStore, err := bmc.OpenStore(ctx, open("bmc.db"))
	if err != nil {
		t.Fatalf("bmc: %v", err)
	}
	t.Cleanup(func() { _ = bmcStore.Close() })

	meshStore, err := mesh.OpenStore(ctx, open("mesh.db"))
	if err != nil {
		t.Fatalf("mesh: %v", err)
	}
	t.Cleanup(func() { _ = meshStore.Close() })

	setupStore, err := setup.OpenStore(ctx, open("setup.db"))
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	t.Cleanup(func() { _ = setupStore.Close() })

	consoleStore, err := console.OpenStore(ctx, open("console.db"))
	if err != nil {
		t.Fatalf("console: %v", err)
	}
	t.Cleanup(func() { _ = consoleStore.Close() })

	f := &apiFixture{
		ctx:          ctx,
		dir:          dir,
		nc:           nc,
		authStore:    authStore,
		jobsStore:    jobStore,
		inv:          invStore,
		fw:           fwStore,
		appsStore:    appStore,
		metricsStore: mtrStore,
		updStore:     updStore,
	}
	probes := setup.Probes{
		// Wired as main wires it: from auth's FirstRun, over the real store.
		HasUsers: func(ctx context.Context) (bool, error) {
			firstRun, err := authStore.FirstRun(ctx)
			return !firstRun, err
		},
		HasFirewallNode: func(_ context.Context) (bool, error) { return f.hasFirewallNode, nil },
		ConsoleRootSet: func(ctx context.Context) (bool, error) {
			id, err := consoleStore.CurrentHashID(ctx)
			return id != "", err
		},
	}
	setupSvc := setup.NewService(setupStore, probes, "self-node", "test1.local", "test1")

	consoleSessions, err := auth.NewConsoleSessions(authStore, time.Now, rand.Reader)
	if err != nil {
		t.Fatalf("console sessions: %v", err)
	}
	accountSessions, err := auth.NewAccountSessions(authStore, time.Now, rand.Reader)
	if err != nil {
		t.Fatalf("account sessions: %v", err)
	}
	authSvc, err := auth.NewService(authStore, auth.Config{
		RPDisplayName: "Test", RPID: "localhost",
		RPOrigins: []string{"http://localhost:3000"},
		Sessions:  consoleSessions,
		Accounts:  accountSessions,
		MeEvents:  meEvents,
	}, discardRecorder{})
	if err != nil {
		t.Fatalf("auth NewService: %v", err)
	}
	meshClient := newFakeMeshClient()
	meshSvc := mesh.NewService(mesh.Config{}, meshStore, meshClient, mesh.NewNoopSupervisor())
	mac := credmactest.Key(t)
	bmcSvc, err := bmc.NewService(bmc.Config{HostNodeID: "self-node", MAC: mac}, bmcStore, nc)
	if err != nil {
		t.Fatalf("bmc NewService: %v", err)
	}

	bundleDir := filepath.Join(dir, "bundles")
	// No root-ca.pem in dir, so this verifier is UNAVAILABLE and refuses every
	// bundle — the production posture for an unprovisioned box. Tests that need
	// to ingest a bundle call buildBundleFixture, which installs a real root CA
	// and re-inits the verifier.
	verifier := updater.NewVerifier(filepath.Join(dir, "root-ca.pem"))
	// The runner main.go builds: every submission decided by the real kind
	// table, over the real tier reader (geekdojo/geekdojo-brain#1001). The
	// lookup is the server's own verified catalog, read when the policy
	// asks, as main.go hands it catalogStore.GetVersioned.
	tiers, err := apps.NewTierReader(appStore, func(id string) (tileschema.Tile, int, bool) {
		if l := f.srv.tileLookup(); l != nil {
			return l(id)
		}
		return tileschema.Tile{}, 0, false
	})
	if err != nil {
		t.Fatalf("NewTierReader: %v", err)
	}
	policy, err := authz.NewKindPolicy(tiers)
	if err != nil {
		t.Fatalf("NewKindPolicy: %v", err)
	}
	f.auditDB = open("audit.db")
	f.auditLogs = &logCapture{}
	auditStore, err := audit.OpenStore(ctx, f.auditDB, time.Now, slog.New(f.auditLogs))
	if err != nil {
		t.Fatalf("audit OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = auditStore.Close() })
	f.audit, err = audit.NewRecorder(audit.RecorderDeps{Store: auditStore, Now: time.Now, Log: slog.New(f.auditLogs),
		Tailnet: mesh.TailnetPrefixes, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatalf("audit NewRecorder: %v", err)
	}
	fwSvc, err := firewall.NewService(fwStore, mac, f.audit)
	if err != nil {
		t.Fatalf("firewall NewService: %v", err)
	}
	f.fwSvc = fwSvc
	f.auditFail = &failSwitch{}
	rec := switchRecorder{rec: f.audit, fail: f.auditFail}
	runner, err := jobs.NewRecordedRunner(jobStore, nc, policy, rec, slog.New(f.auditLogs))
	if err != nil {
		t.Fatalf("NewRecordedRunner: %v", err)
	}

	trustDir := dir
	invSvc := inventory.NewService(invStore, nc, slog.New(slog.DiscardHandler))
	busTokenStore, err := busauth.OpenStore(ctx, open("bus.db"))
	if err != nil {
		t.Fatalf("busauth OpenStore: %v", err)
	}
	// A controlplane HAS a bus key: it is generated on first start and only
	// absent when the file is broken. Wiring it here is what a real api does,
	// and it is load-bearing for minting — a seed with no RASPUTIN_BUS_PIN is
	// refused (geekdojo/geekdojo-brain#510). A test that wants the broken-key
	// path calls f.useBusState(t, bustls.Unavailable(...)).
	busKey, _, err := bustls.EnsureKey(filepath.Join(dir, "bus"))
	if err != nil {
		t.Fatalf("bus key: %v", err)
	}
	logs := &logCapture{}
	opSecrets := &fakeOperatorSecrets{}
	f.opSecrets = opSecrets
	// The real node app remover, over fakes of the secret store and its
	// deleter that a test can set (geekdojo/geekdojo-brain#783).
	f.secretState = &fakeAppStoreState{}
	f.secretDeleter = &fakeAppSecretDeleter{}
	nodeApps, err := apps.NewNodeApps(appStore, apps.DeleteSecretsDeps{Secrets: f.secretDeleter, Store: f.secretState, Log: slog.New(logs)})
	if err != nil {
		t.Fatalf("NewNodeApps: %v", err)
	}
	// The real BMC certificate request signer, over a real controlplane CA
	// (geekdojo/geekdojo-brain#1065).
	bmcCA := tlscatest.Controlplane(t, filepath.Join(dir, "bmc-ca"))
	bmcCSR, err := bmccert.New(bmcCA, bmcCA.Cert, bmcCA.CertPEM, "bench", slog.New(logs))
	if err != nil {
		t.Fatalf("bmccert New: %v", err)
	}
	f.bmcCA = bmcCA
	srv, err := NewServer(jobStore, runner, invStore, invSvc, fwStore, fwSvc, appStore,
		mtrStore, updStore, verifier, bundleDir, trustDir,
		meshSvc, bmcSvc, setupSvc, authSvc, nil /* obsStatus */, busTokenStore, nc,
		bustls.Available(busKey), opSecrets, nodeApps, bmcCSR, slog.New(logs), sequentialIDs(), rec, f.audit)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	srv.SetConsole(consoleStore)
	f.console = consoleStore
	f.srv = srv
	f.handler = srv.Handler()
	f.authSvc = authSvc
	f.sessions = consoleSessions
	f.accounts = accountSessions
	f.runner = runner
	f.verifier = verifier
	f.bundleDir = bundleDir
	f.mesh = meshSvc
	f.meshFake = meshClient
	f.bmcSvc = bmcSvc
	f.setupSvc = setupSvc
	f.busKey = busKey
	f.logs = logs
	f.meEvents = meEvents
	return f
}

// authenticate mints a console session for alice and returns its cookie so
// test requests can satisfy RequireSession.
func (f *apiFixture) authenticate(t *testing.T) *http.Cookie {
	t.Helper()
	v, err := f.sessions.Create(f.ctx, auth.Principal{Sub: "sub-alice", Name: "alice", Roles: []string{"admin"},
		Session: auth.SessionRef{SID: "sid-alice"}})
	if err != nil {
		t.Fatalf("console session: %v", err)
	}
	t.Cleanup(v.Destroy)
	return &http.Cookie{Name: auth.SessionCookieName, Value: string(v.Reveal())}
}

// do performs a request through the server's Handler with the given cookie
// attached. Returns the recorded response.
func (f *apiFixture) do(t *testing.T, method, path string, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader interface{ Read([]byte) (int, error) }
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	var req *http.Request
	if bodyReader == nil {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	return w
}

// ============================================================================
// Health (open)
// ============================================================================

func TestHandleHealth(t *testing.T) {
	f := newAPIFixture(t)
	w := f.do(t, http.MethodGet, "/healthz", "", nil)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Errorf("body: %s", w.Body.String())
	}
}

// ============================================================================
// Auth gating
// ============================================================================

func TestRouteRequiresAuth(t *testing.T) {
	f := newAPIFixture(t)
	w := f.do(t, http.MethodGet, "/api/jobs", "", nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestSetupState_OpenEndpoint(t *testing.T) {
	f := newAPIFixture(t)
	w := f.do(t, http.MethodGet, "/api/setup/state", "", nil)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// ============================================================================
// Jobs handlers
// ============================================================================

func TestHandleListJobs_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/jobs", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
}

// `kind` used to be accepted and ignored, so a caller asking for one kind got
// the newest job of any kind — a confident answer to a question nobody asked.
// The regression that matters is not "the filter works" but "a non-matching
// job is absent", which is the shape that misled a reader.
func TestHandleListJobs_KindFilter(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	for _, j := range []*jobs.Job{
		{ID: "sys-1", Kind: "system.update", Spec: json.RawMessage(`{}`), Status: jobs.StatusRunning, CreatedAt: time.Now().UTC().Add(-time.Minute)},
		{ID: "other-1", Kind: "obs.collectors.reconcile", Spec: json.RawMessage(`{}`), Status: jobs.StatusSucceeded, CreatedAt: time.Now().UTC()},
	} {
		if err := f.jobsStore.CreateJob(f.ctx, j); err != nil {
			t.Fatalf("CreateJob %s: %v", j.ID, err)
		}
	}

	w := f.do(t, http.MethodGet, "/api/jobs?kind=system.update", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	var got []*jobs.Job
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 1 || got[0].ID != "sys-1" {
		ids := make([]string, len(got))
		for i, j := range got {
			ids[i] = j.ID + "/" + j.Kind
		}
		t.Fatalf("kind filter returned %v, want just sys-1/system.update", ids)
	}
}

func TestHandleListJobs_ParentFilter(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/jobs?parentId=ghost", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleCreateJob_BadJSON(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/jobs", "{bad", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateJob_MissingKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/jobs", `{"spec":{}}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

// A kind the kind table does not know is refused before the runner looks for
// its workflow (TC-1001-01); a mapped kind with no workflow registered keeps
// the 400.
func TestHandleCreateJob_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/jobs", `{"kind":"no.such.kind"}`, c)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"job_unknown_kind"`) {
		t.Errorf("want 403 job_unknown_kind, got %d %s", w.Code, w.Body.String())
	}
	w = f.do(t, http.MethodPost, "/api/jobs", `{"kind":"diag.ping"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("unregistered diag.ping: want 400, got %d %s", w.Code, w.Body.String())
	}
}

func TestHandleGetJob_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/jobs/ghost", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleListSteps_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/jobs/x/steps", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleListEvents_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/jobs/x/events", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// ============================================================================
// Nodes handlers
// ============================================================================

func TestHandleListNodes_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/nodes", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleListNodes_Populated(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-1", Role: proto.RoleCompute, Hostname: "node-1",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	})
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/nodes", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	var nodes []*proto.Node
	_ = json.Unmarshal(w.Body.Bytes(), &nodes)
	if len(nodes) != 1 {
		t.Errorf("nodes: %d", len(nodes))
	}
	if nodes[0].Status == "" {
		t.Errorf("Status should be populated by handler, got empty")
	}
}

func TestHandleGetNode_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/nodes/ghost", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleGetNode_Found(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-1", Role: proto.RoleCompute, Hostname: "x",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	})
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/nodes/node-1", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// ============================================================================
// Apps handlers
// ============================================================================

func TestHandleListApps_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/apps", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleCreateApp_BadJSON(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/apps", "{bad", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateApp_MissingFields(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	for _, body := range []string{
		`{}`,
		`{"name":"x"}`,
		`{"name":"x","composeYaml":"y"}`,
	} {
		w := f.do(t, http.MethodPost, "/api/apps", body, c)
		if w.Code != http.StatusBadRequest {
			t.Errorf("body=%s want 400, got %d", body, w.Code)
		}
	}
}

func TestHandleCreateApp_InvalidName(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/apps",
		`{"name":"has space","composeYaml":"x","targetNode":"node-1"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateApp_TargetNotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/apps",
		`{"name":"x","composeYaml":"y","targetNode":"ghost"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateApp_TargetWrongRole(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-fw", Role: proto.RoleFirewall, Hostname: "fw",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	})
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/apps",
		`{"name":"x","composeYaml":"y","targetNode":"node-fw"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateApp_Success(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-1", Role: proto.RoleCompute, Hostname: "x",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	})
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/apps",
		`{"name":"minecraft","composeYaml":"services: {}","targetNode":"node-1"}`, c)
	if w.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleCreateApp_DuplicateName(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-1", Role: proto.RoleCompute, Hostname: "x",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	})
	c := f.authenticate(t)
	body := `{"name":"dupe","composeYaml":"services: {}","targetNode":"node-1"}`
	_ = f.do(t, http.MethodPost, "/api/apps", body, c)
	w := f.do(t, http.MethodPost, "/api/apps", body, c)
	if w.Code != http.StatusConflict {
		t.Errorf("want 409, got %d", w.Code)
	}
}

func TestHandleGetApp_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/apps/ghost", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleDeleteApp_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodDelete, "/api/apps/ghost", "", c)
	// Delete returns 404 only when the apps store returns sql.ErrNoRows;
	// otherwise it succeeds (idempotent). Either is acceptable.
	if w.Code != http.StatusNotFound && w.Code != http.StatusNoContent {
		t.Errorf("want 404 or 204, got %d", w.Code)
	}
}

// An app that does not exist is refused by the kind table before the
// runner looks for the workflow (TC-1001-11).
func TestHandleDeployApp_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/apps/x/deploy", "", c)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"job_no_app"`) {
		t.Errorf("want 403 job_no_app, got %d %s", w.Code, w.Body.String())
	}
}

// An app that does not exist is refused by the kind table before the
// runner looks for the workflow (TC-1001-11).
func TestHandleStopApp_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/apps/x/stop", "", c)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"job_no_app"`) {
		t.Errorf("want 403 job_no_app, got %d %s", w.Code, w.Body.String())
	}
}

// ============================================================================
// validAppName
// ============================================================================

func TestValidAppName(t *testing.T) {
	// validAppName is a strict RFC 1123 DNS label (ADR-0004 §5): lowercase
	// alnum + interior hyphens only. Callers normalizeAppName() first, so this
	// predicate itself rejects uppercase rather than folding it.
	cases := map[string]bool{
		"a":                     true,
		"minecraft":             true,
		"jellyfin":              true,
		"my-app-1":              true,
		"a-b":                   true,
		"0abc":                  true,
		"app--name":             true, // consecutive interior hyphens are a valid label
		strings.Repeat("a", 32): true,

		"":                      false,
		"with space":            false,
		"my_app":                false, // underscore is invalid in a hostname/SAN
		"my_app-1":              false, // (was accepted by the old charset check)
		"-app":                  false, // leading hyphen
		"app-":                  false, // trailing hyphen
		"Jellyfin":              false, // uppercase — normalizeAppName handles this upstream
		"MINECRAFT":             false,
		strings.Repeat("a", 33): false, // over the 32-char cap
	}
	for n, want := range cases {
		if got := validAppName(n); got != want {
			t.Errorf("validAppName(%q) = %v, want %v", n, got, want)
		}
	}
}

func TestNormalizeAppName(t *testing.T) {
	cases := map[string]string{
		"Jellyfin":    "jellyfin",
		"  minecraft": "minecraft",
		"MINECRAFT ":  "minecraft",
		"my-app":      "my-app",
		"":            "",
	}
	for in, want := range cases {
		if got := normalizeAppName(in); got != want {
			t.Errorf("normalizeAppName(%q) = %q, want %q", in, got, want)
		}
	}
}

// ============================================================================
// Firewall handlers
// ============================================================================

func TestHandleListIntents_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/firewall/intents", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleCreateIntent_BadJSON(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/firewall/intents", "{bad", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateIntent_MissingName(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/firewall/intents", `{"kind":"port_forward"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateIntent_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/firewall/intents",
		`{"kind":"sorcery","name":"x","spec":{}}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateIntent_BadSpec(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	body := `{"kind":"port_forward","name":"x","spec":{"wanPort":0,"lanPort":1,"lanHost":"h"}}`
	w := f.do(t, http.MethodPost, "/api/firewall/intents", body, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateIntent_Success(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	body := `{"kind":"port_forward","name":"minecraft","spec":{"wanPort":25565,"lanPort":25565,"lanHost":"10.0.0.5","protocol":"tcp"}}`
	w := f.do(t, http.MethodPost, "/api/firewall/intents", body, c)
	if w.Code != http.StatusCreated {
		t.Errorf("want 201, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleUpdateIntent_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPatch, "/api/firewall/intents/ghost", `{}`, c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleDeleteIntent_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodDelete, "/api/firewall/intents/ghost", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleGetFirewallState_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/firewall/state", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// TC-827-13 (empty row): fresh node + zero intents must NOT report pending.
// IntentHash is empty in the DB; the empty state has a non-empty keyed
// fingerprint (EmptyHash); the handler treats "" as canonically equal to
// that, so the chip stays IN SYNC.
func TestHandleGetFirewallState_PendingFalseWhenFreshAndEmpty(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-fw", Role: proto.RoleFirewall, Hostname: "fw",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	})
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/firewall/state", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"pending":true`) {
		t.Errorf("fresh empty firewall should not be pending; body=%s", w.Body.String())
	}
}

// Adding an intent without applying must flip pending to true — that's the
// gap that motivated the field in the first place (user adds a rule, expects
// the chip to flag changes-to-push).
func TestHandleGetFirewallState_PendingTrueAfterCreate(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-fw", Role: proto.RoleFirewall, Hostname: "fw",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	})
	c := f.authenticate(t)
	body := `{"kind":"port_forward","name":"pf","enabled":true,"spec":{"wanPort":25565,"lanPort":25565,"lanHost":"10.0.0.5","protocol":"tcp"}}`
	if w := f.do(t, http.MethodPost, "/api/firewall/intents", body, c); w.Code != http.StatusCreated {
		t.Fatalf("create intent: %d %s", w.Code, w.Body.String())
	}
	w := f.do(t, http.MethodGet, "/api/firewall/state", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("get state: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"pending":true`) {
		t.Errorf("after unapplied create, pending should be true; body=%s", w.Body.String())
	}
}

func TestHandleApplyFirewall_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/firewall/apply", "", c)
	// No workflow registered → 400.
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleReconcileFirewall_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/firewall/reconcile", "", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

// ============================================================================
// validateIntentSpec
// ============================================================================

func TestValidateIntentSpec(t *testing.T) {
	good := []byte(`{"wanPort":1,"lanPort":2,"lanHost":"h","protocol":"tcp"}`)
	if err := validateIntentSpec("port_forward", good); err != nil {
		t.Errorf("good spec: %v", err)
	}
	cases := [][]byte{
		[]byte(`{not json`),
		[]byte(`{"wanPort":0,"lanPort":1,"lanHost":"h"}`),
		[]byte(`{"wanPort":1,"lanPort":99999,"lanHost":"h"}`),
		[]byte(`{"wanPort":1,"lanPort":1,"lanHost":""}`),
		[]byte(`{"wanPort":1,"lanPort":1,"lanHost":"h","protocol":"sctp"}`),
	}
	for i, raw := range cases {
		if err := validateIntentSpec("port_forward", raw); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
	// Unknown kind returns "unsupported intent kind" via fall-through.
	if err := validateIntentSpec("sorcery", []byte(`{}`)); err == nil {
		t.Error("want error for unknown kind")
	}
}

func TestValidateIntentSpec_WANConfig(t *testing.T) {
	good := [][]byte{
		[]byte(`{"proto":"dhcp"}`),
		[]byte(`{"proto":"dhcp","hostname":"router"}`),
		[]byte(`{"proto":"static","ip":"203.0.113.5/24","gateway":"203.0.113.1"}`),
		[]byte(`{"proto":"static","ip":"203.0.113.5/24","gateway":"203.0.113.1","dns":["1.1.1.1"]}`),
		[]byte(`{"proto":"pppoe","username":"u","secret":"s"}`),
		[]byte(`{"proto":"pppoe","username":"u","secret":"s","service":"internet"}`),
	}
	for i, raw := range good {
		if err := validateIntentSpec("wan_config", raw); err != nil {
			t.Errorf("good %d: %v", i, err)
		}
	}
	bad := map[string][]byte{
		"not-json":           []byte(`{not json`),
		"missing-proto":      []byte(`{}`),
		"unknown-proto":      []byte(`{"proto":"wifi"}`),
		"static-no-ip":       []byte(`{"proto":"static","gateway":"10.0.0.1"}`),
		"static-no-gateway":  []byte(`{"proto":"static","ip":"10.0.0.5/24"}`),
		"static-bad-ip":      []byte(`{"proto":"static","ip":"not-an-ip","gateway":"10.0.0.1"}`),
		"static-bad-gateway": []byte(`{"proto":"static","ip":"10.0.0.5/24","gateway":"nope"}`),
		"static-bad-dns":     []byte(`{"proto":"static","ip":"10.0.0.5/24","gateway":"10.0.0.1","dns":["broken"]}`),
		"pppoe-no-username":  []byte(`{"proto":"pppoe","secret":"s"}`),
		"pppoe-no-secret":    []byte(`{"proto":"pppoe","username":"u"}`),
	}
	for name, raw := range bad {
		if err := validateIntentSpec("wan_config", raw); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// Creating a second enabled wan_config implicitly disables the first — the
// "switch ISP profile" UX gesture, enforced server-side so the invariant
// holds even if the UI omits to send a separate PATCH.
func TestHandleCreateIntent_WANConfigDisablesSiblings(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)

	first := `{"kind":"wan_config","name":"isp-a","enabled":true,"spec":{"proto":"dhcp"}}`
	if w := f.do(t, http.MethodPost, "/api/firewall/intents", first, c); w.Code != http.StatusCreated {
		t.Fatalf("create first: %d %s", w.Code, w.Body.String())
	}
	second := `{"kind":"wan_config","name":"isp-b","enabled":true,"spec":{"proto":"static","ip":"203.0.113.5/24","gateway":"203.0.113.1"}}`
	if w := f.do(t, http.MethodPost, "/api/firewall/intents", second, c); w.Code != http.StatusCreated {
		t.Fatalf("create second: %d %s", w.Code, w.Body.String())
	}

	w := f.do(t, http.MethodGet, "/api/firewall/intents", "", c)
	var rows []struct {
		Kind    string `json:"kind"`
		Enabled bool   `json:"enabled"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &rows)
	enabled := 0
	for _, r := range rows {
		if r.Kind == "wan_config" && r.Enabled {
			enabled++
		}
	}
	if enabled != 1 {
		t.Errorf("expected exactly 1 enabled wan_config, got %d", enabled)
	}
}

// PATCHing a wan_config to enabled=true also disables previously-enabled
// siblings — same invariant, different entry path.
func TestHandleUpdateIntent_WANConfigDisablesSiblings(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)

	w := f.do(t, http.MethodPost, "/api/firewall/intents",
		`{"kind":"wan_config","name":"isp-a","enabled":true,"spec":{"proto":"dhcp"}}`, c)
	var first struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &first)

	w = f.do(t, http.MethodPost, "/api/firewall/intents",
		`{"kind":"wan_config","name":"isp-b","enabled":false,"spec":{"proto":"pppoe","username":"u","secret":"s"}}`, c)
	var second struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &second)

	if w := f.do(t, http.MethodPatch, "/api/firewall/intents/"+second.ID, `{"enabled":true}`, c); w.Code != http.StatusOK {
		t.Fatalf("patch enable: %d %s", w.Code, w.Body.String())
	}

	w = f.do(t, http.MethodGet, "/api/firewall/intents", "", c)
	type row struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	var rows []row
	_ = json.Unmarshal(w.Body.Bytes(), &rows)
	got := map[string]bool{}
	for _, r := range rows {
		got[r.ID] = r.Enabled
	}
	if got[first.ID] || !got[second.ID] {
		t.Errorf("after enabling second: first.enabled=%v second.enabled=%v want false/true", got[first.ID], got[second.ID])
	}
}

func TestValidateIntentSpec_FirewallRule(t *testing.T) {
	// Minimum valid: just src + target.
	if err := validateIntentSpec("firewall_rule", []byte(`{"src":"lan","target":"accept"}`)); err != nil {
		t.Errorf("minimal valid rule: %v", err)
	}
	// Full valid: every optional field exercised.
	full := []byte(`{
		"src":"iot","dest":"wan","srcIp":"10.0.7.0/24","destPort":"443",
		"proto":"tcp","target":"reject","log":true,"comment":"block IoT egress"
	}`)
	if err := validateIntentSpec("firewall_rule", full); err != nil {
		t.Errorf("full valid rule: %v", err)
	}
	// Range port and ICMP.
	if err := validateIntentSpec("firewall_rule", []byte(`{"src":"wan","target":"drop","destPort":"8000-8100"}`)); err != nil {
		t.Errorf("port-range rule: %v", err)
	}
	if err := validateIntentSpec("firewall_rule", []byte(`{"src":"lan","target":"accept","proto":"icmp"}`)); err != nil {
		t.Errorf("icmp rule: %v", err)
	}

	bad := map[string][]byte{
		"not-json":       []byte(`{not json`),
		"missing-src":    []byte(`{"target":"accept"}`),
		"missing-tgt":    []byte(`{"src":"lan"}`),
		"bad-target":     []byte(`{"src":"lan","target":"yeet"}`),
		"bad-proto":      []byte(`{"src":"lan","target":"accept","proto":"sctp"}`),
		"bad-srcip":      []byte(`{"src":"lan","target":"accept","srcIp":"not-an-ip"}`),
		"bad-destip":     []byte(`{"src":"lan","target":"accept","destIp":"10.0.0.0/99"}`),
		"port-zero":      []byte(`{"src":"lan","target":"accept","destPort":"0"}`),
		"port-overflow":  []byte(`{"src":"lan","target":"accept","destPort":"99999"}`),
		"range-inverted": []byte(`{"src":"lan","target":"accept","destPort":"9000-8000"}`),
		"range-bad-hi":   []byte(`{"src":"lan","target":"accept","destPort":"100-abc"}`),
	}
	for name, raw := range bad {
		if err := validateIntentSpec("firewall_rule", raw); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// ============================================================================
// Metrics handler
// ============================================================================

func TestHandleGetMetrics_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/metrics/node-1", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleGetMetrics_WithFilter(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet,
		"/api/metrics/node-1?range=24h&metric=cpu_percent,mem_used_bytes", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestParseRange(t *testing.T) {
	cases := map[string]time.Duration{
		"":     time.Hour,
		"1h":   time.Hour,
		"5m":   5 * time.Minute,
		"15m":  15 * time.Minute,
		"6h":   6 * time.Hour,
		"24h":  24 * time.Hour,
		"junk": time.Hour,
	}
	for in, want := range cases {
		if got := parseRange(in); got != want {
			t.Errorf("parseRange(%q) = %v, want %v", in, got, want)
		}
	}
}

// ============================================================================
// Bundles / Updates handlers
// ============================================================================

func TestHandleListBundles_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/bundles", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleGetBundle_BadSha(t *testing.T) {
	f := newAPIFixture(t)
	w := f.do(t, http.MethodGet, "/api/bundles/zzz", "", nil) // open endpoint
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleGetBundle_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	w := f.do(t, http.MethodGet, "/api/bundles/"+strings.Repeat("a", 64), "", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleDeleteBundle_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodDelete, "/api/bundles/"+strings.Repeat("a", 64), "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestLooksLikeSHA256(t *testing.T) {
	cases := map[string]bool{
		strings.Repeat("a", 64): true,
		strings.Repeat("F", 64): true,
		strings.Repeat("a", 63): false,
		"":                      false,
		strings.Repeat("z", 64): false,
	}
	for in, want := range cases {
		if got := looksLikeSHA256(in); got != want {
			t.Errorf("looksLikeSHA256(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestHandleListUpdates_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/updates", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// TC-894-17 (geekdojo/geekdojo-brain#894): a fallen_back row reaches the API
// as "status":"fallen_back" with its note in "error".
func TestHandleListUpdates_FallenBackRow(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	now := time.Now().UTC()
	if err := f.updStore.CreateNodeUpdate(f.ctx, &updater.NodeUpdate{
		JobID: "j1", NodeID: "fw-1", BundleSHA256: "sha", ToVersion: "2026.10.3",
		Status: updater.NodeUpdateInProgress, StartedAt: now,
	}); err != nil {
		t.Fatalf("seed row: %v", err)
	}
	if err := f.updStore.UpdateNodeUpdate(f.ctx, "j1", updater.NodeUpdateCommitted, proto.SlotB, "2026.10.3", "", now); err != nil {
		t.Fatalf("commit row: %v", err)
	}
	const note = "After this update committed, the node started reporting version 2026.10.3-dev.168, not 2026.10.3. It fell back to its other slot or was reinstalled."
	if ok, err := f.updStore.MarkNodeUpdateFallenBack(f.ctx, "j1", note); err != nil || !ok {
		t.Fatalf("flip row: %v, %v", ok, err)
	}

	w := f.do(t, http.MethodGet, "/api/updates?nodeId=fw-1", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d (body %s)", w.Code, w.Body.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode %s: %v", w.Body.String(), err)
	}
	if len(rows) != 1 || rows[0]["status"] != "fallen_back" || rows[0]["error"] != note {
		t.Errorf("rows = %v, want one row with status fallen_back and the note in error", rows)
	}
}

func TestHandleCreateUpdate_BadJSON(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/updates", "{bad", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateUpdate_MissingFields(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/updates", `{}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateUpdate_RejectsFirewall(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	if err := f.inv.Insert(f.ctx, &proto.Node{ID: "fw-1", Role: proto.RoleFirewall, Hostname: "fw"}); err != nil {
		t.Fatalf("seed firewall node: %v", err)
	}
	w := f.do(t, http.MethodPost, "/api/updates", `{"nodeId":"fw-1","bundleSha256":"abc123"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for firewall target, got %d (body %s)", w.Code, w.Body.String())
	}
}

func TestHandleCreateUpdate_RejectsArchMismatch(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	// An arm64 node + an amd64 (rasputin-n100) bundle must be rejected before a
	// saga starts — RAUC would refuse the cross-arch bundle on the node anyway.
	if err := f.inv.Insert(f.ctx, &proto.Node{ID: "pi-1", Role: proto.RoleCompute, Hostname: "pi", Architecture: "arm64"}); err != nil {
		t.Fatalf("seed arm64 node: %v", err)
	}
	sha := strings.Repeat("a", 64)
	if err := f.updStore.CreateBundle(f.ctx, &updater.Bundle{
		SHA256: sha, Version: "2026.07.1-dev.74", Compatible: "rasputin-n100",
		Architecture: "amd64", StoragePath: "/dev/null", UploadedAt: time.Now(), UploadedBy: "test",
	}); err != nil {
		t.Fatalf("seed amd64 bundle: %v", err)
	}
	w := f.do(t, http.MethodPost, "/api/updates", `{"nodeId":"pi-1","bundleSha256":"`+sha+`"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for arch mismatch, got %d (body %s)", w.Code, w.Body.String())
	}
}

func TestHandleCreateSystemUpdate_MissingSha(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/updates/system", `{}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

// The soak knob is bounded here rather than left to the operator, because the
// cascade step's own timeout is two hours and a soak spends it doing nothing:
// an unbounded value is a way to fail a fleet update by timeout, which reads
// to the operator as a broken update rather than a bad setting.
func TestHandleCreateSystemUpdate_CanarySoakBounds(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	cases := []struct {
		name, body   string
		wantRejected bool
	}{
		{"negative", `{"version":"2026.08.4","canarySoakSeconds":-1}`, true},
		{"over the cap", `{"version":"2026.08.4","canarySoakSeconds":3601}`, true},
		{"at the cap", `{"version":"2026.08.4","canarySoakSeconds":3600}`, false},
		{"the default", `{"version":"2026.08.4"}`, false},
	}
	for _, tc := range cases {
		w := f.do(t, http.MethodPost, "/api/updates/system", tc.body, c)
		body := strings.TrimSpace(w.Body.String())
		// As above: the fixture registers no workflows, so an ACCEPTED spec
		// still 400s from the runner. Which layer rejected is the assertion.
		rejectedHere := strings.Contains(body, "canarySoakSeconds must be between")
		if rejectedHere != tc.wantRejected {
			t.Errorf("%s: handler-rejected=%v, want %v (status %d, body %s)",
				tc.name, rejectedHere, tc.wantRejected, w.Code, body)
		}
	}
}

// maxInFlight is rejected at the door for the values that cannot mean
// anything. A negative width is nonsense in both forms, and a percentage over
// 100 has lost track of what it is a percentage of — far likelier a typo than
// an intent, and one that would otherwise reach the clamp and be silently
// reinterpreted as "the whole tier bar one".
func TestHandleCreateSystemUpdate_MaxInFlightBounds(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	cases := []struct {
		name, body   string
		wantRejected bool
	}{
		{"negative", `{"version":"2026.08.4","maxInFlight":-1}`, true},
		{"negative percent", `{"version":"2026.08.4","maxInFlight":"-5%"}`, true},
		{"over 100 percent", `{"version":"2026.08.4","maxInFlight":"101%"}`, true},
		{"absolute", `{"version":"2026.08.4","maxInFlight":4}`, false},
		{"serial", `{"version":"2026.08.4","maxInFlight":1}`, false},
		{"percent", `{"version":"2026.08.4","maxInFlight":"20%"}`, false},
		{"absolute over the tier size is fine — the clamp handles it",
			`{"version":"2026.08.4","maxInFlight":9999}`, false},
		{"the default", `{"version":"2026.08.4"}`, false},
	}
	for _, tc := range cases {
		w := f.do(t, http.MethodPost, "/api/updates/system", tc.body, c)
		body := strings.TrimSpace(w.Body.String())
		// The fixture registers no workflows, so an accepted spec still 400s
		// from the runner. Which layer rejected is the assertion.
		rejectedHere := strings.Contains(body, "maxInFlight")
		if rejectedHere != tc.wantRejected {
			t.Errorf("%s: handler-rejected=%v, want %v (status %d, body %s)",
				tc.name, rejectedHere, tc.wantRejected, w.Code, body)
		}
	}
}

// The plan-preview endpoint (#95) is read-only and shares the spec-form rule
// with the dispatch endpoint. A resolution failure (e.g. an unknown bundle) is
// the operator's to see — 400 with the message — not a 500.
func TestHandleSystemUpdatePlan(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	cases := []struct {
		name, body   string
		wantStatus   int
		wantContains string
	}{
		{"neither form", `{}`, http.StatusBadRequest, "exactly one of version or bundleSha256"},
		{"both forms", `{"version":"2026.08.4","bundleSha256":"deadbeef"}`, http.StatusBadRequest, "exactly one of version or bundleSha256"},
		{"unknown bundle resolves to 400, not 500", `{"bundleSha256":"deadbeef"}`, http.StatusBadRequest, "not found"},
		// An empty fleet is a valid plan with no targets — 200, no job.
		{"valid version, empty fleet", `{"version":"2026.08.4","component":"os"}`, http.StatusOK, ""},
	}
	for _, tc := range cases {
		w := f.do(t, http.MethodPost, "/api/updates/system/plan", tc.body, c)
		if w.Code != tc.wantStatus {
			t.Errorf("%s: status = %d, want %d (body %s)", tc.name, w.Code, tc.wantStatus, w.Body.String())
		}
		if tc.wantContains != "" && !strings.Contains(w.Body.String(), tc.wantContains) {
			t.Errorf("%s: body %q, want it to contain %q", tc.name, w.Body.String(), tc.wantContains)
		}
	}
}

// maxFailures takes the same shape and the same bounds. `0` is explicitly
// VALID here and means unlimited — rejecting it would remove the only way to
// say "attempt every node whatever happens".
func TestHandleCreateSystemUpdate_MaxFailuresBounds(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	cases := []struct {
		name, body   string
		wantRejected bool
	}{
		{"negative", `{"version":"2026.08.4","maxFailures":-1}`, true},
		{"over 100 percent", `{"version":"2026.08.4","maxFailures":"150%"}`, true},
		{"unlimited", `{"version":"2026.08.4","maxFailures":0}`, false},
		{"absolute", `{"version":"2026.08.4","maxFailures":3}`, false},
		{"percent", `{"version":"2026.08.4","maxFailures":"15%"}`, false},
		{"the default", `{"version":"2026.08.4"}`, false},
	}
	for _, tc := range cases {
		w := f.do(t, http.MethodPost, "/api/updates/system", tc.body, c)
		body := strings.TrimSpace(w.Body.String())
		rejectedHere := strings.Contains(body, "maxFailures")
		if rejectedHere != tc.wantRejected {
			t.Errorf("%s: handler-rejected=%v, want %v (status %d, body %s)",
				tc.name, rejectedHere, tc.wantRejected, w.Code, body)
		}
	}
}

// Exactly one keying form. Accepting both would leave the plan silently
// choosing between "the release" and "this artifact", which are different
// runs on a mixed-arch cluster (ADR-0005 Decision 11).
func TestHandleCreateSystemUpdate_SpecForms(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	// The fixture registers no workflows, so an accepted spec still 400s —
	// from the RUNNER ("unknown job kind"), not the handler. Asserting on which
	// layer rejected is what actually distinguishes the cases here.
	cases := []struct {
		name, body   string
		wantRejected bool
	}{
		{"neither form", `{}`, true},
		{"both forms", `{"version":"2026.08.4","bundleSha256":"deadbeef"}`, true},
		{"unknown component", `{"version":"2026.08.4","component":"nope"}`, true},
		{"version form", `{"version":"2026.08.4"}`, false},
		{"version + component", `{"version":"2026.08.4","component":"fw"}`, false},
		{"bundle form", `{"bundleSha256":"deadbeef"}`, false},
	}
	for _, tc := range cases {
		w := f.do(t, http.MethodPost, "/api/updates/system", tc.body, c)
		body := strings.TrimSpace(w.Body.String())
		rejectedHere := strings.Contains(body, "exactly one of version or bundleSha256") ||
			strings.Contains(body, "unknown component")
		if rejectedHere != tc.wantRejected {
			t.Errorf("%s: handler-rejected=%v, want %v (status %d, body %s)",
				tc.name, rejectedHere, tc.wantRejected, w.Code, body)
		}
		if tc.wantRejected && w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", tc.name, w.Code)
		}
	}
}

func TestHandleUploadBundle_TooLarge(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	req := httptest.NewRequest(http.MethodPost, "/api/bundles", strings.NewReader(""))
	req.AddCookie(c)
	req.ContentLength = 1<<30 + 1 // just over the limit
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("want 413, got %d", w.Code)
	}
}

// ============================================================================
// BMC handlers
// ============================================================================

func TestHandleListBMCStates_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/bmc", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleBMCStatus_DefaultUnknown(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/bmc/never-queried/status", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "unknown") {
		t.Errorf("want unknown in body, got %s", w.Body.String())
	}
}

func TestHandleBMCPower_BadVerb(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/bmc/n/power/explode", "", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleBMCPower_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/bmc/n/power/on", "", c)
	// bmc.power workflow not registered with this runner → 400.
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

// ============================================================================
// Mesh handlers
// ============================================================================

func TestHandleMeshState(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/state", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// Fresh install — no intents, no apply ever — should NOT report pending.
// Mirrors TestHandleGetFirewallState_PendingFalseWhenFreshAndEmpty.
func TestHandleMeshState_PendingFalseWhenFreshAndEmpty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/state", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"pending":true`) {
		t.Errorf("fresh empty mesh should not be pending; body=%s", w.Body.String())
	}
}

// PATCH /api/mesh/keys/{id} — name + deviceHint editable, immutable fields
// rejected. enabled toggle explicitly rejected (semantically destructive for
// already-minted keys; the user is supposed to DELETE + recreate).
func TestHandleUpdateMeshKey(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	if w := f.do(t, http.MethodPost, "/api/mesh/keys",
		`{"name":"laptop","deviceHint":"old hint","reusable":false,"expiresIn":"24h"}`, c); w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	// Find the created intent's id.
	w := f.do(t, http.MethodGet, "/api/mesh/keys", "", c)
	var keys []map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &keys)
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	id, _ := keys[0]["id"].(string)
	if id == "" {
		t.Fatal("intent missing id")
	}
	t.Run("rename + hint succeeds", func(t *testing.T) {
		w := f.do(t, http.MethodPatch, "/api/mesh/keys/"+id, `{"name":"renamed","deviceHint":"new hint"}`, c)
		if w.Code != http.StatusOK {
			t.Errorf("want 200, got %d body=%s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"name":"renamed"`) {
			t.Errorf("rename didn't take: %s", w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"deviceHint":"new hint"`) {
			t.Errorf("hint didn't take: %s", w.Body.String())
		}
	})
	t.Run("enabled toggle rejected", func(t *testing.T) {
		w := f.do(t, http.MethodPatch, "/api/mesh/keys/"+id, `{"enabled":false}`, c)
		if w.Code != http.StatusBadRequest {
			t.Errorf("want 400 on enabled toggle, got %d", w.Code)
		}
	})
	t.Run("immutable fields rejected", func(t *testing.T) {
		cases := []string{
			`{"reusable":true}`,
			`{"user":"someone-else"}`,
			`{"expiresIn":"7d"}`,
			`{"tags":["tag:other"]}`,
		}
		for _, body := range cases {
			w := f.do(t, http.MethodPatch, "/api/mesh/keys/"+id, body, c)
			if w.Code != http.StatusBadRequest {
				t.Errorf("want 400 on %s, got %d", body, w.Code)
			}
		}
	})
	t.Run("404 for unknown id", func(t *testing.T) {
		w := f.do(t, http.MethodPatch, "/api/mesh/keys/ghost", `{"name":"x"}`, c)
		if w.Code != http.StatusNotFound {
			t.Errorf("want 404, got %d", w.Code)
		}
	})
}

// PATCH /api/mesh/routes/{id} — full edit: name, enabled, nodeId, cidr.
func TestHandleUpdateMeshRoute(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	spec, _ := json.Marshal(map[string]any{"name": "lan", "nodeId": "node-1", "cidr": "10.0.0.0/24"})
	now := time.Now().UTC()
	if err := f.mesh.Store().CreateIntent(f.ctx, &mesh.Intent{
		ID: "r-1", Kind: "subnet_route", Name: "lan",
		Enabled: true, Spec: spec, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	t.Run("rename + spec + toggle disable succeeds", func(t *testing.T) {
		w := f.do(t, http.MethodPatch, "/api/mesh/routes/r-1",
			`{"name":"lan-renamed","enabled":false,"cidr":"10.0.1.0/24"}`, c)
		if w.Code != http.StatusOK {
			t.Errorf("want 200, got %d body=%s", w.Code, w.Body.String())
		}
		body := w.Body.String()
		if !strings.Contains(body, `"name":"lan-renamed"`) ||
			!strings.Contains(body, `"enabled":false`) ||
			!strings.Contains(body, `"cidr":"10.0.1.0/24"`) {
			t.Errorf("update didn't take: %s", body)
		}
	})
	t.Run("404 for unknown id", func(t *testing.T) {
		w := f.do(t, http.MethodPatch, "/api/mesh/routes/ghost", `{"name":"x"}`, c)
		if w.Code != http.StatusNotFound {
			t.Errorf("want 404, got %d", w.Code)
		}
	})
}

// Creating an intent without applying flips pending=true. POST /api/mesh/keys
// inline-mints the Headscale key (mesh.md §6) so it lands in lastApplied state
// straight away — to test the unapplied path we poke the store directly with
// a route intent, which is a pure intent (no inline apply).
func TestHandleMeshState_PendingTrueAfterCreate(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	spec, _ := json.Marshal(map[string]any{"name": "lan", "nodeId": "node-1", "cidr": "10.0.0.0/24"})
	now := time.Now().UTC()
	if err := f.mesh.Store().CreateIntent(f.ctx, &mesh.Intent{
		ID: "i-1", Kind: "subnet_route", Name: "lan",
		Enabled: true, Spec: spec, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create route intent: %v", err)
	}
	w := f.do(t, http.MethodGet, "/api/mesh/state", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("get state: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"pending":true`) {
		t.Errorf("after unapplied create, pending should be true; body=%s", w.Body.String())
	}
}

// When HeadplaneURL isn't configured the field is omitted entirely so
// the UI can hide the sibling-tab link with a simple presence check.
func TestHandleMeshState_OmitsHeadplaneURLWhenUnset(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/state", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "headplaneUrl") {
		t.Errorf("headplaneUrl should be omitted when not set; body=%s", w.Body.String())
	}
}

// When configured, the URL is round-tripped verbatim so the UI can
// build a sibling-tab link without any normalization on the backend.
func TestHandleMeshState_SurfacesHeadplaneURL(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	// Mutate the service config in place — the fixture builds the
	// service with zero values, and the config is held by pointer-free
	// value, but the Service exposes Config() (by-value) which we can't
	// mutate. So we build a parallel server with the URL set.
	hpURL := "http://headplane.lan:3000"
	meshSvc := mesh.NewService(mesh.Config{
		LoginServer:  "http://mesh.local",
		DefaultUser:  "rasputin-operator",
		HeadplaneURL: hpURL,
	}, f.mesh.Store(), f.meshFake, mesh.NewNoopSupervisor())
	srv, err := NewServer(f.jobsStore, f.runner, f.inv, inventory.NewService(f.inv, f.nc, slog.New(slog.DiscardHandler)),
		f.fw, f.fwSvc, f.appsStore,
		f.metricsStore, f.updStore, f.verifier, f.bundleDir, f.srv.trustDir,
		meshSvc, f.bmcSvc, f.setupSvc, f.authSvc, nil /* obsStatus */, f.srv.busTokens, f.nc,
		f.srv.bus, f.srv.operatorSecrets, f.srv.nodeApps, f.srv.bmcCSR, f.srv.log, f.srv.newCorrelationID, f.srv.rec, f.srv.history)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/mesh/state", nil)
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"headplaneUrl":"`+hpURL+`"`) {
		t.Errorf("body missing headplane URL: %s", rec.Body.String())
	}
}

func TestHandleListMeshDevices_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/devices", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// fixedFingerprint is a trustFingerprinter that reports one value.
type fixedFingerprint string

func (f fixedFingerprint) Fingerprint() string { return string(f) }

// TC-741-23: each Rasputin device carries how the bundle its agent reports
// trusting compares with the api's, computed against the node trust service's
// Fingerprint(): a node still holding the CA an identity restore replaced
// reads "stale", one whose tailscaled has not reloaded reads "stale" with
// fingerprint "reload-pending", one that has not said reads "unreported",
// and user devices carry nothing. The trust field's JSON is today's shape,
// byte for byte.
func TestHandleListMeshDevices_CarriesTrust(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	ca := []byte("-----BEGIN CERTIFICATE-----\nORIGINAL\n-----END CERTIFICATE-----\n")
	f.srv.SetNodeTrust(fixedFingerprint(proto.TrustFingerprint(ca)))
	now := time.Now().UTC()
	ctx := context.Background()
	for id, meta := range map[string]map[string]any{
		"stale-1":   {proto.MetadataTrustFingerprint: "not-the-one"},
		"pending-1": {proto.MetadataTrustFingerprint: proto.TrustFingerprintReloadPending},
		"current-1": {proto.MetadataTrustFingerprint: proto.TrustFingerprint(ca)},
		"silent-1":  nil,
	} {
		if err := f.inv.Insert(ctx, &proto.Node{ID: id, Role: proto.RoleCompute, Hostname: id, Metadata: meta, FirstSeen: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
		if err := f.mesh.Store().UpsertDevice(ctx, &mesh.Device{HSID: "hs-" + id, Hostname: id, Kind: "rasputin", RasputinNodeID: id, FirstSeen: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.mesh.Store().UpsertDevice(ctx, &mesh.Device{HSID: "hs-laptop", Hostname: "laptop", Kind: "user", FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/mesh/devices", nil)
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var out []struct {
		HSID  string          `json:"hsId"`
		Trust json.RawMessage `json:"trust"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	got := map[string]string{}
	for _, d := range out {
		got[d.HSID] = string(d.Trust)
	}
	current := proto.TrustFingerprint(ca)
	want := map[string]string{
		"hs-stale-1":   `{"nodeId":"stale-1","state":"stale","fingerprint":"not-the-one"}`,
		"hs-pending-1": `{"nodeId":"pending-1","state":"stale","fingerprint":"reload-pending"}`,
		"hs-current-1": `{"nodeId":"current-1","state":"current","fingerprint":"` + current + `"}`,
		"hs-silent-1":  `{"nodeId":"silent-1","state":"unreported"}`,
		"hs-laptop":    ``,
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: trust = %s, want %s", id, got[id], w)
		}
	}
}

func TestHandleDeleteMeshDevice_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodDelete, "/api/mesh/devices/ghost", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

// --- /api/mesh/enroll-defaults/{nodeId} -----------------------------------

func TestHandleMeshEnrollDefaults_PrefillsFromAgentMetadata(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	if err := f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-5", Role: proto.RoleCompute, Hostname: "node-5",
		Metadata:  map[string]any{"primaryLanCidr": "192.168.50.0/24"},
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("inv.Insert: %v", err)
	}
	w := f.do(t, http.MethodGet, "/api/mesh/enroll-defaults/node-5", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		NodeID          string   `json:"nodeId"`
		AdvertiseRoutes []string `json:"advertiseRoutes"`
		PrimaryLanCidr  string   `json:"primaryLanCidr"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.NodeID != "node-5" {
		t.Errorf("nodeId: %q", resp.NodeID)
	}
	if resp.PrimaryLanCidr != "192.168.50.0/24" {
		t.Errorf("primaryLanCidr: %q", resp.PrimaryLanCidr)
	}
	if len(resp.AdvertiseRoutes) != 1 || resp.AdvertiseRoutes[0] != "192.168.50.0/24" {
		t.Errorf("advertiseRoutes: %v", resp.AdvertiseRoutes)
	}
}

// An agent from before 2026-09-04 reports the interface address with its
// mask. That is a DEFAULT the api is about to suggest, not something an
// operator typed, so it is canonicalized to the network here — the enroll
// endpoint itself refuses the host form (TestHandleMeshEnrollNode_RefusesHostBits).
func TestHandleMeshEnrollDefaults_CanonicalizesOldHostFormMetadata(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	if err := f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-old", Role: proto.RoleCompute, Hostname: "node-old",
		Metadata:  map[string]any{"primaryLanCidr": "192.168.1.149/24"},
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("inv.Insert: %v", err)
	}
	w := f.do(t, http.MethodGet, "/api/mesh/enroll-defaults/node-old", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		AdvertiseRoutes []string `json:"advertiseRoutes"`
		PrimaryLanCidr  string   `json:"primaryLanCidr"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.PrimaryLanCidr != "192.168.1.0/24" {
		t.Errorf("primaryLanCidr: %q, want the network 192.168.1.0/24", resp.PrimaryLanCidr)
	}
	if len(resp.AdvertiseRoutes) != 1 || resp.AdvertiseRoutes[0] != "192.168.1.0/24" {
		t.Errorf("advertiseRoutes: %v, want [192.168.1.0/24]", resp.AdvertiseRoutes)
	}
}

func TestHandleMeshEnrollDefaults_LANPeerAdvertisesNothing(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	// LAN-peer: even a node that reported a CIDR must not auto-advertise it —
	// the nodes sit on the operator's existing LAN.
	if err := f.setupSvc.SetMode(f.ctx, "lan_peer"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if err := f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-lp", Role: proto.RoleCompute, Hostname: "node-lp",
		Metadata:  map[string]any{"primaryLanCidr": "192.168.50.0/24"},
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("inv.Insert: %v", err)
	}
	w := f.do(t, http.MethodGet, "/api/mesh/enroll-defaults/node-lp", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"advertiseRoutes":[]`) {
		t.Errorf("LAN-peer should advertise nothing, got body=%s", w.Body.String())
	}
}

func TestHandleMeshEnrollDefaults_NoCIDRReturnsEmptyArray(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	if err := f.inv.Insert(f.ctx, &proto.Node{
		ID: "node-6", Role: proto.RoleCompute, Hostname: "node-6",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("inv.Insert: %v", err)
	}
	w := f.do(t, http.MethodGet, "/api/mesh/enroll-defaults/node-6", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	// JSON should have advertiseRoutes:[] (not null) so the UI can iterate.
	if !strings.Contains(w.Body.String(), `"advertiseRoutes":[]`) {
		t.Errorf("want empty array, got body=%s", w.Body.String())
	}
}

func TestHandleMeshEnrollDefaults_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/enroll-defaults/missing", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

// --- /api/mesh/ios-profile -------------------------------------------------

func TestHandleMeshIOSProfile_Missing404(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/ios-profile", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404 when root-ca.pem absent, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleMeshIOSProfile_ServesAppleAspenConfig(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	// Drop a fresh self-signed cert at <trustDir>/mesh-ca.pem (the Mesh
	// TLS CA — NOT root-ca.pem; that's the bundle-signing root which is
	// the wrong CA for the trust-Headscale use case).
	certPEM := freshSelfSignedCertPEM(t, "Rasputin API Test CA")
	caPath := filepath.Join(f.srv.trustDir, tlsca.ControlplaneCertFile)
	if err := os.WriteFile(caPath, certPEM, 0o644); err != nil {
		t.Fatalf("write mesh-ca.pem: %v", err)
	}
	w := f.do(t, http.MethodGet, "/api/mesh/ios-profile", "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "application/x-apple-aspen-config" {
		t.Errorf("content-type: %q", got)
	}
	if got := w.Header().Get("Content-Disposition"); got == "" {
		t.Error("content-disposition missing — iOS Safari won't trigger install prompt")
	}
	if !strings.Contains(w.Body.String(), "com.apple.security.root") {
		t.Errorf("body missing root payload type:\n%s", w.Body.String())
	}
}

// Verify the handler removes the node from Headscale before dropping the
// local cache row. Without this, a "deleted" device would re-appear on
// the next reconcile.
func TestHandleDeleteMeshDevice_RemovesFromHeadscale(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	ctx := context.Background()

	// Seed both the local cache and the fake Headscale.
	f.meshFake.nodes["hs-77"] = mesh.HSNode{ID: "hs-77", User: "alice", Hostname: "alice-laptop"}
	if err := f.mesh.Store().UpsertDevice(ctx, &mesh.Device{
		HSID: "hs-77", User: "alice", Hostname: "alice-laptop", Kind: "user",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed device: %v", err)
	}

	w := f.do(t, http.MethodDelete, "/api/mesh/devices/hs-77", "", c)
	if w.Code != http.StatusNoContent {
		t.Fatalf("want 204, got %d body=%s", w.Code, w.Body.String())
	}
	if _, ok := f.meshFake.nodes["hs-77"]; ok {
		t.Error("Headscale-side node was NOT removed")
	}
	rows, err := f.mesh.Store().ListDevices(ctx)
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	for _, d := range rows {
		if d.HSID == "hs-77" {
			t.Error("local cache row was NOT removed")
		}
	}
}

func TestHandleListMeshKeys_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/keys", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleCreateMeshKey_BadJSON(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/keys", "{bad", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateMeshKey_MissingName(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/keys", `{}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateMeshKey_Success(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/keys",
		`{"name":"my laptop","reusable":false,"ephemeral":false}`, c)
	if w.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d body=%s", w.Code, w.Body.String())
	}
	if f.meshFake.createCalls != 1 {
		t.Errorf("CreatePreAuthKey calls: want 1, got %d", f.meshFake.createCalls)
	}
}

func TestHandleDeleteMeshKey_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodDelete, "/api/mesh/keys/ghost", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleListMeshRoutes_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/mesh/routes", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

func TestHandleCreateMeshRoute_BadJSON(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/routes", "{bad", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateMeshRoute_MissingFields(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/routes", `{"name":"x"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleCreateMeshRoute_Success(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	body := `{"name":"lan","nodeId":"node-fw","cidr":"10.0.0.0/24"}`
	w := f.do(t, http.MethodPost, "/api/mesh/routes", body, c)
	if w.Code != http.StatusCreated {
		t.Errorf("want 201, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleDeleteMeshRoute_NotFound(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodDelete, "/api/mesh/routes/ghost", "", c)
	if w.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", w.Code)
	}
}

func TestHandleMeshApply_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/apply", "", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleMeshReconcile_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/reconcile", "", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestHandleMeshEnroll_UnknownKind(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	now := time.Now().UTC()
	if err := f.inv.Insert(f.ctx, &proto.Node{ID: "node-x", Role: proto.RoleCompute, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	w := f.do(t, http.MethodPost, "/api/mesh/enroll/node-x", "", c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

// Operator input with host bits set is refused at the form (400), with the
// value and the network it should be both named — not rewritten. This is
// what `tailscale up` would have said on the node twenty seconds later
// (e3bench-compute1 2026-09-04).
func TestHandleMeshEnrollNode_RefusesHostBits(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/enroll/node-x",
		`{"advertiseRoutes":["192.168.1.149/24"]}`, c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d body=%s", w.Code, w.Body.String())
	}
	for _, want := range []string{"192.168.1.149/24", "192.168.1.0/24"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("400 body should name %q, got %s", want, w.Body.String())
		}
	}
}

// ============================================================================
// Setup handlers (authenticated)
// ============================================================================

func TestHandleSetupInstallName_Empty(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/setup/install-name", `{}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 (empty name), got %d", w.Code)
	}
}

func TestHandleSetupInstallName_Success(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/setup/install-name", `{"name":"Test"}`, c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleSetupMesh_UnknownWorkflow(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/setup/mesh", "", c)
	// mesh.enroll_node workflow isn't registered → 400.
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

// The setup probe reads auth's FirstRun; a DB error fails setup/state rather
// than reporting a configured installation as having no users.
func TestHandleSetupState_FailsClosedWhenFirstRunCannotBeRead(t *testing.T) {
	f := newAPIFixture(t)
	_ = f.authStore.Close()
	w := f.do(t, http.MethodGet, "/api/setup/state", "", nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "hasUsers") {
		t.Fatalf("setup/state reported hasUsers on a DB error: %s", w.Body.String())
	}
}

func TestHandleSetupComplete_RequiredStepIncomplete(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/setup/complete", "", c)
	// The passkey step is satisfied by authenticate's user, but the install
	// name and deployment mode must be set too.
	if w.Code != http.StatusPreconditionFailed {
		t.Errorf("want 412, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleSetupMode_InvalidValue(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/setup/mode", `{"mode":"nope"}`, c)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 (invalid mode), got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleSetupMode_LANPeerSucceeds(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	// No firewall node registered — lan_peer must still be accepted.
	w := f.do(t, http.MethodPost, "/api/setup/mode", `{"mode":"lan_peer"}`, c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleSetupMode_FirewallModeGatedWithoutFirewallNode(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/setup/mode", `{"mode":"router"}`, c)
	if w.Code != http.StatusPreconditionFailed {
		t.Errorf("want 412 (no firewall node), got %d body=%s", w.Code, w.Body.String())
	}
}

func TestHandleSetupMode_FirewallModeAllowedWithFirewallNode(t *testing.T) {
	f := newAPIFixture(t)
	f.hasFirewallNode = true
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/setup/mode", `{"mode":"sub_segment"}`, c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d body=%s", w.Code, w.Body.String())
	}
}

// ============================================================================
// Alerts
// ============================================================================

func TestHandleListAlerts_Default(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/alerts", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// ============================================================================
// Obs status
// ============================================================================

// ============================================================================
// Alerts
// ============================================================================

// The api no longer receives alert notifications: rule alerts are read from
// VictoriaMetrics (alerts.Service.RunRuleSync), so the old receiver path must
// be served by nothing — with or without a session.
func TestAlertWebhookRouteIsGone(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	for _, cookie := range []*http.Cookie{nil, c} {
		req := httptest.NewRequest(http.MethodPost, "/api/alerts/webhook",
			strings.NewReader(`{"alerts":[{"status":"firing","labels":{"alertname":"x"}}]}`))
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("POST /api/alerts/webhook (session=%v) = %d, want 404", cookie != nil, w.Code)
		}
	}
}

// /api/obs/status defaults to Enabled=false when the fixture wires no
// obs subsystem in (the production path is gated on RASPUTIN_OBS_ENABLED;
// tests never bring up a real VM).
func TestHandleObsStatus_Default(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodGet, "/api/obs/status", "", c)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
	if got := w.Body.String(); !strings.Contains(got, `"enabled":false`) {
		t.Errorf("expected enabled:false, got: %s", got)
	}
}

// ============================================================================
// CORS preflight
// ============================================================================

func TestCORS_PreflightReturnsNoContent(t *testing.T) {
	f := newAPIFixture(t)
	req := httptest.NewRequest(http.MethodOptions, "/api/jobs", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Errorf("want 204, got %d", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Errorf("ACAO: %q", got)
	}
}

func TestCORS_NoOriginPassesThrough(t *testing.T) {
	f := newAPIFixture(t)
	w := f.do(t, http.MethodGet, "/healthz", "", nil)
	if w.Code != http.StatusOK {
		t.Errorf("want 200, got %d", w.Code)
	}
}

// ============================================================================
// atoiOr (handlers.go pure helper)
// ============================================================================

func TestAtoiOr(t *testing.T) {
	cases := []struct {
		in   string
		def  int
		want int
	}{
		{"", 50, 50},
		{"12", 50, 12},
		{"abc", 50, 50},
		{"-5", 50, 50},
		{"0", 50, 50},
	}
	for _, tc := range cases {
		if got := atoiOr(tc.in, tc.def); got != tc.want {
			t.Errorf("atoiOr(%q,%d) = %d, want %d", tc.in, tc.def, got, tc.want)
		}
	}
}

// ============================================================================
// subOf (F-1001-08)
// ============================================================================

// subOf is the principal's account id, never the name, and "" for a request
// that carries no person.
func TestSubOf(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := subOf(r); got != "" {
		t.Errorf("subOf(no principal) = %q, want empty", got)
	}
	r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Sub: "s-1", Name: "maya"}))
	if got := subOf(r); got != "s-1" {
		t.Errorf("subOf = %q, want the sub s-1", got)
	}
}

// ============================================================================
// writeJSON / writeError pass-through
// ============================================================================

func TestWriteJSON_SetsContentType(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSON(w, http.StatusOK, map[string]string{"a": "b"})
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type: %q", got)
	}
}

func TestWriteError(t *testing.T) {
	w := httptest.NewRecorder()
	writeError(w, http.StatusTeapot, "msg")
	if w.Code != http.StatusTeapot {
		t.Errorf("status: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "msg") {
		t.Errorf("body: %s", w.Body.String())
	}
}

// A user-device key is always tagged tag:user-device, carries the default
// 24h expiry when none is asked for, and its tags are recorded as minted.
func TestHandleCreateMeshKey_UserDeviceProfile(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	before := time.Now()
	w := f.do(t, http.MethodPost, "/api/mesh/keys", `{"name":"laptop"}`, c)
	if w.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d body=%s", w.Code, w.Body.String())
	}
	in := f.meshFake.lastCreate
	if len(in.Tags) != 1 || in.Tags[0] != mesh.UserDeviceTag {
		t.Errorf("minted tags = %v, want [%s]", in.Tags, mesh.UserDeviceTag)
	}
	if d := in.Expiry.Sub(before); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("default expiry %s from now, want 24h", d)
	}
	var got struct {
		mesh.Intent
		HSValue string `json:"hsValue"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var spec proto.PreAuthKeySpec
	_ = json.Unmarshal(got.Spec, &spec)
	if len(spec.Tags) != 1 || spec.Tags[0] != mesh.UserDeviceTag || spec.ExpiresIn != "24h0m0s" {
		t.Errorf("recorded spec = %+v", spec)
	}
	if got.HSValue == "" || got.HSID == "" {
		t.Errorf("the create response must show the key once: %+v", got)
	}

	// An explicit tag:user-device and a 7-day expiry are within the profile.
	w = f.do(t, http.MethodPost, "/api/mesh/keys", `{"name":"phone","tags":["tag:user-device"],"expiresIn":"168h"}`, c)
	if w.Code != http.StatusCreated {
		t.Fatalf("want 201 for the profile's own tag and max expiry, got %d body=%s", w.Code, w.Body.String())
	}
}

// Anything outside the user-device profile is refused with 400 before a key
// is minted or an intent recorded.
func TestHandleCreateMeshKey_RefusesOutsideTheProfile(t *testing.T) {
	cases := map[string]string{
		"reserved node tag":      `{"name":"x","tags":["tag:rasputin-node"]}`,
		"any reserved tag":       `{"name":"x","tags":["tag:rasputin-anything"]}`,
		"reserved tag alongside": `{"name":"x","tags":["tag:user-device","tag:rasputin-node"]}`,
		"other tag":              `{"name":"x","tags":["tag:server"]}`,
		"expiry over the cap":    `{"name":"x","expiresIn":"169h"}`,
		"expiry years":           `{"name":"x","expiresIn":"87600h"}`,
		"unparseable expiry":     `{"name":"x","expiresIn":"forever"}`,
		"negative expiry":        `{"name":"x","expiresIn":"-1h"}`,
		"zero expiry":            `{"name":"x","expiresIn":"0s"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			f := newAPIFixture(t)
			c := f.authenticate(t)
			w := f.do(t, http.MethodPost, "/api/mesh/keys", body, c)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("want 400, got %d body=%s", w.Code, w.Body.String())
			}
			if f.meshFake.createCalls != 0 {
				t.Errorf("a refused request minted %d key(s)", f.meshFake.createCalls)
			}
			w = f.do(t, http.MethodGet, "/api/mesh/keys", "", c)
			if strings.TrimSpace(w.Body.String()) != "[]" {
				t.Errorf("a refused request left an intent: %s", w.Body.String())
			}
		})
	}
}

// A failed mint leaves no intent behind: nothing mints it later.
func TestHandleCreateMeshKey_FailedMintRecordsNothing(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	f.meshFake.createErr = errors.New("headscale down")
	w := f.do(t, http.MethodPost, "/api/mesh/keys", `{"name":"x"}`, c)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d", w.Code)
	}
	w = f.do(t, http.MethodGet, "/api/mesh/keys", "", c)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("a failed mint left an intent: %s", w.Body.String())
	}
}

// The key's value is in the create response and nowhere else: not in the
// list, not in a PATCH response, not in the store.
func TestHandleCreateMeshKey_ValueShownOnceNeverStored(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	w := f.do(t, http.MethodPost, "/api/mesh/keys", `{"name":"laptop"}`, c)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID      string `json:"id"`
		HSValue string `json:"hsValue"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.HSValue == "" {
		t.Fatal("the create response must carry the key value")
	}
	for _, rd := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/mesh/keys", ""},
		{http.MethodPatch, "/api/mesh/keys/" + created.ID, `{"name":"renamed"}`},
	} {
		w := f.do(t, rd.method, rd.path, rd.body, c)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", rd.method, rd.path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), created.HSValue) || strings.Contains(w.Body.String(), "hsValue") {
			t.Errorf("%s %s echoes the key: %s", rd.method, rd.path, w.Body.String())
		}
	}
	got, err := f.srv.mesh.Store().GetIntent(context.Background(), created.ID)
	if err != nil || got == nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), created.HSValue) {
		t.Errorf("the stored intent carries the key: %s", raw)
	}
}

// A key minted for an intent that then cannot be recorded is expired: it
// would otherwise stay live on Headscale, unlisted and never shown.
func TestHandleCreateMeshKey_UnrecordedKeyIsExpired(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	_ = f.srv.mesh.Store().Close()
	w := f.do(t, http.MethodPost, "/api/mesh/keys", `{"name":"x"}`, c)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("want 500 when the intent cannot be recorded, got %d %s", w.Code, w.Body.String())
	}
	if f.meshFake.createCalls != 1 || len(f.meshFake.expired) != 1 || f.meshFake.expired[0] != "hsid-rasputin-operator" {
		t.Errorf("minted %d, expired %v; want the one minted key expired", f.meshFake.createCalls, f.meshFake.expired)
	}
	if strings.Contains(w.Body.String(), "plain-") {
		t.Errorf("the error response carries the key: %s", w.Body.String())
	}
}

// discardRecorder takes every audit record and keeps none: the auth service's
// signout records are not what these tests read.
type discardRecorder struct{}

func (discardRecorder) Record(context.Context, audit.Record) error { return nil }
