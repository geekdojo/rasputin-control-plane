package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apprelay"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
)

// acceptCatalog stands in for the CMS verifier.
type acceptCatalog struct{}

func (acceptCatalog) VerifyForPurpose(string, string) error { return nil }

// wiredGrant is the runner-pool grant as main builds it, over a fresh
// rasputin.db and a catalog with no runner-pool tile: it grants nothing.
func wiredGrant(t *testing.T) *runnerpools.Grant {
	t.Helper()
	_, _, grant := wiredRunnerPoolStores(t)
	return grant
}

func wiredRunnerPoolStores(t *testing.T) (*runnerpools.Store, *catalogsync.Store, *runnerpools.Grant) {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	store, err := openRunnerPoolStore(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cat, err := catalogsync.New(t.TempDir(), acceptCatalog{}, tileschema.Bundle{SchemaVersion: tileschema.ContractMajor, Version: 1,
		PublishedAt: "2026-12-31T00:00:00Z", Tiles: []tileschema.BundleTile{{Tile: tileschema.Tile{ID: "plain", Name: "N", Tagline: "t",
			Description: "d", Collection: tileschema.CollectionEssentials, Arch: "both", ExposureDefault: "lan-only", RAMFloorMB: 256,
			Status: tileschema.StatusPreview}}}}, store)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := newRunnerPoolGrant(store, cat, log)
	if err != nil {
		t.Fatal(err)
	}
	return store, cat, grant
}

// mainSource is main.go's text, and at the offset of s in it.
func mainSource(t *testing.T) (string, func(s string) int) {
	t.Helper()
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	code := string(src)
	return code, func(s string) int {
		t.Helper()
		i := strings.Index(code, s)
		if i < 0 {
			t.Fatalf("main.go has no %q", s)
		}
		return i
	}
}

// TC-1228-26: the composition root. The runner-pool store is opened before
// the catalog store and is its recorder; the grant reads the catalog's
// pending set and the identity retries it; ghapp's grant is the runner-pool
// grant and githubTokenGrants is gone; the identity carries WithGrant with
// Any() false; the ledger is the real one (geekdojo/geekdojo-brain#1229,
// TC-1229-29); runnerstart gets a plain
// client with a timeout; the four kinds are registered; ReconcileStarts runs
// after Recover and before the pool endpoint subscribes, which is before
// agents are admitted, and it is closed at shutdown; public repositories stay
// off. runnerpools.New's and catalogsync.New's refusals of a nil dependency
// are their packages' tests (TestService_TC1228_26_NewRefusesEachNil,
// TestNew_RefusesWithoutARecorder_TC1228_26).
func TestRunnerPoolWiring_TC1228_26(t *testing.T) {
	code, at := mainSource(t)
	order := []string{
		"runnerPoolStore, err := openRunnerPoolStore(ctx, dbPath, logger)",
		"catalogsync.New(dataDir, catalogVerifier, catalogFloor, runnerPoolStore)",
		"newRunnerPoolGrant(runnerPoolStore, catalogStore, logger)",
		"newPoolCredentials(secretsSvc, appsStore, runnerPoolGrant, logger)",
		"withRunnerPoolGrant(appIdentity, runnerPoolGrant, catalogStore)",
		"newRunnerPoolService(ctx, runnerPoolDeps{",
		"runner.Recover(ctx)",
		"startRunnerPools(ctx, runnerPool, busSrv.Conn(), logger, cryptorand.Text)",
		"defer stopRunnerPools()",
		"admitAgents(ctx, logger, os.Exit,",
	}
	for i := 1; i < len(order); i++ {
		if at(order[i-1]) > at(order[i]) {
			t.Errorf("TC-1228-26 %q comes after %q", order[i-1], order[i])
		}
	}
	if !strings.Contains(code, "srv.SetRunnerPools(runnerPools)") {
		t.Error("TC-1228-26 the owner read is not wired")
	}
	// githubTokenGrants no longer exists anywhere in the package.
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if f == "runnerpool_wiring_test.go" {
			continue // this test names it to look for it
		}
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), "githubToken"+"Grants") || (!strings.HasSuffix(f, "_test.go") && strings.Contains(string(b), "NewTileGrants")) {
			t.Errorf("TC-1228-26 %s still names the tile grant list", f)
		}
	}
	if publicRepositoriesEnabled {
		t.Error("TC-1228-26 publicRepositoriesEnabled is true")
	}
	w, _ := os.ReadFile("runnerpool_wiring.go")
	for _, want := range []string{
		"Pending: cat.PendingVersions", "identity.WithGrant(grant.Granted, grant.Held, cat.RetryPending)",
		"Ledger: ledger", "GitHub: &http.Client{Timeout: githubCallTimeout}", "Sleep: runnerstart.SleepContext",
		"rp.Service.ReconcileStarts(ctx)",
	} {
		if !strings.Contains(string(w), want) {
			t.Errorf("TC-1228-26 runnerpool_wiring.go has no %q", want)
		}
	}
	if i, j := strings.Index(string(w), "rp.Service.ReconcileStarts(ctx)"), strings.Index(string(w), "h.Subscribe(conn)"); i < 0 || j < 0 || i > j {
		t.Error("TC-1228-26 ReconcileStarts does not run before the pool endpoint subscribes")
	}
}

// TC-1228-26 (run): the wiring functions build what main uses: ghapp's
// grant is the runner-pool grant, the identity's grant predicate is it with
// Any() false, and the four kinds are registered on the runner, the start
// system-only.
func TestRunnerPoolWiring_TC1228_26_Built(t *testing.T) {
	ctx := t.Context()
	store, cat, grant := wiredRunnerPoolStores(t)
	d := poolCredentialsDeps(untouchedStore{t}, openAppsStore(t), grant, nil, slog.New(slog.DiscardHandler))
	if d.Grants != grant {
		t.Error("TC-1228-26 ghapp.Deps.Grants is not the runner-pool grant")
	}
	identity, err := apps.NewAppIdentity(nil, noIssue{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.WithGrant(nil, grant.Held, cat.RetryPending); err == nil {
		t.Error("TC-1228-26 WithGrant took a nil grant")
	}
	if _, err := identity.WithGrant(grant.Granted, nil, cat.RetryPending); err == nil || !strings.Contains(err.Error(), "held predicate") {
		t.Errorf("TC-1228-26 WithGrant with a nil held predicate = %v, want it refused", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	identity, err = withRunnerPoolGrant(identity, grant, cat)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Any() {
		t.Error("TC-1228-26 Any() is true with the shipped empty tile list")
	}
	if identity.Granted(&apps.App{ID: "a", SourceTile: "plain", ComposeCatalogVersion: 1}) {
		t.Error("TC-1228-26 an app of a plain tile is granted")
	}

	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	dir := t.TempDir()
	db := filepath.Join(dir, "rasputin.db")
	js, err := jobs.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	runner := jobs.NewRunner(js, nc)
	appsStore := openAppsStore(t)
	inv, err := openInventory(ctx, db, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	setupStore, err := setup.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setupStore.Close() })
	deps := runnerPoolDeps{DBPath: db, Store: store, Grant: grant, Apps: appsStore, Inventory: inv,
		Tokens: noTokens{}, Bus: nc, Runner: runner, Jobs: js, Setup: setupStore, Log: slog.New(slog.DiscardHandler)}
	rp, err := newRunnerPoolService(ctx, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rp.Attempts.Close() })
	// TC-1229-29: the holds and the recoverer come back for main, and a
	// constructor's refusal is newRunnerPoolService's error.
	if rp.Holds == nil || rp.Recoverer == nil || rp.Cleanup == nil || rp.Service == nil {
		t.Errorf("TC-1229-29 newRunnerPoolService returned %+v", rp)
	}
	refused := deps
	refused.Store = nil
	if _, err := newRunnerPoolService(ctx, refused); err == nil {
		t.Error("TC-1229-29 a refused constructor was not newRunnerPoolService's error")
	}
	// With NoWorkerPath the pool reserves nothing: Reserve answers
	// unsupported (TC-1229-34 proves it over the service).
	if runnerpools.MsgUnsupported == "" {
		t.Error("TC-1229-29 MsgUnsupported is gone")
	}
	errPrepared := errors.New("prepared")
	for _, kind := range []string{runnerpools.SetMembersKind, runnerpools.SetNetworkKind, runnerpools.SetLimitKind, runnerpools.StartKind,
		runnerpools.ReleaseKind, runnerpools.RetireKind} {
		if _, err := runner.SubmitPrepared(ctx, kind, map[string]string{}, "test", func(string) error { return errPrepared }); !errors.Is(err, errPrepared) {
			t.Errorf("TC-1228-26 %s: %v, want it registered", kind, err)
		}
	}
	stop, err := startRunnerPools(ctx, rp, nc, slog.New(slog.DiscardHandler), func() string { return "cid" })
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

// noIssue is an identity issuer for a test that only reads the switch.
type noIssue struct{}

func (noIssue) Issue(context.Context, *apps.App) error  { return nil }
func (noIssue) Revoke(context.Context, *apps.App) error { return nil }

// ---- Fix thread (geekdojo/geekdojo-brain#1228): relay teardown on delete ----

const relayNode = "node-n"

// relayDeleteRig is main's app identity over a real runner-pool store
// holding one recorded version of tile "pool-t", a real apprelay.Issuer and
// an in-process bus, with node relayNode registered.
type relayDeleteRig struct {
	nc      *nats.Conn
	inv     *inventory.Store
	apps    *apps.Store
	grant   *runnerpools.Grant
	cat     *catalogsync.Store
	h1      string
	secrets apps.DeleteSecretsDeps
}

func newRelayDeleteRig(t *testing.T, online bool) *relayDeleteRig {
	t.Helper()
	ctx := t.Context()
	store, cat, grant := wiredRunnerPoolStores(t)
	r := &relayDeleteRig{grant: grant, cat: cat, h1: "services:\n  coordinator:\n    image: c\n", apps: openAppsStore(t)}
	if err := store.RecordRunnerPoolVersions(ctx, []catalogsync.RunnerPoolVersion{{TileID: "pool-t", Compose: r.h1, CatalogVersion: 1}}); err != nil {
		t.Fatal(err)
	}
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	var err error
	if r.nc, err = nats.Connect(srv.ClientURL()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.nc.Close)
	if r.inv, err = openInventory(ctx, filepath.Join(t.TempDir(), "inv.db"), time.Now); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.inv.Close() })
	seen := time.Now().UTC()
	if !online {
		seen = seen.Add(-24 * time.Hour)
	}
	if err := r.inv.Insert(ctx, &proto.Node{ID: relayNode, Role: proto.RoleCompute, Hostname: relayNode + ".test", FirstSeen: seen, LastSeen: seen}); err != nil {
		t.Fatal(err)
	}
	log, _ := logkittest.New()
	r.secrets = apps.DeleteSecretsDeps{Secrets: noAppSecretDeletes{}, Store: appStoreState{}, Log: log}
	return r
}

// identity is main's identity: newAppIdentity, then withRunnerPoolGrant.
func (r *relayDeleteRig) identity(t *testing.T) apps.AppIdentity {
	t.Helper()
	identity, err := newAppIdentity(nil, r.nc, r.inv)
	if err != nil {
		t.Fatal(err)
	}
	return r.withGrant(t, identity)
}

// countedIdentity is newAppIdentity's build over a bus that counts the
// Issuer's requests.
func (r *relayDeleteRig) countedIdentity(t *testing.T, bus apprelay.Requester) apps.AppIdentity {
	t.Helper()
	issuer, err := apprelay.NewIssuer(apprelay.IssuerDeps{Bus: bus, Silence: r.inv})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := apps.NewAppIdentity(appIdentityGrants, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return r.withGrant(t, identity)
}

func (r *relayDeleteRig) withGrant(t *testing.T, identity apps.AppIdentity) apps.AppIdentity {
	t.Helper()
	identity, err := withRunnerPoolGrant(identity, r.grant, r.cat)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func (r *relayDeleteRig) install(t *testing.T, id, tile, compose string) *apps.App {
	t.Helper()
	now := time.Now().UTC()
	a := &apps.App{ID: id, Name: "app-" + strings.ToLower(id[20:]), ComposeYAML: compose, TargetNode: relayNode, SourceTile: tile,
		LastStatus: proto.AppStatusStopped, CreatedAt: now, UpdatedAt: now}
	if tile != "" {
		a.ComposeCatalogVersion = 1
	}
	if err := r.apps.Create(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	return a
}

// relayAgent answers docker.stop and app.leaf on relayNode, and app.relay
// when withRelay, recording each relay command.
type relayAgent struct {
	mu     sync.Mutex
	relays []proto.AppRelayCmd
	deploy []proto.AppDeployCmd
}

func (a *relayAgent) relayCmds() []proto.AppRelayCmd {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.relays)
}

func startRelayAgent(t *testing.T, nc *nats.Conn, withRelay bool) *relayAgent {
	t.Helper()
	a := &relayAgent{}
	answer := func(subject string, reply func(m *nats.Msg) any) {
		sub, err := nc.Subscribe(subject, func(m *nats.Msg) {
			b, _ := json.Marshal(reply(m))
			_ = m.Respond(b)
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sub.Unsubscribe() })
	}
	answer(proto.AppStopSubject(relayNode), func(*nats.Msg) any { return proto.AppStopAck{OK: true, Status: proto.AppStatusStopped} })
	answer(proto.AppLeafSubject(relayNode), func(*nats.Msg) any { return proto.AppLeafAck{OK: true} })
	answer(proto.AppDeploySubject(relayNode), func(m *nats.Msg) any {
		var cmd proto.AppDeployCmd
		_ = json.Unmarshal(m.Data, &cmd)
		a.mu.Lock()
		a.deploy = append(a.deploy, cmd)
		a.mu.Unlock()
		return proto.AppDeployAck{OK: true, Status: proto.AppStatusRunning}
	})
	if withRelay {
		answer(proto.AppRelaySubject(relayNode), func(m *nats.Msg) any {
			var cmd proto.AppRelayCmd
			_ = json.Unmarshal(m.Data, &cmd)
			a.mu.Lock()
			a.relays = append(a.relays, cmd)
			a.mu.Unlock()
			return proto.AppRelayAck{OK: true}
		})
	}
	return a
}

// stepsRun is what a saga's run saw.
type stepsRun struct {
	names []string
	logs  []string
	took  map[string]time.Duration
	err   error
}

// runSaga runs w's steps in order for appID, as the runner does.
func runSaga(t *testing.T, w jobs.Workflow, nc *nats.Conn, appID string) stepsRun {
	t.Helper()
	run := stepsRun{took: map[string]time.Duration{}}
	prior := map[string]json.RawMessage{}
	for _, s := range w.Steps {
		run.names = append(run.names, s.Name)
		ctx, cancel := context.WithTimeout(t.Context(), s.Timeout)
		sc := &jobs.StepCtx{Ctx: ctx, JobID: "job-" + appID, Spec: json.RawMessage(`{"appId":"` + appID + `"}`), NATS: nc, PriorResults: prior,
			Log: func(level, msg string) { run.logs = append(run.logs, level+": "+msg) }}
		start := time.Now()
		out, err := s.Do(sc)
		run.took[s.Name] = time.Since(start)
		cancel()
		if out != nil {
			prior[s.Name] = out
		}
		if err != nil {
			run.err = fmt.Errorf("%s: %w", s.Name, err)
			return run
		}
	}
	return run
}

func (r *relayDeleteRig) delete(t *testing.T, identity apps.AppIdentity, appID string) stepsRun {
	t.Helper()
	w, err := apps.DeleteWorkflow(r.apps, r.inv, r.nc, nil, r.secrets, identity, mainSSO(t, identityModeOff, r.apps).clients)
	if err != nil {
		t.Fatal(err)
	}
	return runSaga(t, w, r.nc, appID)
}

var fiveDeleteSteps = []string{"stop", "teardown_leaf", "teardown_sso_client", "remove", "destroy_secrets"}

// TC-1228-52: main's identity removes the relay socket of every app of a
// recorded runner-pool tile, the one whose grant an edit lost included,
// and of no other app; every delete has the five steps and succeeds.
func TestRunnerPoolWiring_TC1228_52_DeleteRemovesTheRelay(t *testing.T) {
	r := newRelayDeleteRig(t, true)
	identity := r.identity(t)
	agent := startRelayAgent(t, r.nc, true)
	edited := r.install(t, "01J9ZK3Q0M8X7Y6W5V4T3S2R1A", "pool-t", r.h1+"# edited\n")
	current := r.install(t, "01J9ZK3Q0M8X7Y6W5V4T3S2R1B", "pool-t", r.h1)
	custom := r.install(t, "01J9ZK3Q0M8X7Y6W5V4T3S2R1C", "", r.h1)
	plain := r.install(t, "01J9ZK3Q0M8X7Y6W5V4T3S2R1D", "plain", "services: {}\n")

	// (a) The edited app is not granted: its deploy carries no Relay.
	log, _ := logkittest.New()
	_, hkdf := loadAppSecrets(t.Context(), log, func(code int) { t.Fatalf("loadAppSecrets exited %d", code) }, t.TempDir())
	deploy, err := apps.DeployWorkflow(r.apps, r.inv, r.nc, nil, hkdf, identity, mainPlatformValues(t), mainSSO(t, identityModeOff, r.apps).clients)
	if err != nil {
		t.Fatal(err)
	}
	if run := runSaga(t, deploy, r.nc, edited.ID); run.err != nil {
		t.Fatalf("TC-1228-52 (a) deploy: %v", run.err)
	}
	agent.mu.Lock()
	if len(agent.deploy) != 1 || agent.deploy[0].Relay {
		t.Errorf("TC-1228-52 (a) deploy commands %+v, want one with no Relay", agent.deploy)
	}
	agent.mu.Unlock()

	for _, c := range []struct {
		label      string
		app        *apps.App
		wantRemove bool
	}{
		{"(a) an edited app of T", edited, true},
		{"(b) an app of T at H1", current, true},
		{"(c) a custom app", custom, false},
		{"(c) an app of an ordinary tile", plain, false},
	} {
		before := len(agent.relayCmds())
		run := r.delete(t, identity, c.app.ID)
		if run.err != nil {
			t.Errorf("TC-1228-52 %s: the delete failed: %v", c.label, run.err)
		}
		if !slices.Equal(run.names, fiveDeleteSteps) {
			t.Errorf("TC-1228-52 (d) %s: steps %v", c.label, run.names)
		}
		got := agent.relayCmds()[before:]
		want := 0
		if c.wantRemove {
			want = 1
		}
		if len(got) != want || (want == 1 && (got[0].AppID != c.app.ID || got[0].Op != proto.AppRelayRemove)) {
			t.Errorf("TC-1228-52 %s: relay commands %+v, want %d remove for %s", c.label, got, want, c.app.ID)
		}
	}
}

// countingBus counts the relay requests an Issuer sends.
type countingBus struct {
	nc    *nats.Conn
	relay atomic.Int32
}

func (b *countingBus) RequestWithContext(ctx context.Context, subj string, data []byte) (*nats.Msg, error) {
	if subj == proto.AppRelaySubject(relayNode) {
		b.relay.Add(1)
	}
	return b.nc.RequestWithContext(ctx, subj, data)
}

// TC-1228-53: on an older agent (no app.relay) and on an offline node, an
// app with no relay sends no relay request and logs nothing about one; a
// held app that was never issued a socket gets one WARN and no wait.
func TestRunnerPoolWiring_TC1228_53_NoWaitNoWarning(t *testing.T) {
	for name, online := range map[string]bool{"an older agent": true, "an offline node": false} {
		t.Run(name, func(t *testing.T) {
			r := newRelayDeleteRig(t, online)
			bus := &countingBus{nc: r.nc}
			identity := r.countedIdentity(t, bus)
			if online {
				startRelayAgent(t, r.nc, false)
			}
			for _, a := range []*apps.App{
				r.install(t, "01J9ZK3Q0M8X7Y6W5V4T3S2R1C", "", "services: {}\n"),
				r.install(t, "01J9ZK3Q0M8X7Y6W5V4T3S2R1D", "plain", "services: {}\n"),
			} {
				run := r.delete(t, identity, a.ID)
				if run.err != nil {
					t.Fatalf("TC-1228-53 (a) %s: %v", a.ID, run.err)
				}
				for _, l := range run.logs {
					if strings.Contains(l, "relay") {
						t.Errorf("TC-1228-53 (a) %s logged %q", a.ID, l)
					}
				}
			}
			if n := bus.relay.Load(); n != 0 {
				t.Errorf("TC-1228-53 (a) %d relay requests for apps with no relay", n)
			}
			held := r.install(t, "01J9ZK3Q0M8X7Y6W5V4T3S2R1E", "pool-t", r.h1)
			run := r.delete(t, identity, held.ID)
			if run.err != nil {
				t.Fatalf("TC-1228-53 (b) the delete failed: %v", run.err)
			}
			var warns []string
			for _, l := range run.logs {
				if strings.Contains(l, "relay teardown of") {
					warns = append(warns, l)
				}
			}
			prefix := "warn: relay teardown of " + held.ID + " on " + relayNode + " failed: apprelay: remove the relay socket of " + held.ID + ": node " + relayNode
			if len(warns) != 1 || !strings.HasPrefix(warns[0], prefix) {
				t.Errorf("TC-1228-53 (b) relay lines %v, want one WARN starting %q", warns, prefix)
			}
			if n := bus.relay.Load(); n != 1 {
				t.Errorf("TC-1228-53 (b) %d relay requests, want 1", n)
			}
			if d := run.took["teardown_leaf"]; d >= 2*time.Second {
				t.Errorf("TC-1228-53 (b) teardown_leaf took %v, want under 2s", d)
			}
		})
	}
}
