package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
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
// Any() false; the ledger is LedgerUnsupported; runnerstart gets a plain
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
		"startRunnerPools(ctx, runnerPools, busSrv.Conn(), logger, cryptorand.Text)",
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
		"Pending: cat.PendingVersions", "identity.WithGrant(grant.Granted, cat.RetryPending)",
		"Ledger: runnerpools.LedgerUnsupported{}", "GitHub: &http.Client{Timeout: githubCallTimeout}", "Sleep: runnerstart.SleepContext",
		"svc.ReconcileStarts(ctx)",
	} {
		if !strings.Contains(string(w), want) {
			t.Errorf("TC-1228-26 runnerpool_wiring.go has no %q", want)
		}
	}
	if i, j := strings.Index(string(w), "svc.ReconcileStarts(ctx)"), strings.Index(string(w), "h.Subscribe(conn)"); i < 0 || j < 0 || i > j {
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
	if _, err := identity.WithGrant(nil, cat.RetryPending); err == nil {
		t.Error("TC-1228-26 WithGrant took a nil grant")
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
	svc, ledger, err := newRunnerPoolService(ctx, runnerPoolDeps{DBPath: db, Store: store, Grant: grant, Apps: appsStore, Inventory: inv,
		Tokens: noTokens{}, Bus: nc, Runner: runner, Jobs: js, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	errPrepared := errors.New("prepared")
	for _, kind := range []string{runnerpools.SetMembersKind, runnerpools.SetNetworkKind, runnerpools.SetLimitKind, runnerpools.StartKind} {
		if _, err := runner.SubmitPrepared(ctx, kind, map[string]string{}, "test", func(string) error { return errPrepared }); !errors.Is(err, errPrepared) {
			t.Errorf("TC-1228-26 %s: %v, want it registered", kind, err)
		}
	}
	stop, err := startRunnerPools(ctx, svc, nc, slog.New(slog.DiscardHandler), func() string { return "cid" })
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

// noIssue is an identity issuer for a test that only reads the switch.
type noIssue struct{}

func (noIssue) Issue(context.Context, *apps.App) error  { return nil }
func (noIssue) Revoke(context.Context, *apps.App) error { return nil }
