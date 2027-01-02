package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apprelay"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"
)

// The runner pool's wiring (geekdojo/geekdojo-brain#1228): the settings and
// recorded-versions store, opened before the catalog store so it is the
// catalog's recorder; the grant over it and the catalog's pending set; the
// pool service with its four job kinds; and the relay's pool endpoint.

// githubWebBase is GitHub's web base, where runnerstart's Actions-service
// calls go.
const githubWebBase = "https://github.com"

// openRunnerPoolStore opens the runner pool's tables in rasputin.db. main
// opens it before catalogsync.New, which records into it.
func openRunnerPoolStore(ctx context.Context, dbPath string, logger *slog.Logger) (*runnerpools.Store, error) {
	return runnerpools.OpenStore(ctx, dbPath, time.Now, logger)
}

// newRunnerPoolGrant is the runner-pool grant over the recorded versions and
// the catalog store's pending set. It has no write method.
func newRunnerPoolGrant(store *runnerpools.Store, cat *catalogsync.Store, logger *slog.Logger) (*runnerpools.Grant, error) {
	return runnerpools.NewGrant(runnerpools.GrantDeps{Bindings: store, Pending: cat.PendingVersions, Log: logger})
}

// withRunnerPoolGrant adds the runner-pool grant, and the catalog's pending
// retry as the deploy fact, to the app identity.
func withRunnerPoolGrant(identity apps.AppIdentity, grant *runnerpools.Grant, cat *catalogsync.Store) (apps.AppIdentity, error) {
	return identity.WithGrant(grant.Granted, grant.Held, cat.RetryPending)
}

// runnerPoolDeps is what the pool service is built from. Setup holds the
// configured BMC host (bmc.host_node_id), which SetMembers refuses as a
// board (geekdojo/geekdojo-brain#1233).
type runnerPoolDeps struct {
	DBPath    string
	Store     *runnerpools.Store
	Grant     *runnerpools.Grant
	Apps      *apps.Store
	Inventory *inventory.Store
	Setup     *setup.Store
	Tokens    runnerstart.Tokens
	Bus       *nats.Conn
	Runner    *jobs.Runner
	Jobs      *jobs.Store
	Log       *slog.Logger
}

// ledgerHold is how long a coordinator's reservations long poll waits for a
// change before it answers with what it has.
const ledgerHold = 10 * time.Second

// runnerPool is the runner pool's parts main wires: the service, the holds
// (for the updater, the BMC change and the api), the cleanup and the
// recoverer (for the start pass, the exit events and node registrations),
// and the attempt ledger for main to close.
type runnerPool struct {
	Service   *runnerpools.Service
	Holds     *runnerpools.Holds
	Cleanup   *runnerpools.Cleanup
	Recoverer *runnerpools.Recoverer
	Attempts  *runnerstart.Ledger
}

// newRunnerPoolService builds runnerstart over its attempt ledger and a
// plain GitHub client, the cleanup over its teardown, the holds and the
// reservation ledger (geekdojo/geekdojo-brain#1229), the image preloader
// over runnerstart (geekdojo/geekdojo-brain#1230), and the pool service over
// them, and registers the pool's job kinds. A board is eligible only once
// its agent verified the pool's images on it. ctx is the api's lifetime,
// which each node's recovery and every preload runs under.
func newRunnerPoolService(ctx context.Context, d runnerPoolDeps) (runnerPool, error) {
	newID := func() string { return ulid.Make().String() }
	bmcHost := bmcHostSetting{store: d.Setup}
	attempts, err := runnerstart.OpenLedger(ctx, d.DBPath, time.Now)
	if err != nil {
		return runnerPool{}, fmt.Errorf("runner start ledger: %w", err)
	}
	fail := func(err error) (runnerPool, error) {
		_ = attempts.Close()
		return runnerPool{}, err
	}
	base, err := url.Parse(githubWebBase)
	if err != nil {
		return fail(err)
	}
	starter, err := runnerstart.New(runnerstart.Deps{Tokens: d.Tokens, Apps: d.Apps, GitHub: &http.Client{Timeout: githubCallTimeout},
		GitHubBase: base, Bus: d.Bus, Explain: d.Inventory, Ledger: attempts, Now: time.Now, Sleep: runnerstart.SleepContext, Log: d.Log})
	if err != nil {
		return fail(err)
	}
	cleanup, err := runnerpools.NewCleanup(runnerpools.CleanupDeps{Ledger: d.Store, Jobs: d.Runner, JobStatus: d.Jobs, Teardown: starter, Log: d.Log})
	if err != nil {
		return fail(err)
	}
	holds, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: d.Store, Apps: d.Apps, BMC: bmcHost, Grant: d.Grant, Stop: cleanup, Log: d.Log})
	if err != nil {
		return fail(err)
	}
	ledger, err := runnerpools.NewLedger(runnerpools.LedgerDeps{Store: d.Store, Held: holds, NewID: newID, Now: time.Now, Hold: ledgerHold, Log: d.Log})
	if err != nil {
		return fail(err)
	}
	preloader, err := runnerpools.NewPreloader(runnerpools.PreloaderDeps{Sender: starter, Ctx: ctx, Now: time.Now, Log: d.Log})
	if err != nil {
		return fail(err)
	}
	recoverer, err := runnerpools.NewRecoverer(runnerpools.RecovererDeps{Recover: forgetThenRecover(preloader, cleanup.Recover), Ctx: ctx, Log: d.Log})
	if err != nil {
		return fail(err)
	}
	svc, err := runnerpools.New(runnerpools.Deps{Store: d.Store, Apps: d.Apps, Nodes: d.Inventory, BMC: bmcHost,
		Workers: preloader, Grant: d.Grant, Jobs: d.Runner, JobStatus: d.Jobs, Ledger: ledger, Cleanup: cleanup,
		Starter: starter, NewID: newID, Now: time.Now, Log: d.Log})
	if err != nil {
		return fail(err)
	}
	for _, w := range append(runnerpools.Workflows(svc), cleanup.Workflows()...) {
		d.Runner.Register(w)
	}
	return runnerPool{Service: svc, Holds: holds, Cleanup: cleanup, Recoverer: recoverer, Attempts: attempts}, nil
}

// forgetThenRecover is a registering node's recovery: the preloader forgets
// the node first, since a node that registers again may have lost its
// images, then the cleanup recovers it.
func forgetThenRecover(w interface{ Forget(node string) }, recover func(ctx context.Context, node string) error) func(ctx context.Context, node string) error {
	return func(ctx context.Context, node string) error {
		w.Forget(node)
		return recover(ctx, node)
	}
}

// startRunnerPools finishes the starts an earlier run left behind, runs the
// recovery of every node with a row (no agent is admitted yet, so each
// resubmits the cleanup whose job the restart ended), lets registrations
// recover, subscribes the worker exit events, and last subscribes the
// relay's pool endpoint on conn. main calls it after runner.Recover and
// before agents are admitted to the bus. The returned stop unsubscribes and
// waits for the calls in flight.
func startRunnerPools(ctx context.Context, rp runnerPool, conn *nats.Conn, logger *slog.Logger, ids func() string) (func(), error) {
	if err := rp.Service.ReconcileStarts(ctx); err != nil {
		// Not fatal: each row left is finished by the next start's reconcile,
		// and a reservation left starting only holds its board.
		logger.LogAttrs(ctx, slog.LevelError, "runner pool: starts left by an earlier run could not all be finished",
			slog.String("component", "runnerpools"), slog.String("event", "runnerpools.reconcile_failed"), slog.String("err", err.Error()))
	}
	if err := rp.Cleanup.RecoverAll(ctx); err != nil {
		// Not fatal: each node's next registration recovers it.
		logger.LogAttrs(ctx, slog.LevelWarn, "runner pool: the start pass could not read the nodes with rows",
			slog.String("component", "runnerpools"), slog.String("event", "runnerpools.recover_failed"), slog.String("err", err.Error()))
	}
	rp.Recoverer.Start()
	exits, err := conn.Subscribe(proto.RunnerWorkerExitedFilter, func(m *nats.Msg) { rp.Cleanup.OnExit(ctx, m.Subject, m.Data) })
	if err != nil {
		return nil, err
	}
	h, err := apprelay.NewPoolHandler(apprelay.PoolHandlerDeps{Service: rp.Service, Log: logger, IDs: ids})
	if err != nil {
		_ = exits.Unsubscribe()
		return nil, err
	}
	sub, err := h.Subscribe(conn)
	if err != nil {
		_ = exits.Unsubscribe()
		return nil, err
	}
	return func() {
		_ = sub.Unsubscribe()
		_ = exits.Unsubscribe()
		h.Close()
	}, nil
}
