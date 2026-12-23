package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/vault"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/scheduler"
)

// App sign-in's clients (geekdojo/geekdojo-brain#1027, Identity 7.3).

const (
	// identityVaultDir is the identity service's file vault: a tmpfs the
	// identity unit mounts, owned by its uid, read by Keycloak's files-plaintext
	// vault provider on every lookup.
	identityVaultDir = "/run/rasputin-identity-vault"
	// identityServiceUID is the identity service's uid and gid, which own
	// every vault entry (the OS image's keycloak user).
	identityServiceUID = 991
	// vaultMaterializeTimeout bounds start's one pass that writes every
	// recorded app client's vault entry: a store read and one file write per
	// app. It only ends a pass gone far outside normal; the next deploy or
	// sweep writes what it did not.
	vaultMaterializeTimeout = 2 * time.Minute
)

// errIdentityNotStarted is a late-bound identity collaborator read before
// main bound it: the identity service is treated as not ready.
var errIdentityNotStarted = errors.New("the identity service's wiring has not started yet")

// ssoIdentityLate is the identity service's side of the app sign-in clients,
// bound once the converger, the migrations runner and the identity monitor
// are built. The app sagas are registered, and the identity state and the
// converger read SSOClients, before those exist, so each part is read
// through an atomic pointer that is nil until bind, as identityEvents' are.
// Unbound, the service reads not ready, so a write is deferred and a
// teardown refuses, both of which are true.
type ssoIdentityLate struct {
	conv  atomic.Pointer[converge.Converger]
	ready atomic.Pointer[func(context.Context) error]
	lag   atomic.Pointer[func(context.Context) (int, int, error)]
	// rows, sync and drain are the groups' side of an app's client
	// (geekdojo/geekdojo-brain#1205), bound by bindGroupApps once the
	// accounts are built: the record of each group's apps, the sync of what
	// they receive, and the drain whose pass's end runs it.
	rows  atomic.Pointer[accounts.GroupApps]
	sync  atomic.Pointer[accounts.GroupAppSync]
	drain atomic.Pointer[drainMarker]
}

// drainMarker marks the sign-in history drain dirty, so a pass runs and the
// sinks due at its end run (identityEvents).
type drainMarker interface{ markDirty() }

// bind installs the built collaborators.
func (l *ssoIdentityLate) bind(conv *converge.Converger, ready func(context.Context) error, lagging func(context.Context) (int, int, error)) {
	l.conv.Store(conv)
	l.ready.Store(&ready)
	l.lag.Store(&lagging)
}

func (l *ssoIdentityLate) EnsureAppClient(ctx context.Context, a flows.AppClient) (converge.AppClientOutcome, error) {
	c := l.conv.Load()
	if c == nil {
		return converge.AppClientOutcome{}, errIdentityNotStarted
	}
	return c.EnsureAppClient(ctx, a)
}

// EnsureClientRules writes an outside app's client
// (geekdojo/geekdojo-brain#1032), as EnsureAppClient writes a catalog app's.
func (l *ssoIdentityLate) EnsureClientRules(ctx context.Context, want flows.AppClientRules) (converge.AppClientOutcome, error) {
	c := l.conv.Load()
	if c == nil {
		return converge.AppClientOutcome{}, errIdentityNotStarted
	}
	return c.EnsureClientRules(ctx, want)
}

func (l *ssoIdentityLate) RemoveAppClient(ctx context.Context, clientID string) error {
	c := l.conv.Load()
	if c == nil {
		return errIdentityNotStarted
	}
	return c.RemoveAppClient(ctx, clientID)
}

// RemoveClient removes the client's group-app rows (apps.GroupAppRows).
// Unbound, it refuses, so an app delete stops rather than leave rows.
func (l *ssoIdentityLate) RemoveClient(ctx context.Context, clientID string) error {
	rows := l.rows.Load()
	if rows == nil {
		return errIdentityNotStarted
	}
	return rows.RemoveClient(ctx, clientID)
}

// GroupsClientCreated makes the group-app sync due and marks the drain, so
// the pass that follows runs it (F-1205-01). Unbound it does nothing: the
// sync is due on the first pass after start, which reads every app.
func (l *ssoIdentityLate) GroupsClientCreated(context.Context, string) {
	sync, drain := l.sync.Load(), l.drain.Load()
	if sync == nil || drain == nil {
		return
	}
	sync.ClientCreated()
	(*drain).markDirty()
}

func (l *ssoIdentityLate) Generation() uint64 {
	if c := l.conv.Load(); c != nil {
		return c.Generation()
	}
	return 0
}

func (l *ssoIdentityLate) Ready(ctx context.Context) error {
	if f := l.ready.Load(); f != nil {
		return (*f)(ctx)
	}
	return errIdentityNotStarted
}

func (l *ssoIdentityLate) Lagging(ctx context.Context) (applied, want int, err error) {
	if f := l.lag.Load(); f != nil {
		return (*f)(ctx)
	}
	return 0, 0, errIdentityNotStarted
}

// appSSODeps is what the app sign-in wiring takes from main.
type appSSODeps struct {
	mode string
	// dir is the vault directory (identityVaultDir).
	dir     string
	store   *apps.Store
	secrets apps.SecretSource
	// storeState is the secret store's state (appStoreState over the
	// readiness monitor), which the sweep's key folds in.
	storeState apps.SecretStoreState
	clusterID  string
	// write and remove are the vault entry's file operations
	// (atrest.WriteOwnedSecretFile, os.Remove).
	write  func(path string, data []byte, mode os.FileMode, uid, gid int) error
	remove func(path string) error
	log    *slog.Logger
}

// appSSO is what appSSOWiring built.
type appSSO struct {
	clients *apps.SSOClients
	// vault is the identity service's file vault, which the outside apps'
	// secrets share (geekdojo/geekdojo-brain#1032).
	vault *vault.Vault
	// late is the identity side, bound by bindIdentity; nil outside
	// keycloak.
	late *ssoIdentityLate
}

// appSSOWiring builds the vault and the sign-in client service. Under
// keycloak its identity side is the late-bound holder; in every other mode
// there is none, so a sign-in app is refused at deploy and every other app
// deploys as before. It does no I/O.
func appSSOWiring(d appSSODeps) (appSSO, error) {
	v, err := vault.New(vault.Deps{Dir: d.dir, Realm: identityRealm, UID: identityServiceUID, GID: identityServiceUID,
		Write: d.write, Remove: d.remove, Log: d.log})
	if err != nil {
		return appSSO{}, fmt.Errorf("app sign-in: %w", err)
	}
	clusterID := d.clusterID
	sd := apps.SSODeps{Store: d.store, Vault: v, Secrets: d.secrets, StoreState: d.storeState, Log: d.log,
		BackchannelBase: backchannelBase,
		RouteHosts: func(name string, exposeLAN bool) []string {
			tailnet, lan := mesh.AppRouteHosts(clusterID, name, exposeLAN)
			return []string{tailnet, lan}
		}}
	var late *ssoIdentityLate
	if d.mode == identityModeKeycloak {
		late = &ssoIdentityLate{}
		sd.Clients, sd.Ready, sd.Migrated, sd.GroupApps = late, late, late, late
	}
	c, err := apps.NewSSOClients(sd)
	if err != nil {
		return appSSO{}, fmt.Errorf("app sign-in: %w", err)
	}
	return appSSO{clients: c, vault: v, late: late}, nil
}

// bindIdentity binds the identity side once the converger is built, and
// returns the sweep's workflow and scheduler entry; nothing outside
// keycloak.
func (w appSSO) bindIdentity(conv identityConverge, monitor interface {
	Ready(ctx context.Context) error
}, ledger *jobs.Store, log *slog.Logger) (*jobs.Workflow, *scheduler.Entry, error) {
	if w.late == nil || conv.converger == nil {
		return nil, nil, nil
	}
	if monitor == nil || conv.migrations == nil || ledger == nil || log == nil {
		return nil, nil, errors.New("app sign-in: a collaborator is nil under keycloak")
	}
	w.late.bind(conv.converger, monitor.Ready, conv.migrations.Lagging)
	trig, err := converge.NewTrigger(converge.TriggerDeps{Kind: apps.SSOConvergeKind, Ready: monitor, Ledger: ledger,
		Cond: w.clients.SweepCond, CondErrLevel: slog.LevelWarn, Log: log})
	if err != nil {
		return nil, nil, fmt.Errorf("app sign-in: %w", err)
	}
	wf := w.clients.SSOConvergeWorkflow()
	return &wf, &scheduler.Entry{Kind: apps.SSOConvergeKind, Interval: storeAuditCheckEvery, Due: trig.Due}, nil
}

// bindGroupApps binds the groups' side of the app clients under keycloak:
// the accounts' one record of each group's apps, its sync, and the drain
// that runs the sync (geekdojo/geekdojo-brain#1205). It binds before the
// runner recovers any job, so no delete reads it unbound. Outside keycloak
// it does nothing; under keycloak a nil collaborator is an error, fatal to
// main.
func (w appSSO) bindGroupApps(rows *accounts.GroupApps, sync *accounts.GroupAppSync, drain drainMarker) error {
	if w.late == nil {
		return nil
	}
	if rows == nil || sync == nil || drain == nil {
		return errors.New("app sign-in: the group apps are nil under keycloak")
	}
	w.late.rows.Store(rows)
	w.late.sync.Store(sync)
	w.late.drain.Store(&drain)
	return nil
}

// register registers app.sso_reopen_window in every mode: outside keycloak
// its reopen step refuses with the not-ready sentence (#1028).
func (w appSSO) register(r *jobs.Runner) {
	r.Register(w.clients.ReopenWindowWorkflow())
}

// firstReader is the store readiness monitor's first-ready hook
// (storestate.Monitor).
type firstReader interface {
	OnFirstReady(ctx context.Context, fn func(context.Context))
}

// materializeOnStoreReady writes every recorded app client's vault entry on
// the store's first ready reading of this process, or once now on a cluster
// with no store (HKDF only), bounded by vaultMaterializeTimeout (F-1027-03).
func (w appSSO) materializeOnStoreReady(ctx context.Context, store firstReader) {
	onStoreFirstReady(ctx, store, w.clients.MaterializeAll)
}

// onStoreFirstReady runs run on the store's first ready reading of this
// process, or once now with no store (nil), each pass bounded by
// vaultMaterializeTimeout: the app clients' and the outside apps' vault
// passes (geekdojo/geekdojo-brain#1027, #1032).
func onStoreFirstReady(ctx context.Context, store firstReader, run func(context.Context)) {
	bounded := func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, vaultMaterializeTimeout)
		defer cancel()
		run(ctx)
	}
	if store == nil {
		go bounded(ctx)
		return
	}
	store.OnFirstReady(ctx, bounded)
}
