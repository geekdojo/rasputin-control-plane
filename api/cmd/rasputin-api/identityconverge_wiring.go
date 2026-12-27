package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"time"

	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/scheduler"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The identity realm's lifecycle on facts (geekdojo/geekdojo-brain#981,
// Identity 3.5), under keycloak only: the features check the identity state
// reads, and identity.converge, identity.migrate and identity.arm with their
// triggers, read on the identity check's cadence (storeAuditCheckEvery, K03).

const (
	// identityBuildConf is the shipped build options the features check
	// compares the running service with (scripts/build-release.sh).
	identityBuildConf = "/usr/share/rasputin/identity/keycloak-build.conf"
	// identityArmedMarker is identity.arm's marker; the OS's stage step
	// removes the staged realm import once it is present.
	identityArmedMarker = "/var/lib/rasputin/identity/armed"
	// identityRealmStepTimeout bounds one converge, migrate or arm step: a
	// few Admin API calls. It only marks a job gone far outside that as
	// dead, and decides nothing else.
	identityRealmStepTimeout = 5 * time.Minute
)

// identityFeatures is the identity state's features check under keycloak,
// and nil in every other mode. A nil session under keycloak is nil too,
// which identityStateWiring refuses.
func identityFeatures(mode string, session *idclient.Session, log *slog.Logger) func(context.Context, string) (bool, error) {
	if mode != identityModeKeycloak || session == nil || log == nil {
		return nil
	}
	f, err := converge.NewFeatureCheck(session, func() ([]byte, error) { return os.ReadFile(identityBuildConf) }, log)
	if err != nil {
		return nil
	}
	return f.Mismatch
}

// identityConvergeDeps is what the wiring takes from main.
type identityConvergeDeps struct {
	mode     string
	session  *idclient.Session
	monitor  *identitystate.Monitor
	ledger   *jobs.Store
	settings *setup.Store
	// createArmed creates the armed marker once (atrest.CreateSecretFile);
	// stat reads whether it is there (os.Stat).
	createArmed func(path string, data []byte) error
	stat        func(path string) (fs.FileInfo, error)
	// console is the console client's redirect and back-channel URLs, set
	// only while the doors are on (consoleConvergeInputs).
	console consoleInputs
	// firstRun is the first-run predicate (authStore.FirstRun, C03): the
	// recovery-codes default action follows it (#990).
	firstRun func(ctx context.Context) (bool, error)
	// appBindings are the app clients' sign-in variants (SSOClients.Bindings,
	// #1027): every app whose client record is a hash.
	appBindings func(ctx context.Context) (map[string]flows.Variant, error)
	// clock is the one clock-sync fact (clockSyncFact), shared with the
	// console sign-in so an outage has one state and one WARN
	// (geekdojo/geekdojo-brain#1150).
	clock auth.ClockFact
	// rand is crypto/rand.Reader: a minted signing certificate's serial
	// (geekdojo/geekdojo-brain#1033).
	rand io.Reader
	now  func() time.Time
	log  *slog.Logger
}

// identityConverge is what identityConvergeWiring built. Every field is
// empty outside keycloak.
type identityConverge struct {
	workflows []jobs.Workflow
	entryList []scheduler.Entry
	converger *converge.Converger
	// migrations is the realm migrations' runner: its record gates the app
	// clients' writes (#1027).
	migrations *migrations.Runner
	// keeper is the signing key's Check and rotation (#1033).
	keeper *signingkey.Keeper
	log    *slog.Logger
}

// controlGated is the auth service's control-lock setter (*auth.Service).
type controlGated interface {
	SetControlGate(g auth.ControlGate, log *slog.Logger)
}

// wireControlGate installs one control gate on the auth service under
// keycloak: the converger's, then each extra gate's, the first error
// locking control, a nil extra skipped (the group-role integrity check's,
// geekdojo/geekdojo-brain#1195). In every other mode there is no converger
// and nothing is installed, so control is never locked
// (geekdojo/geekdojo-brain#987, F-987-10).
func wireControlGate(svc controlGated, w identityConverge, extra ...auth.ControlGate) {
	if w.converger == nil {
		return
	}
	gates := []auth.ControlGate{w.converger.ControlGate}
	for _, g := range extra {
		if g != nil {
			gates = append(gates, g)
		}
	}
	svc.SetControlGate(firstGateError(gates), w.log)
}

// firstGateError is one gate answering each gate's error in order, the
// first that refuses.
func firstGateError(gates []auth.ControlGate) auth.ControlGate {
	return func(ctx context.Context) error {
		for _, g := range gates {
			if err := g(ctx); err != nil {
				return err
			}
		}
		return nil
	}
}

// doorBindings is the converger as the door policy's client pause, or nil
// outside keycloak, which the policy answers by pausing every client
// outside the door table (geekdojo/geekdojo-brain#987, F-987-18).
func (w identityConverge) doorBindings() policy.Bindings {
	if w.converger == nil {
		return nil
	}
	return w.converger
}

// convergeSinks are the converger's sinks on the sign-in history drain: its
// admin-event recheck; and the user sinks others add (the designation
// observer, #994). All are empty outside keycloak.
type convergeSinks struct {
	admin []events.AdminSink
	pass  []events.PassSink
	user  []events.UserSink
}

// eventSinks is the converger as an admin and a pass sink, or none.
func (w identityConverge) eventSinks() convergeSinks {
	if w.converger == nil {
		return convergeSinks{}
	}
	return convergeSinks{admin: []events.AdminSink{w.converger, w.keeper}, pass: []events.PassSink{w.converger}}
}

// installSigningKey gives the api the signing key's rotation under
// keycloak only. Outside it nothing is set, so the server's field stays a
// true nil and the route answers 503 (F-1033-08).
func (w identityConverge) installSigningKey(srv interface {
	SetSigningKeyRotation(apipkg.SigningKeyRotation)
}) {
	if w.keeper != nil {
		srv.SetSigningKeyRotation(w.keeper)
	}
}

// register registers the three workflows.
func (w identityConverge) register(r interface{ Register(jobs.Workflow) }) {
	for _, wf := range w.workflows {
		r.Register(wf)
	}
}

// entries is the three triggers' scheduler entries, or none.
func (w identityConverge) entries() []scheduler.Entry { return w.entryList }

// alerts is converge's drift alert and the signing-key alert, for the
// identity alerts composition.
func (w identityConverge) alerts(ctx context.Context, now time.Time) []proto.Alert {
	if w.converger == nil {
		return nil
	}
	return append(w.converger.Alerts(ctx, now), w.keeper.Alerts(ctx, now)...)
}

// identityConvergeWiring builds the realm lock, the migrations runner, the
// converger, the armer, their workflows and their three triggers under
// keycloak. It does no I/O. An error is a programming error, which main
// treats as fatal.
func identityConvergeWiring(d identityConvergeDeps) (identityConverge, error) {
	if d.mode != identityModeKeycloak {
		return identityConverge{}, nil
	}
	if d.session == nil || d.monitor == nil || d.ledger == nil || d.settings == nil || d.createArmed == nil ||
		d.stat == nil || d.firstRun == nil || d.appBindings == nil || d.clock == nil || d.rand == nil || d.now == nil || d.log == nil {
		return identityConverge{}, errors.New("identity converge: a collaborator is nil under keycloak")
	}
	lock := &sync.Mutex{}
	settings := d.settings
	keeper, err := signingkey.New(signingkey.Deps{Admin: d.session, Settings: settings,
		Restores: identitystate.Restores{Ledger: d.ledger}, Realm: identityRealm, Lock: lock,
		Rand: d.rand, Now: d.now, Log: d.log})
	if err != nil {
		return identityConverge{}, fmt.Errorf("identity converge: %w", err)
	}
	// m0001 runs inside the Keeper's Reinstalled, so the key it mints after
	// a restore is recorded (geekdojo/geekdojo-brain#1033).
	all, err := migrations.Around(migrations.All, migrations.SigningKeyID, keeper.Reinstalled)
	if err != nil {
		return identityConverge{}, fmt.Errorf("identity converge: %w", err)
	}
	runner, err := migrations.New(migrations.Deps{Admin: d.session, Realm: identityRealm, Lock: lock, All: all,
		Rand: d.rand, Now: d.now, Log: d.log})
	if err != nil {
		return identityConverge{}, fmt.Errorf("identity converge: %w", err)
	}
	conv, err := converge.New(converge.Deps{
		Admin: d.session, Settings: settings, Realm: identityRealm, Lock: lock,
		// The console's redirect and back-channel URLs are set only while
		// the doors are on (geekdojo/geekdojo-brain#989); otherwise both are
		// empty, the baseline's own state, so it fails closed. AppBindings
		// are the recorded app clients (#1027).
		Inputs: d.inputs(d.clock.Synced),
		Now:    d.now, Ready: d.monitor.Ready, SigningKey: keeper, Log: d.log,
	})
	if err != nil {
		return identityConverge{}, fmt.Errorf("identity converge: %w", err)
	}
	armer, err := converge.NewArmer(converge.ArmDeps{
		Admin: d.session, Settings: settings, Realm: identityRealm,
		Path: identityArmedMarker, CreateArmed: d.createArmed, Stat: d.stat, Log: d.log,
	})
	if err != nil {
		return identityConverge{}, fmt.Errorf("identity converge: %w", err)
	}
	w := identityConverge{
		workflows: []jobs.Workflow{
			converge.ConvergeWorkflow(conv, d.monitor, identityRealmStepTimeout),
			converge.MigrateWorkflow(runner, identityRealmStepTimeout),
			converge.ArmWorkflow(armer, identityRealmStepTimeout),
			signingkey.RotateWorkflow(keeper, d.monitor, identityRealmStepTimeout),
			signingkey.AcknowledgeWorkflow(keeper, d.monitor, identityRealmStepTimeout),
		},
		converger:  conv,
		migrations: runner,
		keeper:     keeper,
		log:        d.log,
	}
	for _, t := range []struct {
		kind  string
		cond  converge.Cond
		level slog.Level
	}{
		{converge.ConvergeKind, converge.ConvergeCond(conv, runner, keeper), slog.LevelWarn},
		{converge.MigrateKind, converge.MigrateCond(runner), slog.LevelError},
		{converge.ArmKind, converge.ArmCond(armer), slog.LevelWarn},
	} {
		trig, err := converge.NewTrigger(converge.TriggerDeps{
			Kind: t.kind, Ready: d.monitor, Ledger: d.ledger, Cond: t.cond, CondErrLevel: t.level, Log: d.log,
		})
		if err != nil {
			return identityConverge{}, fmt.Errorf("identity converge: %w", err)
		}
		w.entryList = append(w.entryList, scheduler.Entry{Kind: t.kind, Interval: storeAuditCheckEvery, Due: trig.Due})
	}
	return w, nil
}

// inputs reads converge's inputs on each check: the install name, the
// console's URLs, the clock-sync fact, C03's first-run predicate and the
// app clients' bindings, whose read errors fail the inputs, so nothing is
// written (#990, #1027).
func (d identityConvergeDeps) inputs(synced func(context.Context) bool) func(context.Context) (converge.Inputs, error) {
	return func(ctx context.Context) (converge.Inputs, error) {
		name, err := d.settings.Get(ctx, setup.KeyInstallName)
		first, ferr := d.firstRun(ctx)
		apps, aerr := d.appBindings(ctx)
		return converge.Inputs{InstallName: name, RedirectURIs: d.console.redirectURIs, BackchannelLogoutURLs: d.console.backchannel,
			ResetHomeURL: d.console.resetHome, ResetAppURL: d.console.resetApp,
			ClockSynced: synced(ctx), FirstRun: first, AppBindings: apps}, errors.Join(err, ferr, aerr)
	}
}
