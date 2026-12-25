package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storemigrate"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// resumeStore is the secret store under a roll-forward: its live tree, the
// one set aside, its unit and its two records. Start does what the store's
// root step does.
type resumeStore struct {
	migrateStubs
	files *storemigrate.StateDir
	// onInventory runs inside the read step, with the Hold on.
	onInventory func()

	mu        sync.Mutex
	live, old *secretstore.Mock
	starts    int
	prov, mig osoutcome.Record
	// failWrite fails every write; failPutBack the start that would put the
	// old tree back.
	failWrite, failPutBack bool
}

func (s *resumeStore) tree() *secretstore.Mock {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live
}

func (s *resumeStore) Read(ctx context.Context, p secretstore.KVPath, v int) (secretstore.KV, error) {
	return s.tree().Read(ctx, secret.Value{}, p, v)
}

func (s *resumeStore) Write(ctx context.Context, p secretstore.KVPath, d map[string]secret.Value, cas int) (int, error) {
	s.mu.Lock()
	fail := s.failWrite
	s.mu.Unlock()
	if fail {
		return 0, errors.New("write refused")
	}
	return s.tree().Write(ctx, secret.Value{}, p, d, cas)
}

func (s *resumeStore) Versions(ctx context.Context, p secretstore.KVPath) (secretstore.Metadata, error) {
	return s.tree().Versions(ctx, secret.Value{}, p)
}

func (s *resumeStore) Delete(ctx context.Context, p secretstore.KVPath) error {
	return s.tree().Delete(ctx, secret.Value{}, p)
}

func (s *resumeStore) runID() string { return fmt.Sprintf("%032d", s.starts) }

func (s *resumeStore) Start(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts++
	aside, err := s.files.Present(storemigrate.NameAside)
	if err != nil {
		return err
	}
	if aside {
		if s.failPutBack {
			return errors.New("the store did not start")
		}
		s.live, s.old = s.old, nil
		s.mig = osoutcome.Record{Outcome: "restored", BootID: migrateBoot, RunID: s.runID()}
		return s.files.Remove(storemigrate.NameAside)
	}
	s.live, s.old = secretstore.NewMock(time.Now), s.live
	s.mig = osoutcome.Record{Outcome: "moved", BootID: migrateBoot, RunID: s.runID()}
	return errors.Join(s.files.Write(storemigrate.NameAside, []byte("old")), s.files.Remove(storemigrate.NameRequest))
}

func (*resumeStore) Readiness(context.Context) (string, error) { return "", nil }
func (*resumeStore) SealKeyID() (string, error)                { return "k", nil }
func (*resumeStore) Version(context.Context) (string, error)   { return "2.7.4", nil }
func (*resumeStore) Stop(context.Context) error                { return nil }
func (*resumeStore) WaitReady(context.Context) error           { return nil }
func (*resumeStore) Quiesce(string) func()                     { return func() {} }

func (s *resumeStore) Provision() (osoutcome.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prov, nil
}

func (s *resumeStore) Migrate() (osoutcome.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mig, nil
}

// systemctl answers the unit read, and the provisioner's blocking start,
// after which the fresh store holds the author role.
func (s *resumeStore) systemctl(_ context.Context, _ string, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if args[0] == "start" {
		s.prov.Author = osoutcome.AuthorPresent
		return nil, nil
	}
	return []byte("ActiveState=active\nSubState=running\nInvocationID=" + s.runID() + "\n"), nil
}

func (s *resumeStore) SecretInventory(context.Context) ([]apps.AppSecretInventory, error) {
	s.onInventory()
	return []apps.AppSecretInventory{{AppID: ssoAppID, Names: []string{tileschema.SSOClientSecretName}}}, nil
}

// repoSource resolves the app's sign-in secret from the held store, as the
// deploy source does.
type repoSource struct {
	repo *secrets.KVRepository
	mu   sync.Mutex
	n    int
	// broken fails every resolve.
	broken bool
}

func (r *repoSource) ResolveCompose(ctx context.Context, appID, compose string) (secret.Value, map[string]secret.Value, error) {
	r.mu.Lock()
	r.n++
	broken := r.broken
	r.mu.Unlock()
	if broken {
		return secret.Value{}, nil, errors.New("resolve refused")
	}
	ref, err := secrets.AppSecret(appID, tileschema.SSOClientSecretName)
	if err != nil {
		return secret.Value{}, nil, err
	}
	s, err := r.repo.Get(ctx, ref)
	if err != nil {
		return secret.Value{}, nil, err
	}
	return secret.New([]byte(compose)), map[string]secret.Value{"RASPUTIN_SECRET_OIDC_CLIENT_SECRET": s.Value}, nil
}

func (r *repoSource) runs() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

// gearRunner is the ledger runner whose converge does the job's own device
// read, and keeps what it found: the devices served, or -1 when the store
// refused one.
type gearRunner struct {
	*ledgerRunner
	srv *radiusFakeSrv

	mu     sync.Mutex
	served []int
}

func (g *gearRunner) Submit(ctx context.Context, kind string, _ any, _ string) (*jobs.Job, error) {
	if kind != radius.KindConverge {
		return nil, fmt.Errorf("submitted %s", kind)
	}
	_, clients, _, err := g.srv.devices.(*radius.Registry).Devices(ctx)
	n := len(clients)
	for _, c := range clients {
		c.Secret.Destroy()
	}
	if errors.Is(err, radius.ErrStoreUnavailable) {
		n = -1
	} else if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.served = append(g.served, n)
	return &jobs.Job{ID: "converge", Kind: kind}, nil
}

func (g *gearRunner) converges() []int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]int(nil), g.served...)
}

// heldReader delivers the first ready reading to each pass only once start
// is closed, and counts the first runs that have returned.
type heldReader struct {
	next  firstReader
	start chan struct{}
	done  sync.WaitGroup
}

func (h *heldReader) OnFirstReady(ctx context.Context, fn func(context.Context)) {
	h.done.Add(1)
	h.next.OnFirstReady(ctx, func(ctx context.Context) {
		defer h.done.Done()
		<-h.start
		fn(ctx)
	})
}

// resumeRig is the three passes registered as main registers them, and the
// roll-forward's wiring over the real migrator, Hold and job runner, on one
// store holding a secret for each: a catalog app, an outside server and a
// RADIUS device.
type resumeRig struct {
	store  *resumeStore
	hold   *storemigrate.Hold
	app    appSSO
	source *repoSource
	dev    *deviceRig
	client string // the outside server's client id
	gear   *gearRunner
	first  *heldReader
	passes *storePasses
	jobs   *jobs.Store
	runner *jobs.Runner
	mig    storeMigrate
	rec    *logkittest.Recorder
	// checks holds, for each reference check, whether the Hold was on.
	checks chan bool
}

func newResumeRig(t *testing.T, author string) *resumeRig {
	t.Helper()
	log, rec := logkittest.New()
	files, err := storemigrate.NewStateDir(t.TempDir(), func(*os.File) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	r := &resumeRig{rec: rec, checks: make(chan bool, 8)}
	r.store = &resumeStore{files: files, live: secretstore.NewMock(time.Now), onInventory: func() {},
		prov: osoutcome.Record{Outcome: "applied", BootID: migrateBoot, RunID: fxRun, Reason: "r.", Author: author}}
	if r.hold, err = storemigrate.NewHold(files, log); err != nil {
		t.Fatal(err)
	}
	raw, err := secrets.NewRepository(r.store)
	if err != nil {
		t.Fatal(err)
	}
	kv, keys := storeMigrateHeld(storeModeOpenBao, r.hold, r.store, offKeySession(t))
	held, err := secrets.NewRepository(kv)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := secrets.NewService(secrets.Deps{Repo: held, Transit: keys, Apps: noTargets{}, Switch: noSwitch{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.jobs = openJobStore(t)
	ready, err := storeReadinessWiring(storeModeOpenBao, false, storeModeOpenBao, secretstore.NewMock(time.Now), r.jobs, time.Now, notBlank, log)
	if err != nil {
		t.Fatal(err)
	}
	r.first = &heldReader{next: ready.monitor, start: make(chan struct{})}
	r.passes = newStorePasses(r.first, log)

	// The catalog apps' vault pass.
	ref, err := secrets.AppSecret(ssoAppID, tileschema.SSOClientSecretName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Write(t.Context(), ref, secret.New([]byte("app-secret")), 0); err != nil {
		t.Fatal(err)
	}
	store := openAppsStore(t)
	recordedApp(t, store, ssoAppID, "confidential", flows.RenderAppClient(flows.AppClient{ClientID: "x"}).Hash())
	r.source = &repoSource{repo: held}
	r.app, err = appSSOWiring(appSSODeps{mode: identityModeKeycloak, dir: t.TempDir(), store: store, secrets: r.source, storeState: appStoreState{},
		clusterID: "c1", write: writeAsMe, remove: os.Remove, log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.app.materializeOnStoreReady(t.Context(), r.passes)

	// The roll-forward, wired before the other two passes register, as in main.
	r.runner = jobs.NewRunner(r.jobs, nil)
	last := &storemigrate.LastRecord{}
	last.Observe(t.Context(), r.store.prov)
	srv := &radiusFakeSrv{}
	w, _ := radiusTestWiring(t, identityModeOff, srv, nil)
	inv := openDeviceInventory(t, w.dbPath)
	r.mig, err = storeMigrateWiring(storeMigrateDeps{
		mode: storeModeOpenBao, hold: r.hold, files: files, provision: last, inventory: r.store, devices: inv, transitKeys: r.store,
		repo: raw, control: r.store, lock: noCaptureLock{}, marker: r.store, settings: migrateSettings{}, records: r.store,
		run: r.store.systemctl, bootID: func() (string, error) { return migrateBoot, nil }, monitor: ready.monitor, runner: r.runner,
		check: func(context.Context) { on, _ := r.hold.Held(); r.checks <- on }, rerun: r.passes.rerun, log: log,
	})
	if err != nil {
		t.Fatal(err)
	}

	// The outside apps' vault pass.
	r.gear = &gearRunner{ledgerRunner: &ledgerRunner{store: inv.jobs.(*jobs.Store)}, srv: srv}
	vault := &memVault{m: map[string]bool{}}
	o, err := buildOutside(t.Context(), outsideDeps{mode: identityModeKeycloak, store: inv.outside.(*outside.Store), late: &ssoIdentityLate{},
		vault: vault, secrets: svc, storeState: readyStoreState{}, runner: r.gear, now: time.Now, log: log})
	if err != nil {
		t.Fatal(err)
	}
	o.install(t.Context(), &recordingOutsideServer{}, testKeeper(t), openSetupStore(t), r.passes)

	// The RADIUS converge.
	if err := os.MkdirAll(w.listDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.listDir, flows.DenylistFile), []byte("listedpassword15\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.store, w.secrets, w.runner, w.storeReady, w.log = inv.radius.(*radius.Store), svc, r.gear, r.passes, log
	if err := wireRadius(t.Context(), w); err != nil {
		t.Fatal(err)
	}

	r.dev = &deviceRig{runner: r.gear.ledgerRunner, reg: srv.devices.(*radius.Registry), svc: o.svc, apps: inv.outside.(*outside.Store)}
	r.dev.addGear(t, "switch", "192.168.1.5")
	r.dev.addApp(t, outside.Input{Kind: outside.KindServer, Protocol: outside.ProtocolOIDC, Shape: outside.ShapeRole,
		Spec: outside.Spec{Name: "nas", Client: outside.ClientSecret, RedirectURIs: []string{"https://nas.example/cb"}}, Secret: secret.New([]byte("s3cret-value-0123"))})
	rows, err := r.dev.apps.List(t.Context())
	if err != nil || len(rows) != 1 {
		t.Fatalf("outside rows %d, %v", len(rows), err)
	}
	r.client = rows[0].ClientID
	if err := r.dev.apps.SetState(t.Context(), rows[0].Seq, outside.StateReady); err != nil {
		t.Fatal(err)
	}
	// This process has written no vault entry: the add's own is a boot ago.
	if err := vault.RemoveClient(r.client); err != nil {
		t.Fatal(err)
	}
	return r
}

// refuseFirstRuns lets every pass's first run go once the Hold is on, and
// keeps the roll-forward in its read step until each has returned.
func (r *resumeRig) refuseFirstRuns(t *testing.T) {
	r.store.onInventory = func() {
		close(r.first.start)
		r.first.done.Wait()
		if !r.appPaused(t) || !r.serverPaused(t) {
			t.Error("a vault pass got past the Hold")
		}
		if got := r.gear.converges(); len(got) != 2 || got[1] != -1 {
			t.Errorf("converges %v, want the start's, then one the Hold refused a device", got)
		}
	}
}

func (r *resumeRig) appPaused(t *testing.T) bool {
	t.Helper()
	c, ok, err := r.app.clients.AppClient(context.Background(), flows.AppClientID(ssoAppID))
	if err != nil || !ok {
		t.Errorf("the app client: %t, %v", ok, err)
	}
	return c.SecretPaused
}

func (r *resumeRig) serverPaused(t *testing.T) bool {
	t.Helper()
	c, ok, err := r.dev.svc.AppClient(context.Background(), r.client)
	if err != nil || !ok {
		t.Errorf("the outside client: %t, %v", ok, err)
	}
	return c.SecretPaused
}

// migrated is the roll-forward's job, once it has ended.
func (r *resumeRig) migrated(t *testing.T, want jobs.Status) {
	t.Helper()
	await(t, "the roll-forward ends", func() bool {
		js, err := r.jobs.ListJobsByKind(t.Context(), storemigrate.Kind, 2)
		if err != nil {
			t.Fatal(err)
		}
		return len(js) == 1 && js[0].Status == want
	})
	r.runner.Wait() // its terminal hook too
}

// oneCheck requires exactly one reference check, run with the Hold in state
// held.
func (r *resumeRig) oneCheck(t *testing.T, held bool) {
	t.Helper()
	select {
	case on := <-r.checks:
		if on != held {
			t.Errorf("the reference check ran with the Hold on %t, want %t", on, held)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the reference check never ran within 10s")
	}
	if len(r.checks) != 0 {
		t.Error("the reference check ran more than once")
	}
}

// await polls for the fact ok, and names it when it never holds.
func await(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("within 10s it never held that %s", what)
		}
	}
}

// resumed requires sign-in to resume through all three, each pass having run
// twice and no more.
func (r *resumeRig) resumed(t *testing.T) {
	t.Helper()
	ok := func() bool { return !r.appPaused(t) && !r.serverPaused(t) && len(r.gear.converges()) == 3 }
	for end := time.Now().Add(10 * time.Second); !ok() && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if !ok() {
		t.Fatalf("sign-in did not resume within 10s: catalog app paused %t, outside server paused %t, RADIUS converges %v (-1: the store refused the device)",
			r.appPaused(t), r.serverPaused(t), r.gear.converges())
	}
	if got := r.gear.converges(); got[2] != 1 {
		t.Errorf("converges %v, want the last to serve the RADIUS device", got)
	}
	if a := r.dev.reg.Alerts(t.Context(), time.Now()); len(a) != 0 {
		t.Errorf("RADIUS still warns of a device left out: %v", a)
	}
	if n := r.source.runs(); n != 2 {
		t.Errorf("the catalog apps' pass ran %d times, want 2", n)
	}
}

type noTargets struct{}

func (noTargets) TargetNode(context.Context, string) (string, bool, error) { return "", false, nil }

type noSwitch struct{}

func (noSwitch) MarkSwitched(context.Context) error { return nil }

// TC-1189-50 (F-1189-54): the catalog apps' vault pass, the outside apps'
// vault pass and the RADIUS converge, each refused by the Hold on the
// store's first ready reading, all run again when the roll-forward commits.
// Both clients' sign-in resumes and the converge reads the RADIUS device's
// secret, with no restart and no other action. Nothing here waits on a
// timer: the job's end is the only thing that can start the second runs.
func TestRollForward_SignInResumes_TC1189_50(t *testing.T) {
	r := newResumeRig(t, osoutcome.AuthorStale)
	r.refuseFirstRuns(t)
	r.mig.arm(t.Context())
	r.migrated(t, jobs.StatusSucceeded)
	r.resumed(t)
	r.oneCheck(t, false)
}

// TC-1189-51 (F-1189-54): the re-run follows every end that takes the Hold
// off, and nothing else.
func TestRollForward_PassesRunAgainOnlyAfterTheHold_TC1189_51(t *testing.T) {
	t.Run("a roll-forward that fails and puts the old tree back", func(t *testing.T) {
		r := newResumeRig(t, osoutcome.AuthorAbsent)
		r.refuseFirstRuns(t)
		r.store.failWrite = true
		r.mig.arm(t.Context())
		r.migrated(t, jobs.StatusFailed)
		r.resumed(t)
		r.oneCheck(t, false)
	})
	t.Run("a put-back that fails keeps the passes until the Hold is released", func(t *testing.T) {
		r := newResumeRig(t, osoutcome.AuthorAbsent)
		r.refuseFirstRuns(t)
		r.store.failWrite, r.store.failPutBack = true, true
		r.mig.arm(t.Context())
		r.migrated(t, jobs.StatusFailed)
		if on, stuck := r.hold.Held(); !on || !stuck {
			t.Fatalf("Hold on %t stuck %t, want stuck on", on, stuck)
		}
		r.oneCheck(t, true)
		if got := r.rec.Matching(slog.LevelInfo, "loading the sign-in secrets again"); len(got) != 0 || r.source.runs() != 1 {
			t.Fatalf("with the Hold on, %d re-runs logged and the app pass ran %d times", len(got), r.source.runs())
		}
		// A later start puts the old tree back, and its record releases the Hold.
		r.store.mu.Lock()
		r.store.failPutBack = false
		r.store.mu.Unlock()
		if err := r.store.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		rec, _ := r.store.Migrate()
		r.hold.Observe(t.Context(), rec)
		r.resumed(t)
	})
	t.Run("a pass that fails does not stop the others", func(t *testing.T) {
		r := newResumeRig(t, osoutcome.AuthorStale)
		r.refuseFirstRuns(t)
		r.source.broken = true
		r.mig.arm(t.Context())
		r.migrated(t, jobs.StatusSucceeded)
		await(t, "the outside server's sign-in resumes", func() bool { return !r.serverPaused(t) })
		await(t, "a second converge is submitted", func() bool { return len(r.gear.converges()) == 3 })
		await(t, "the failed pass is logged on both runs", func() bool {
			return len(r.rec.Matching(slog.LevelWarn, "An app's sign-in secret could not be handed to the sign-in service")) == 2
		})
		if !r.appPaused(t) {
			t.Error("the app whose pass failed reads as resumed")
		}
	})
	t.Run("no roll-forward: each pass runs once", func(t *testing.T) {
		r := newResumeRig(t, osoutcome.AuthorPresent)
		close(r.first.start)
		r.mig.arm(t.Context())
		r.first.done.Wait()
		r.oneCheck(t, false)
		if r.appPaused(t) || r.serverPaused(t) {
			t.Error("a client is paused after the first ready reading")
		}
		if got := r.gear.converges(); len(got) != 2 || got[1] != 1 || r.source.runs() != 1 {
			t.Errorf("converges %v and %d app passes, want the start's converge and one of each", got, r.source.runs())
		}
	})
}

// TC-1189-51: a roll-forward an earlier process left behind ends in this
// one's job recovery, before the store's first ready reading: no pass has
// run, so none runs then, and each still runs once on that reading.
func TestStorePasses_NotStartedIsNotRunAgain_TC1189_51(t *testing.T) {
	first := &heldFirstReady{}
	log, rec := logkittest.New()
	p := newStorePasses(first, log)
	n := 0
	p.OnFirstReady(t.Context(), func(context.Context) { n++ })
	p.rerun()
	if n != 0 || len(rec.Records()) != 0 {
		t.Fatalf("%d runs and %d records before the first ready reading", n, len(rec.Records()))
	}
	first.fire(t.Context())
	if n != 1 {
		t.Errorf("%d runs on the first ready reading, want 1", n)
	}
}

// TC-1189-50 (the composition root): main registers all three passes through
// the hook whose rerun it gives the roll-forward.
func TestMain_PassesRunThroughTheRerunHook_TC1189_50(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"passes := newStorePasses(readiness.monitor, logger)", "storeFirst, rerunPasses = passes, passes.rerun",
		"appSSOW.materializeOnStoreReady(ctx, storeFirst)", "outsideW.install(ctx, srv, identityConv.keeper, setupStore, storeFirst)",
		"storeReady: storeFirst,", "rerun: rerunPasses,",
	} {
		if strings.Count(string(src), want) != 1 {
			t.Errorf("main.go does not hold %q exactly once", want)
		}
	}
}
