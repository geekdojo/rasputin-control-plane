package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/blankmarker"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/move"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/refcheck"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// realmIdentity is the identity service answering the realm GET with id.
type realmIdentity struct {
	mu sync.Mutex
	id string
}

func (r *realmIdentity) ClientCredentials(context.Context, string, string, *secret.Value) (secret.Value, error) {
	return secret.New([]byte("tok")), nil
}

func (r *realmIdentity) Admin(_ context.Context, _ secret.Value, method, path string, _, out any) (idclient.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if method != "GET" || path != "/admin/realms/"+identityRealm {
		return idclient.Response{}, errors.New("unexpected " + method + " " + path)
	}
	b, _ := json.Marshal(map[string]string{"id": r.id})
	return idclient.Response{Status: 200}, json.Unmarshal(b, out)
}

// flakySettings is the real settings store with a Set failure to inject.
type flakySettings struct {
	*setup.Store
	setErr error
}

func (f *flakySettings) Set(ctx context.Context, key, value string) error {
	if f.setErr != nil {
		return f.setErr
	}
	return f.Store.Set(ctx, key, value)
}

// restoredDB is the restored rasputin.db of TC-1010-13: the real settings,
// job and first-administrator stores, a marker armed at boot-0 with realm
// realm-1 recorded and the first administrator given, and the reflash's
// os.identity_db_init created record from boot-1. The current boot is
// boot-1.
type restoredDB struct {
	t        *testing.T
	settings *flakySettings
	ledger   *jobs.Store
	first    *auth.FirstAdmins
	realm    *realmIdentity
	rec      *logkittest.Recorder

	mu      sync.Mutex
	boot    string
	bootErr error

	marker *blankmarker.Marker
	guard  *blankmarker.Guard
}

func newRestoredDB(t *testing.T, armed bool) *restoredDB {
	t.Helper()
	ctx := t.Context()
	db := filepath.Join(t.TempDir(), "rasputin.db")
	st, err := setup.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := &restoredDB{t: t, settings: &flakySettings{Store: st}, ledger: openLedgerAt(t, filepath.Join(t.TempDir(), "jobs.db")),
		first: testFirstAdmins(t, db), realm: &realmIdentity{id: "realm-1"}, boot: "boot-1"}
	if armed {
		r.set(blankmarker.KeyArmedBootID, "boot-0")
	}
	r.set(converge.RealmIDKey, "realm-1")
	if err := r.first.RecordFirstAdmin(ctx, "sub-first"); err != nil {
		t.Fatal(err)
	}
	if err := r.first.MarkFirstAdminGiven(ctx, "sub-first"); err != nil {
		t.Fatal(err)
	}
	r.dbInit("boot-1", "created", time.Unix(1_800_000_000, 0))
	log, rec := logkittest.New()
	r.rec = rec
	r.marker = testBlankMarkerLog(t, r.settings, r.bootID, log)
	r.guard, err = blankmarker.NewGuard(blankmarker.GuardDeps{Marker: r.marker, Ledger: r.ledger, FirstAdmin: r.first,
		Admin: testSession(t, r.realm), Realm: identityRealm, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testBlankMarkerLog(t *testing.T, settings blankmarker.Settings, bootID func() (string, error), log *slog.Logger) *blankmarker.Marker {
	t.Helper()
	m, err := blankmarker.New(blankmarker.Deps{Settings: settings, BootID: bootID, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (r *restoredDB) bootID() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.boot, r.bootErr
}

func (r *restoredDB) setBoot(b string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.boot = b
}

func (r *restoredDB) set(key, value string) {
	r.t.Helper()
	if err := r.settings.Store.Set(r.t.Context(), key, value); err != nil {
		r.t.Fatal(err)
	}
}

func (r *restoredDB) get(key string) string {
	r.t.Helper()
	v, err := r.settings.Get(r.t.Context(), key)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

func (r *restoredDB) dbInit(boot, outcome string, at time.Time) {
	r.t.Helper()
	spec, _ := json.Marshal(osoutcome.Spec{Source: identitystate.DBInitKind, Outcome: outcome, BootID: boot})
	if _, err := r.ledger.RecordFinishedJob(r.t.Context(), &jobs.Job{ID: "dbinit-" + boot, Kind: identitystate.DBInitKind,
		Spec: spec, Status: jobs.StatusSucceeded, CreatedAt: at}); err != nil {
		r.t.Fatal(err)
	}
}

// read is one Blank and RealmReplaced reading.
func (r *restoredDB) read(inv string) (blank, replaced bool) {
	r.t.Helper()
	b, err := r.guard.Blank(r.t.Context())
	if err != nil {
		r.t.Fatalf("Blank: %v", err)
	}
	rr, err := r.guard.RealmReplaced(r.t.Context(), inv)
	if err != nil {
		r.t.Fatalf("RealmReplaced: %v", err)
	}
	return b, rr
}

func (r *restoredDB) latchCause() string {
	for _, rec := range r.rec.AtLevel(slog.LevelError) {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "identity.blank" {
			c, _ := logkittest.Attr(rec, "cause")
			return c
		}
	}
	return ""
}

func (r *restoredDB) events(level slog.Level, event string) int {
	n := 0
	for _, rec := range r.rec.AtLevel(level) {
		if ev, _ := logkittest.Attr(rec, "event"); ev == event {
			n++
		}
	}
	return n
}

// identityReport is a restore report whose Restored lists an identity/data
// member.
var identityReport = &storage.RestoreReport{Restored: []storage.RestoredEntry{{Path: "rasputin.db"}, {Path: "identity/data/PG_VERSION"}}}

// TC-1010-13: a correct restore onto a reflashed board is not blank, at the
// reflash's boot and at a later one, and the re-base cannot open sign-in on
// the wrong realm.
func TestRestoreOntoReflash_NotBlank_TC1010_13(t *testing.T) {
	ctx := t.Context()
	r := newRestoredDB(t, true)
	rebaseAfterRestore(ctx, r.marker, identityReport, (*storage.RestoreReport).RestoredIdentity)
	if b, rr := r.read("inv-1"); b || rr {
		t.Fatalf("at boot-1: blank %v, replaced %v", b, rr)
	}
	r.setBoot("boot-2")
	if b, rr := r.read("inv-2"); b || rr {
		t.Fatalf("at boot-2: blank %v, replaced %v", b, rr)
	}
	if r.get(blankmarker.KeyArmedBootID) != "boot-1" || r.get(converge.RealmIDKey) != "realm-1" {
		t.Fatalf("armed %q, realm %q", r.get(blankmarker.KeyArmedBootID), r.get(converge.RealmIDKey))
	}
	if n := r.events(slog.LevelInfo, "identity.blank_marker.rebased"); n != 1 {
		t.Fatalf("%d rebased INFO(s), want 1", n)
	}

	t.Run("a: no identity member", func(t *testing.T) {
		r := newRestoredDB(t, true)
		rebaseAfterRestore(ctx, r.marker, &storage.RestoreReport{Restored: []storage.RestoredEntry{{Path: "rasputin.db"}}},
			(*storage.RestoreReport).RestoredIdentity)
		if r.get(blankmarker.KeyArmedBootID) != "boot-0" {
			t.Fatalf("armed %q, want boot-0", r.get(blankmarker.KeyArmedBootID))
		}
		if b, _ := r.read("inv-1"); !b || r.latchCause() != "created" {
			t.Fatalf("blank %v, cause %q; want blank by created", b, r.latchCause())
		}
	})
	t.Run("b: identity member, another realm", func(t *testing.T) {
		r := newRestoredDB(t, true)
		r.realm.id = "realm-2"
		rebaseAfterRestore(ctx, r.marker, identityReport, (*storage.RestoreReport).RestoredIdentity)
		if _, rr := r.read("inv-1"); !rr || r.latchCause() != "realm" {
			t.Fatalf("replaced %v, cause %q; want replaced by realm", rr, r.latchCause())
		}
	})
	t.Run("c: an unarmed backup", func(t *testing.T) {
		r := newRestoredDB(t, false)
		rebaseAfterRestore(ctx, r.marker, identityReport, (*storage.RestoreReport).RestoredIdentity)
		if r.get(blankmarker.KeyArmedBootID) != "" || r.events(slog.LevelInfo, "identity.blank_marker.rebased") != 0 {
			t.Fatalf("the re-base armed an unarmed marker: %q", r.get(blankmarker.KeyArmedBootID))
		}
		if b, _ := r.read("inv-1"); b || r.get(blankmarker.KeyArmedBootID) != "boot-1" {
			t.Fatalf("first reading: blank %v, armed %q; want armed at boot-1 and not blank", b, r.get(blankmarker.KeyArmedBootID))
		}
	})
}

// TC-1010-14: a re-base that fails logs one ERROR and returns, so start-up
// goes on, and the board fails closed.
func TestRestoreRebaseFails_TC1010_14(t *testing.T) {
	for name, fail := range map[string]func(r *restoredDB){
		"boot id": func(r *restoredDB) { r.bootErr = errors.New("no /proc") },
		"write":   func(r *restoredDB) { r.settings.setErr = errors.New("disk full") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRestoredDB(t, true)
			fail(r)
			rebaseAfterRestore(t.Context(), r.marker, identityReport, (*storage.RestoreReport).RestoredIdentity)
			if n := r.events(slog.LevelError, "identity.blank_marker.rebase_failed"); n != 1 {
				t.Fatalf("%d rebase_failed ERROR(s), want 1", n)
			}
			r.bootErr, r.settings.setErr = nil, nil
			if r.get(blankmarker.KeyArmedBootID) != "boot-0" {
				t.Fatalf("armed %q, want boot-0", r.get(blankmarker.KeyArmedBootID))
			}
			if b, _ := r.read("inv-1"); !b || r.latchCause() != "created" {
				t.Fatalf("blank %v, cause %q; want blank by created", b, r.latchCause())
			}
		})
	}
}

// TC-1010-22 (rebaseAfterRestore): each marker re-bases only on its own
// predicate, and a nil report re-bases neither.
func TestRebaseAfterRestore_Predicates_TC1010_22(t *testing.T) {
	ctx := t.Context()
	for name, c := range map[string]struct {
		rep                 *storage.RestoreReport
		wantStore, wantIden int
	}{
		"store only":    {&storage.RestoreReport{Restored: []storage.RestoredEntry{{Path: "store/data/000001.log"}}}, 1, 0},
		"identity only": {identityReport, 0, 1},
		"nil":           {nil, 0, 0},
	} {
		store, iden := &rebaseCounter{}, &rebaseCounter{}
		rebaseAfterRestore(ctx, store, c.rep, (*storage.RestoreReport).RestoredStore)
		rebaseAfterRestore(ctx, iden, c.rep, (*storage.RestoreReport).RestoredIdentity)
		if store.n != c.wantStore || iden.n != c.wantIden {
			t.Errorf("%s: store %d, identity %d; want %d, %d", name, store.n, iden.n, c.wantStore, c.wantIden)
		}
	}
}

// TC-1010-22 (identityStateWiring): under keycloak the guard is wired, so a
// latched marker in its store reads blank; each of its collaborators is
// required; other modes build no monitor.
func TestIdentityStateWiring_Guard_TC1010_22(t *testing.T) {
	d := identityDeps(t, identityModeKeycloak, &identityCounts{})
	settings := openSetupStore(t)
	if err := settings.Set(t.Context(), blankmarker.KeyBlankBootID, "boot-1"); err != nil {
		t.Fatal(err)
	}
	d.blankMarker = testBlankMarker(t, settings, func() (string, error) { return "boot-1", nil })
	w, err := identityStateWiring(d)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := w.monitor.State(t.Context()); err != nil || st != identitystate.Blank {
		t.Fatalf("state %s, %v; want blank", st, err)
	}
	for name, cut := range map[string]func(*identityStateDeps){
		"session":     func(d *identityStateDeps) { d.session = nil },
		"firstAdmins": func(d *identityStateDeps) { d.firstAdmins = nil },
		"blankMarker": func(d *identityStateDeps) { d.blankMarker = nil },
	} {
		d := identityDeps(t, identityModeKeycloak, &identityCounts{})
		cut(&d)
		if _, err := identityStateWiring(d); err == nil {
			t.Errorf("no %s: no error", name)
		}
	}
	for _, mode := range []string{identityModeOff, identityModeMock} {
		if w, err := identityStateWiring(identityDeps(t, mode, &identityCounts{})); err != nil || w.monitor != nil {
			t.Errorf("%s: monitor %v, %v", mode, w.monitor, err)
		}
	}
}

// TC-1010-22 (identityConvergeWiring): the converge workflow is given the
// monitor's readiness, so a converge job on a service that is not ready
// fails with its refusal.
func TestIdentityConvergeWiring_Readiness_TC1010_22(t *testing.T) {
	st, err := identityStateWiring(identityDeps(t, identityModeKeycloak, &identityCounts{}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := identityConvergeWiring(convergeDeps(t, identityModeKeycloak, &st))
	if err != nil {
		t.Fatal(err)
	}
	reg := &fakeRegistry{}
	w.register(reg)
	for _, wf := range reg.wfs {
		if wf.Kind != converge.ConvergeKind {
			continue
		}
		_, err := wf.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j-1"})
		if !errors.Is(err, identitystate.ErrNotReady) {
			t.Fatalf("converge on a service that is not ready: %v, want a NotReadyError", err)
		}
		return
	}
	t.Fatal("identity.converge is not registered")
}

// TC-1010-22 (identityRefCheckWiring): under keycloak the workflow is
// registered System with a scheduler entry; every other mode builds neither;
// a nil collaborator under keycloak is an error.
func TestIdentityRefCheckWiring_TC1010_22(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "rasputin.db")
	ad, _ := accountsFixture(t, dbPath)
	acct, err := wireAccounts(t.Context(), ad)
	if err != nil {
		t.Fatal(err)
	}
	st, err := identityStateWiring(identityDeps(t, identityModeKeycloak, &identityCounts{}))
	if err != nil {
		t.Fatal(err)
	}
	mv := openMoveStore(t, dbPath)
	deps := func(mode string) identityRefCheckDeps {
		return identityRefCheckDeps{mode: mode, monitor: st.monitor, ledger: openJobStore(t), designations: ad.designations,
			moves: mv, removed: acct.removed, persons: acct.users, log: slog.New(slog.DiscardHandler)}
	}
	w, err := identityRefCheckWiring(deps(identityModeKeycloak))
	if err != nil {
		t.Fatal(err)
	}
	reg := &fakeRegistry{}
	w.register(reg)
	if len(reg.wfs) != 1 || reg.wfs[0].Kind != refcheck.Kind || !reg.wfs[0].System {
		t.Fatalf("registered %+v", reg.wfs)
	}
	if w.entry == nil || w.entry.Kind != refcheck.Kind || w.entry.Interval != storeAuditCheckEvery || w.entry.Due == nil {
		t.Fatalf("entry %+v", w.entry)
	}
	for _, mode := range []string{identityModeOff, identityModeMock} {
		w, err := identityRefCheckWiring(deps(mode))
		reg := &fakeRegistry{}
		w.register(reg)
		if err != nil || len(reg.wfs) != 0 || w.entry != nil {
			t.Errorf("%s: %v, %d workflows, entry %v", mode, err, len(reg.wfs), w.entry)
		}
	}
	d := deps(identityModeKeycloak)
	d.moves = nil
	if _, err := identityRefCheckWiring(d); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Errorf("a nil collaborator: %v", err)
	}
}

// fixedUnits is both identity units active and healthy.
func fixedUnits(context.Context) (identitystate.Units, error) {
	return identitystate.Units{
		KC: identitystate.Unit{ActiveState: "active", SubState: "running", InvocationID: "kc-1"},
		DB: identitystate.Unit{ActiveState: "active", SubState: "running", InvocationID: "db-1"},
	}, nil
}

type upHealth struct{}

func (upHealth) Health(context.Context) (idclient.HealthReport, error) {
	return idclient.HealthReport{Status: "UP"}, nil
}

// TC-1010-23: a rasputin.db as the previous release leaves it (the first
// administrator given, realm-1 recorded, no marker keys, a created record
// from an earlier boot) arms at the first reading after the upgrade and
// reads ready, not blank.
func TestUpgradeFromPreviousRelease_TC1010_23(t *testing.T) {
	r := newRestoredDB(t, false)
	r.setBoot("boot-n")
	mon, err := identitystate.New(identitystate.Deps{
		Units:       fixedUnits,
		Exits:       func(context.Context) (identitystate.ExitDir, error) { return identitystate.ExitDir{}, nil },
		RemoveExit:  func(context.Context, string) error { return nil },
		Health:      upHealth{},
		Ledger:      r.ledger,
		ReadRecords: func(context.Context) {},
		StartHold:   func(context.Context) (identitystate.StartHold, error) { return identitystate.StartHold{}, nil },
		Marker:      func(context.Context) (string, error) { return "26.8.2", nil },
		Settings:    r.settings,
		JobRunning:  func(context.Context, string) (bool, error) { return false, nil },
		Blank:       r.guard.Blank, AppsPaused: identityFactAbsent, HistoryBehind: identityFactAbsent,
		Features:      func(context.Context, string) (bool, error) { return false, nil },
		RealmReplaced: r.guard.RealmReplaced,
		Now:           time.Now, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := mon.State(t.Context()); err != nil || st != identitystate.Ready {
		t.Fatalf("state %s, %v; want ready", st, err)
	}
	if got := r.get(blankmarker.KeyArmedBootID); got != "boot-n" {
		t.Fatalf("armed %q, want boot-n", got)
	}
}

// openMoveStore is the move's record over the database at path.
func openMoveStore(t *testing.T, path string) *move.Store {
	t.Helper()
	s, err := move.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
