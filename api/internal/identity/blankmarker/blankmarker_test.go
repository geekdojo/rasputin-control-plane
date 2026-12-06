package blankmarker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

const (
	b0, b1, b2, b3 = "boot-0", "boot-1", "boot-2", "boot-3"
	r1, r2         = "realm-1", "realm-2"
	firstSub       = "sub-first"
)

// faultySettings is the real settings store with errors to inject per key.
type faultySettings struct {
	s      *setup.Store
	mu     sync.Mutex
	getErr map[string]error
	setErr map[string]error
}

func (f *faultySettings) Get(ctx context.Context, key string) (string, error) {
	f.mu.Lock()
	err := f.getErr[key]
	f.mu.Unlock()
	if err != nil {
		return "", err
	}
	return f.s.Get(ctx, key)
}

func (f *faultySettings) Set(ctx context.Context, key, value string) error {
	f.mu.Lock()
	err := f.setErr[key]
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.s.Set(ctx, key, value)
}

func (f *faultySettings) failGet(key string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getErr[key] = err
}

func (f *faultySettings) failSet(key string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setErr[key] = err
}

// fakeAdmin is the realm GET, counting calls per (realm id answered).
type fakeAdmin struct {
	mu    sync.Mutex
	id    string
	err   error
	calls int
}

func (a *fakeAdmin) Admin(_ context.Context, method, path string, _, out any) (idclient.Response, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if method != "GET" || path != "/admin/realms/rasputin" {
		return idclient.Response{}, errors.New("unexpected call " + method + " " + path)
	}
	if a.err != nil {
		return idclient.Response{}, a.err
	}
	b, _ := json.Marshal(map[string]string{"id": a.id})
	return idclient.Response{Status: 200}, json.Unmarshal(b, out)
}

// faultyLedger and faultyFirst wrap the real stores with an error to inject.
type faultyLedger struct {
	*jobs.Store
	err error
}

func (l *faultyLedger) ListJobsByKind(ctx context.Context, kind string, limit int) ([]*jobs.Job, error) {
	if l.err != nil {
		return nil, l.err
	}
	return l.Store.ListJobsByKind(ctx, kind, limit)
}

type faultyFirst struct {
	*auth.FirstAdmins
	err error
}

func (f *faultyFirst) FirstAdmin(ctx context.Context) (auth.FirstAdminRow, bool, error) {
	if f.err != nil {
		return auth.FirstAdminRow{}, false, f.err
	}
	return f.FirstAdmins.FirstAdmin(ctx)
}

// rig is a Marker and Guard over the real settings, job and first-admin
// stores on SQLite, a boot id the test sets, and a fake realm.
type rig struct {
	t        *testing.T
	ctx      context.Context
	dir      string
	settings *faultySettings
	ledger   *faultyLedger
	first    *faultyFirst
	admins   *auth.FirstAdmins
	admin    *fakeAdmin
	rec      *logkittest.Recorder
	log      *slog.Logger

	mu      sync.Mutex
	boot    string
	bootErr error
	at      time.Time

	m *Marker
	g *Guard
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	return openRig(t, dir)
}

// openRig opens the stores under dir: a second call over the same dir is
// the api process restarting over the same database.
func openRig(t *testing.T, dir string) *rig {
	t.Helper()
	ctx := t.Context()
	db := filepath.Join(dir, "rasputin.db")
	st, err := setup.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	js, err := jobs.OpenStore(ctx, filepath.Join(dir, "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	as, err := auth.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	admins, err := auth.NewFirstAdmins(as, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	r := &rig{t: t, ctx: ctx, dir: dir, log: log, rec: rec, boot: b1, at: time.Unix(1_800_000_000, 0),
		settings: &faultySettings{s: st, getErr: map[string]error{}, setErr: map[string]error{}},
		ledger:   &faultyLedger{Store: js}, first: &faultyFirst{FirstAdmins: admins}, admins: admins,
		admin: &fakeAdmin{id: r1}}
	r.m, err = New(Deps{Settings: r.settings, BootID: r.bootID, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.g, err = NewGuard(GuardDeps{Marker: r.m, Ledger: r.ledger, FirstAdmin: r.first, Admin: r.admin, Realm: "rasputin", Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) bootID() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.boot, r.bootErr
}

func (r *rig) setBoot(b string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.boot = b
}

// set writes a settings key directly.
func (r *rig) set(key, value string) {
	r.t.Helper()
	if err := r.settings.s.Set(r.ctx, key, value); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) get(key string) string {
	r.t.Helper()
	v, err := r.settings.s.Get(r.ctx, key)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

// markerKeys lists every non-empty identity.blank_marker.* key.
func (r *rig) markerKeys() []string {
	r.t.Helper()
	var out []string
	for _, k := range []string{KeyArmedBootID, KeyBlankBootID} {
		if r.get(k) != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// give records the first administrator and, with given, its grant.
func (r *rig) give(given bool) {
	r.t.Helper()
	if err := r.admins.RecordFirstAdmin(r.ctx, firstSub); err != nil {
		r.t.Fatal(err)
	}
	if given {
		if err := r.admins.MarkFirstAdminGiven(r.ctx, firstSub); err != nil {
			r.t.Fatal(err)
		}
	}
}

// dbInit records an os.identity_db_init job for boot with outcome, newer
// than every earlier one.
func (r *rig) dbInit(boot, outcome string) {
	r.t.Helper()
	spec, err := json.Marshal(osoutcome.Spec{Source: identitystate.DBInitKind, Outcome: outcome, BootID: boot})
	if err != nil {
		r.t.Fatal(err)
	}
	r.at = r.at.Add(time.Second)
	st := jobs.StatusSucceeded
	if outcome == "refused" {
		st = jobs.StatusFailed
	}
	if _, err := r.ledger.Store.RecordFinishedJob(r.ctx, &jobs.Job{ID: identitystate.DBInitKind + "-" + boot + "-" + outcome,
		Kind: identitystate.DBInitKind, Spec: spec, Status: st, CreatedAt: r.at}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) blank() bool {
	r.t.Helper()
	v, err := r.g.Blank(r.ctx)
	if err != nil {
		r.t.Fatalf("Blank: %v", err)
	}
	return v
}

func (r *rig) replaced(inv string) bool {
	r.t.Helper()
	v, err := r.g.RealmReplaced(r.ctx, inv)
	if err != nil {
		r.t.Fatalf("RealmReplaced: %v", err)
	}
	return v
}

func (r *rig) calls() int {
	r.admin.mu.Lock()
	defer r.admin.mu.Unlock()
	return r.admin.calls
}

func (r *rig) errs(event string) []slog.Record {
	var out []slog.Record
	for _, rec := range r.rec.AtLevel(slog.LevelError) {
		if ev, _ := logkittest.Attr(rec, "event"); ev == event {
			out = append(out, rec)
		}
	}
	return out
}

func (r *rig) infos(event string) []slog.Record {
	var out []slog.Record
	for _, rec := range r.rec.AtLevel(slog.LevelInfo) {
		if ev, _ := logkittest.Attr(rec, "event"); ev == event {
			out = append(out, rec)
		}
	}
	return out
}

func attr(rec slog.Record, key string) string {
	v, _ := logkittest.Attr(rec, key)
	return v
}

// TC-1010-01: the first-administrator grant arms, and nothing before it.
func TestBlank_ArmsOnlyOnTheGrant_TC1010_01(t *testing.T) {
	r := newRig(t)
	if r.blank() || len(r.markerKeys()) != 0 {
		t.Fatalf("no first_admin row: keys %v", r.markerKeys())
	}
	r.give(false)
	if r.blank() || len(r.markerKeys()) != 0 {
		t.Fatalf("given_at NULL: keys %v", r.markerKeys())
	}
	if err := r.admins.MarkFirstAdminGiven(r.ctx, firstSub); err != nil {
		t.Fatal(err)
	}
	if r.blank() {
		t.Fatal("the arming reading is blank")
	}
	if got := r.get(KeyArmedBootID); got != b1 {
		t.Fatalf("armed_boot_id = %q, want %q", got, b1)
	}
	if in := r.infos("identity.blank_marker.armed"); len(in) != 1 || attr(in[0], "boot_id") != b1 {
		t.Fatalf("armed INFO: %v", in)
	}
}

// TC-1010-02: initialisation and data present never arm, and an unarmed
// marker never reads the realm.
func TestBlank_NeverArmsOnDataPresent_TC1010_02(t *testing.T) {
	r := newRig(t)
	r.dbInit(b1, "created")
	r.set(converge.RealmIDKey, r1)
	if _, err := r.ledger.Store.RecordFinishedJob(r.ctx, &jobs.Job{ID: "arm-1", Kind: converge.ArmKind, Spec: []byte(`{}`),
		Status: jobs.StatusSucceeded, CreatedAt: r.at}); err != nil {
		t.Fatal(err)
	}
	if r.blank() || r.replaced("inv-1") {
		t.Fatal("an unarmed cluster read blank")
	}
	if r.get(KeyArmedBootID) != "" || r.calls() != 0 {
		t.Fatalf("armed_boot_id %q, %d Admin call(s)", r.get(KeyArmedBootID), r.calls())
	}
}

// TC-1010-03: armed once, never re-armed.
func TestBlank_ArmedOnce_TC1010_03(t *testing.T) {
	r := newRig(t)
	r.give(true)
	r.blank()
	r.setBoot(b2)
	r.blank()
	// The given fact cleared and given again: an armed marker never reads
	// the first administrator again.
	unread := &faultyFirst{err: errors.New("must not be read")}
	g, err := NewGuard(GuardDeps{Marker: r.m, Ledger: r.ledger, FirstAdmin: unread, Admin: r.admin, Realm: "rasputin", Log: r.log})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := g.Blank(r.ctx); err != nil || v {
		t.Fatalf("Blank after the grant changed = %v, %v", v, err)
	}
	if got := r.get(KeyArmedBootID); got != b1 {
		t.Fatalf("armed_boot_id = %q, want %q", got, b1)
	}
	if n := len(r.infos("identity.blank_marker.armed")); n != 1 {
		t.Fatalf("%d armed INFO(s), want 1", n)
	}
}

// TC-1010-04: a created record from this boot latches an armed marker from
// another boot; nothing else does.
func TestBlank_CreatedLatches_TC1010_04(t *testing.T) {
	variants := map[string]func(r *rig){
		"created at the armed boot": func(r *rig) { r.dbInit(b1, "created") },
		"created at an earlier boot": func(r *rig) {
			r.dbInit(b0, "created")
			r.setBoot(b2)
		},
		"untouched this boot": func(r *rig) { r.setBoot(b2); r.dbInit(b2, "untouched") },
		"refused this boot":   func(r *rig) { r.setBoot(b2); r.dbInit(b2, "refused") },
	}
	for name, v := range variants {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.set(KeyArmedBootID, b1)
			v(r)
			if r.blank() || r.get(KeyBlankBootID) != "" || len(r.rec.AtLevel(slog.LevelError)) != 0 {
				t.Fatalf("variant latched: blank_boot_id %q", r.get(KeyBlankBootID))
			}
		})
	}
	r := newRig(t)
	r.set(KeyArmedBootID, b1)
	r.setBoot(b2)
	r.dbInit(b2, "created")
	if !r.blank() {
		t.Fatal("a created record from this boot is not blank")
	}
	if got := r.get(KeyBlankBootID); got != b2 {
		t.Fatalf("blank_boot_id = %q", got)
	}
	if keys := r.markerKeys(); strings.Join(keys, ",") != KeyArmedBootID+","+KeyBlankBootID {
		t.Fatalf("marker keys %v", keys)
	}
	e := r.errs("identity.blank")
	if len(e) != 1 || attr(e[0], "cause") != "created" || attr(e[0], "boot_id") != b2 || attr(e[0], "armed_boot_id") != b1 {
		t.Fatalf("latch ERROR: %v", e)
	}
}

// TC-1010-05: the latch persists across boots and an api restart.
func TestBlank_LatchPersists_TC1010_05(t *testing.T) {
	r := newRig(t)
	r.set(KeyArmedBootID, b1)
	r.setBoot(b2)
	r.dbInit(b2, "created")
	r.blank()
	r.setBoot(b3)
	if !r.blank() {
		t.Fatal("not blank at a new boot")
	}
	again := openRig(t, r.dir)
	again.setBoot(b3)
	if !again.blank() {
		t.Fatal("not blank after a restart")
	}
	if n := len(r.errs("identity.blank")) + len(again.errs("identity.blank")); n != 1 {
		t.Fatalf("%d latch ERROR(s), want 1", n)
	}
}

// TC-1010-06: the realm leg latches on a different id, and reads once per
// (invocation, recorded id).
func TestRealmReplaced_TC1010_06(t *testing.T) {
	r := newRig(t)
	r.set(KeyArmedBootID, b1)
	r.set(converge.RealmIDKey, r1)
	first, second := r.replaced("I1"), r.replaced("I1")
	if first || second || r.calls() != 1 {
		t.Fatalf("matching realm: %v %v, %d Admin call(s), want false false and 1", first, second, r.calls())
	}
	if r.replaced("I2"); r.calls() != 2 {
		t.Fatalf("a new invocation: %d calls, want 2", r.calls())
	}
	r.set(converge.RealmIDKey, "realm-other")
	r.admin.id = "realm-other"
	if r.replaced("I2"); r.calls() != 3 {
		t.Fatalf("a changed recorded id: %d calls, want 3", r.calls())
	}

	x := newRig(t)
	x.set(KeyArmedBootID, b1)
	x.set(converge.RealmIDKey, r1)
	x.admin.id = r2
	if !x.replaced("I1") {
		t.Fatal("a replaced realm is not replaced")
	}
	if x.replaced("I1") || x.calls() != 1 {
		t.Fatalf("after the latch: %d calls, want 1", x.calls())
	}
	if !x.blank() || x.get(KeyBlankBootID) != b1 {
		t.Fatalf("Blank after the realm latch: blank_boot_id %q", x.get(KeyBlankBootID))
	}
	if e := x.errs("identity.blank"); len(e) != 1 || attr(e[0], "cause") != "realm" {
		t.Fatalf("latch ERROR: %v", e)
	}
}

// TC-1010-07: nothing to guard, no realm read.
func TestRealmReplaced_NothingToGuard_TC1010_07(t *testing.T) {
	for name, setup := range map[string]func(r *rig){
		"unarmed":     func(r *rig) { r.set(converge.RealmIDKey, r1) },
		"no realm id": func(r *rig) { r.set(KeyArmedBootID, b1) },
		"latched": func(r *rig) {
			r.set(KeyArmedBootID, b1)
			r.set(KeyBlankBootID, b2)
			r.set(converge.RealmIDKey, r1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.admin.id = r2
			setup(r)
			if r.replaced("I1") || r.calls() != 0 {
				t.Fatalf("%d Admin call(s)", r.calls())
			}
		})
	}
}

// TC-1010-08: a failed realm read is an error, latches nothing, and is not
// cached.
func TestRealmReplaced_ReadFails_TC1010_08(t *testing.T) {
	r := newRig(t)
	r.set(KeyArmedBootID, b1)
	r.set(converge.RealmIDKey, r1)
	r.admin.err = errors.New("unreachable")
	if v, err := r.g.RealmReplaced(r.ctx, "I1"); err == nil || v {
		t.Fatalf("RealmReplaced = %v, %v; want an error", v, err)
	}
	if r.get(KeyBlankBootID) != "" {
		t.Fatal("a failed read latched")
	}
	r.admin.err, r.admin.id = nil, r2
	if !r.replaced("I1") || r.calls() != 2 || r.get(KeyBlankBootID) != b1 {
		t.Fatalf("the next read: %d calls, blank_boot_id %q", r.calls(), r.get(KeyBlankBootID))
	}
	// An empty id answered is an error too.
	y := newRig(t)
	y.set(KeyArmedBootID, b1)
	y.set(converge.RealmIDKey, r1)
	y.admin.id = ""
	if _, err := y.g.RealmReplaced(y.ctx, "I1"); err == nil {
		t.Fatal("an empty realm id is not an error")
	}
}

// TC-1010-11: every read the Guard needs fails closed: absent, empty,
// malformed, unreadable, probe error. A failed latch write still reads
// blank, and the next reading writes it.
func TestBlank_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	down := errors.New("disk I/O error")
	armedCreated := func(r *rig) {
		r.set(KeyArmedBootID, b1)
		r.setBoot(b2)
		r.dbInit(b2, "created")
	}
	cases := map[string]struct {
		prep func(r *rig)
		want string
	}{
		"blank_boot_id unreadable": {func(r *rig) { r.settings.failGet(KeyBlankBootID, down) }, KeyBlankBootID},
		"armed_boot_id unreadable": {func(r *rig) { r.settings.failGet(KeyArmedBootID, down) }, KeyArmedBootID},
		"ledger unreadable": {func(r *rig) {
			r.set(KeyArmedBootID, b1)
			r.ledger.err = down
		}, identitystate.DBInitKind},
		"first admin unreadable": {func(r *rig) { r.first.err = down }, "first administrator"},
		"boot id unreadable (arming)": {func(r *rig) {
			r.give(true)
			r.bootErr = down
		}, "boot id"},
		"boot id unreadable (armed)": {func(r *rig) {
			armedCreated(r)
			r.bootErr = down
		}, "boot id"},
		"record malformed": {func(r *rig) {
			r.set(KeyArmedBootID, b1)
			r.at = r.at.Add(time.Second)
			if _, err := r.ledger.Store.RecordFinishedJob(r.ctx, &jobs.Job{ID: "bad", Kind: identitystate.DBInitKind,
				Spec: []byte(`{not json`), Status: jobs.StatusSucceeded, CreatedAt: r.at}); err != nil {
				t.Fatal(err)
			}
		}, "bad"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c.prep(r)
			v, err := r.g.Blank(r.ctx)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Blank = %v, %v; want an error naming %q", v, err, c.want)
			}
		})
	}
	// The realm id read, on the realm leg.
	r := newRig(t)
	r.set(KeyArmedBootID, b1)
	r.settings.failGet(converge.RealmIDKey, down)
	if _, err := r.g.RealmReplaced(r.ctx, "I1"); err == nil || !strings.Contains(err.Error(), converge.RealmIDKey) {
		t.Fatalf("RealmReplaced with realm_id unreadable: %v", err)
	}
	for _, key := range []string{KeyBlankBootID, KeyArmedBootID} {
		x := newRig(t)
		x.settings.failGet(key, down)
		if _, err := x.g.RealmReplaced(x.ctx, "I1"); err == nil {
			t.Fatalf("RealmReplaced with %s unreadable: no error", key)
		}
	}
	// Absent and empty values read as not set, never as an error: absent is
	// TC-1010-01's first reading, and an empty latch is cleared by Rebase.

	// The latch write fails: blank, one ERROR with err, written next time.
	w := newRig(t)
	armedCreated(w)
	w.settings.failSet(KeyBlankBootID, down)
	if !w.blank() {
		t.Fatal("a failed latch write is not blank")
	}
	if e := w.errs("identity.blank"); len(e) != 1 || attr(e[0], "err") == "" {
		t.Fatalf("latch ERROR: %v", e)
	}
	w.settings.failSet(KeyBlankBootID, nil)
	if !w.blank() || w.get(KeyBlankBootID) != b2 {
		t.Fatalf("the next reading: blank_boot_id %q", w.get(KeyBlankBootID))
	}
}

// TC-1010-12: a failed arm write is one ERROR, and the next reading arms.
func TestBlank_ArmWriteFails_TC1010_12(t *testing.T) {
	r := newRig(t)
	r.give(true)
	r.settings.failSet(KeyArmedBootID, errors.New("disk full"))
	if r.blank() || r.get(KeyArmedBootID) != "" {
		t.Fatal("a failed arm write armed, or read blank")
	}
	if n := len(r.errs("identity.blank_marker.arm_failed")); n != 1 {
		t.Fatalf("%d arm ERROR(s), want 1", n)
	}
	r.settings.failSet(KeyArmedBootID, nil)
	if r.blank() || r.get(KeyArmedBootID) != b1 {
		t.Fatalf("the next reading did not arm: %q", r.get(KeyArmedBootID))
	}
}

// TC-1010-15 (the Rebase half): an armed, latched marker moves to this boot
// and is cleared; identity.realm_id is untouched; an unarmed marker stays
// unarmed.
func TestRebase_TC1010_15(t *testing.T) {
	r := newRig(t)
	r.set(KeyArmedBootID, b0)
	r.set(KeyBlankBootID, b2)
	r.set(converge.RealmIDKey, r1)
	r.setBoot(b3)
	r.m.Rebase(r.ctx)
	if r.get(KeyArmedBootID) != b3 || r.get(KeyBlankBootID) != "" || r.get(converge.RealmIDKey) != r1 {
		t.Fatalf("after Rebase: armed %q blank %q realm %q", r.get(KeyArmedBootID), r.get(KeyBlankBootID), r.get(converge.RealmIDKey))
	}
	if in := r.infos("identity.blank_marker.rebased"); len(in) != 1 || attr(in[0], "boot_id") != b3 {
		t.Fatalf("rebased INFO: %v", in)
	}
	u := newRig(t)
	u.m.Rebase(u.ctx)
	if u.get(KeyArmedBootID) != "" || len(u.infos("identity.blank_marker.rebased")) != 0 {
		t.Fatalf("an unarmed marker: armed %q", u.get(KeyArmedBootID))
	}
}

// TC-1010-14 (the marker's half): a failed boot-id read or settings write
// is one ERROR, Rebase returns, and the marker is unchanged, so the next
// reading latches.
func TestRebase_FailsClosed_TC1010_14(t *testing.T) {
	for name, fail := range map[string]func(r *rig){
		"boot id":     func(r *rig) { r.bootErr = errors.New("no /proc") },
		"armed write": func(r *rig) { r.settings.failSet(KeyArmedBootID, errors.New("disk full")) },
		"armed read":  func(r *rig) { r.settings.failGet(KeyArmedBootID, errors.New("disk I/O")) },
		"blank clear": func(r *rig) { r.settings.failSet(KeyBlankBootID, errors.New("disk full")) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.set(KeyArmedBootID, b0)
			r.dbInit(b1, "created")
			fail(r)
			r.m.Rebase(r.ctx)
			e := r.errs("identity.blank_marker.rebase_failed")
			if len(e) != 1 || attr(e[0], "err") == "" {
				t.Fatalf("rebase ERROR: %v", e)
			}
			r.bootErr = nil
			r.settings.failGet(KeyArmedBootID, nil)
			r.settings.failSet(KeyArmedBootID, nil)
			r.settings.failSet(KeyBlankBootID, nil)
			if name != "blank clear" && r.get(KeyArmedBootID) != b0 {
				t.Fatalf("armed_boot_id = %q, want %q", r.get(KeyArmedBootID), b0)
			}
			if name == "blank clear" {
				return // the armed boot moved; the latch was not set to clear
			}
			if !r.blank() {
				t.Fatal("the next reading is not blank")
			}
		})
	}
}

// TC-1010-22 (blankmarker.New and NewGuard): each nil collaborator is
// refused.
func TestNew_RefusesNil_TC1010_22(t *testing.T) {
	r := newRig(t)
	for name, d := range map[string]Deps{
		"Settings": {BootID: r.bootID, Log: r.log},
		"BootID":   {Settings: r.settings, Log: r.log},
		"Log":      {Settings: r.settings, BootID: r.bootID},
	} {
		if _, err := New(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("New without %s: %v", name, err)
		}
	}
	full := GuardDeps{Marker: r.m, Ledger: r.ledger, FirstAdmin: r.first, Admin: r.admin, Realm: "rasputin", Log: r.log}
	for name, cut := range map[string]func(*GuardDeps){
		"Marker":     func(d *GuardDeps) { d.Marker = nil },
		"Ledger":     func(d *GuardDeps) { d.Ledger = nil },
		"FirstAdmin": func(d *GuardDeps) { d.FirstAdmin = nil },
		"Admin":      func(d *GuardDeps) { d.Admin = nil },
		"Realm":      func(d *GuardDeps) { d.Realm = "" },
		"Log":        func(d *GuardDeps) { d.Log = nil },
	} {
		d := full
		cut(&d)
		if _, err := NewGuard(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("NewGuard without %s: %v", name, err)
		}
	}
}
