package refcheck

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/move"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// persons is sign-in, holding the accounts present; read errors per account.
type persons struct {
	present map[string]bool
	errs    map[string]error
}

func (p persons) Read(_ context.Context, sub string) (accounts.Person, error) {
	if err := p.errs[sub]; err != nil {
		return accounts.Person{}, err
	}
	if !p.present[sub] {
		return accounts.Person{}, &idclient.Error{Op: "get", Status: 404, Kind: idclient.ErrNotFound}
	}
	return accounts.Person{Username: "name-of-" + sub}, nil
}

type failingDesignations struct{}

func (failingDesignations) List(context.Context) ([]accounts.Designation, error) {
	return nil, errors.New("disk I/O")
}

type failingMoves struct{}

func (failingMoves) Rows(context.Context) ([]move.Row, error) { return nil, errors.New("disk I/O") }

type failingRemoved struct{}

func (failingRemoved) Removed(context.Context, string, string) (bool, error) {
	return false, errors.New("list unreadable")
}

// rig is the check over real designations, move rows and removed-name list
// on SQLite.
type rig struct {
	ds      *accounts.Designations
	moves   *move.Store
	removed *removednames.Store
	rec     *logkittest.Recorder
	log     *slog.Logger
}

func newRig(t *testing.T) *rig {
	t.Helper()
	ctx := t.Context()
	db := filepath.Join(t.TempDir(), "rasputin.db")
	ds, err := accounts.OpenDesignations(ctx, db, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	mv, err := move.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mv.Close() })
	key, err := credmac.New(secret.New([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	rm, err := removednames.OpenStore(ctx, db, key, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rm.Close() })
	return &rig{ds: ds, moves: mv, removed: rm, rec: rec, log: log}
}

func (r *rig) designate(t *testing.T, sub string) {
	t.Helper()
	if err := r.ds.Designate(t.Context(), accounts.Designation{Sub: sub, ConsoleRole: "admin", Reason: accounts.ReasonMoved}); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) moved(t *testing.T, sub, newName string) {
	t.Helper()
	if err := r.moves.Record(t.Context(), []move.Row{{Handle: []byte("h-" + sub), AccountID: sub, OldName: "old-" + sub,
		NewName: newName, MovedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) check(t *testing.T, d Deps) *Check {
	t.Helper()
	if d.Designations == nil {
		d.Designations = r.ds
	}
	if d.Moves == nil {
		d.Moves = r.moves
	}
	if d.Removed == nil {
		d.Removed = r.removed
	}
	d.Log, d.StepTimeout = r.log, time.Minute
	c, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func run(t *testing.T, c *Check) error {
	t.Helper()
	_, err := c.Workflow().Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j-1"})
	return err
}

// TC-1010-18: each dangling reference is named in the job's sentence and
// in one ERROR with its kind and account id, and no record holds a sign-in
// name.
func TestCheck_NamesDangling_TC1010_18(t *testing.T) {
	r := newRig(t)
	r.designate(t, "sub-gone")
	r.designate(t, "sub-here")
	r.moved(t, "sub-moved-gone", "alice")
	r.moved(t, "sub-moved-here", "bob")
	c := r.check(t, Deps{Persons: persons{present: map[string]bool{"sub-here": true, "sub-moved-here": true}}})
	err := run(t, c)
	want := "Sign-in no longer holds 2 account(s) that this cluster's records still name: designation sub-gone, move sub-moved-gone. " +
		"They were removed while a backup was being taken, so the records were left behind."
	if err == nil || err.Error() != want {
		t.Fatalf("job error = %v\nwant %q", err, want)
	}
	var got []string
	for _, rec := range r.rec.AtLevel(slog.LevelError) {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "identity.dangling_ref" {
			k, _ := logkittest.Attr(rec, "kind")
			id, _ := logkittest.Attr(rec, "account_id")
			got = append(got, k+":"+id)
		}
	}
	if strings.Join(got, ",") != "designation:sub-gone,move:sub-moved-gone" {
		t.Fatalf("dangling ERRORs %v", got)
	}
	for _, name := range []string{"alice", "bob", "name-of-"} {
		if strings.Contains(r.rec.Text(), name) {
			t.Errorf("a log record names %q", name)
		}
	}
}

// TC-1010-19: a not-found move row whose new name is on the removed-name
// list is skipped, and with nothing else dangling the job succeeds with an
// INFO.
func TestCheck_RemovedSkippedAndSuccess_TC1010_19(t *testing.T) {
	r := newRig(t)
	r.designate(t, "sub-here")
	r.moved(t, "sub-removed", "carol")
	if err := r.removed.Record(t.Context(), "carol", ""); err != nil {
		t.Fatal(err)
	}
	c := r.check(t, Deps{Persons: persons{present: map[string]bool{"sub-here": true}}})
	if err := run(t, c); err != nil {
		t.Fatalf("job failed: %v", err)
	}
	var ok bool
	for _, rec := range r.rec.AtLevel(slog.LevelInfo) {
		ev, _ := logkittest.Attr(rec, "event")
		out, _ := logkittest.Attr(rec, "outcome")
		d, _ := logkittest.Attr(rec, "designations")
		m, _ := logkittest.Attr(rec, "moves")
		ok = ok || (ev == "identity.reference_check" && out == "ok" && d == "1" && m == "1")
	}
	if !ok {
		t.Fatalf("no ok INFO with the counts: %s", r.rec.Text())
	}
}

// TC-1010-20: every read that fails fails the job as unchecked, and nothing
// is counted present.
func TestCheck_FailsClosed_TC1010_20(t *testing.T) {
	const want = "The sign-in references in this cluster's records could not be checked, so an account lost when sign-in's data was put back would not be noticed. The api log names the cause; the check runs again at the next api start."
	for name, d := range map[string]Deps{
		"read error":        {Persons: persons{errs: map[string]error{"sub-1": &idclient.Error{Status: 500, Kind: idclient.ErrUnreachable}}}},
		"designations list": {Designations: failingDesignations{}, Persons: persons{}},
		"move rows":         {Moves: failingMoves{}, Persons: persons{}},
		"removed list":      {Removed: failingRemoved{}, Persons: persons{}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.designate(t, "sub-1")
			r.moved(t, "sub-2", "dave")
			if name != "read error" {
				// sub-1 present, so the removed-list case reaches the list.
				d.Persons = persons{present: map[string]bool{"sub-1": true}}
			}
			c := r.check(t, d)
			if err := run(t, c); err == nil || err.Error() != want {
				t.Fatalf("job error = %v", err)
			}
		})
	}
}

// fakeReady is the identity service's readiness, set by the test.
type fakeReady struct {
	mu  sync.Mutex
	err error
}

func (f *fakeReady) Ready(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func (f *fakeReady) set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// TC-1010-21: the trigger is due once per api process, on the first ready
// reading; a submit that left no row is due again.
func TestTrigger_OncePerProcess_TC1010_21(t *testing.T) {
	r := newRig(t)
	c := r.check(t, Deps{Persons: persons{}})
	ledger, err := jobs.OpenStore(t.Context(), filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	ready := &fakeReady{err: &identitystate.NotReadyError{State: identitystate.Blank}}
	trig, err := converge.NewTrigger(converge.TriggerDeps{Kind: Kind, Ready: ready, Ledger: ledger, Cond: c.Cond,
		CondErrLevel: slog.LevelWarn, Log: r.log})
	if err != nil {
		t.Fatal(err)
	}
	due := func() bool { d, _ := trig.Due(t.Context()); return d }
	n := 0
	submit := func() {
		n++
		if err := ledger.CreateJob(t.Context(), &jobs.Job{ID: fmt.Sprint("rc-", n), Kind: Kind, Spec: []byte(`{}`),
			Status: jobs.StatusQueued, CreatedAt: time.Now().Add(time.Duration(n) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	if due() {
		t.Fatal("due while blank")
	}
	ready.set(nil)
	if !due() {
		t.Fatal("not due on the first ready reading")
	}
	// The submit failed: no row, so it is due again.
	if !due() {
		t.Fatal("not due again after a submit that left no row")
	}
	submit()
	if due() {
		t.Fatal("due again after the submit")
	}
	if err := run(t, c); err != nil {
		t.Fatal(err)
	}
	ready.set(&identitystate.NotReadyError{State: identitystate.Starting})
	due()
	ready.set(nil)
	if due() {
		t.Fatal("due again in the same process after the step started")
	}
	if list, err := ledger.ListAllJobsByKind(t.Context(), Kind); err != nil || len(list) != 1 {
		t.Fatalf("%d job(s), %v; want 1", len(list), err)
	}
}

// New refuses each missing collaborator.
func TestNew_Refuses(t *testing.T) {
	r := newRig(t)
	full := Deps{Designations: r.ds, Moves: r.moves, Removed: r.removed, Persons: persons{}, Log: r.log, StepTimeout: time.Minute}
	for name, cut := range map[string]func(*Deps){
		"Designations": func(d *Deps) { d.Designations = nil }, "Moves": func(d *Deps) { d.Moves = nil },
		"Removed": func(d *Deps) { d.Removed = nil }, "Persons": func(d *Deps) { d.Persons = nil },
		"Log": func(d *Deps) { d.Log = nil }, "StepTimeout": func(d *Deps) { d.StepTimeout = 0 },
	} {
		d := full
		cut(&d)
		if _, err := New(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("New without %s: %v", name, err)
		}
	}
	c, err := New(full)
	if err != nil {
		t.Fatal(err)
	}
	if wf := c.Workflow(); wf.Kind != Kind || !wf.System || len(wf.Steps) != 1 || wf.Steps[0].Name != "check_references" {
		t.Errorf("workflow %+v", wf)
	}
}
