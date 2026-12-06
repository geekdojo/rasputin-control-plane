package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/sysunit"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The identity part of the commit gate (geekdojo/geekdojo-brain#1008).

const (
	idConverge = "identity.converge"
	idMove     = "identity.move"
)

// apiStart is the api's start in every identity-check test.
var apiStart = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// idFacts are the identity check's injected facts. Each reading takes the
// next entry of states and exits, repeating the last, and advances the fake
// clock by step.
type idFacts struct {
	mu       sync.Mutex
	now      time.Time
	step     time.Duration
	readings int

	states []identitystate.State
	exits  [][]sysunit.Exit
	// exitsErr, ledgerErr and moveErr are unreadable facts.
	exitsErr, ledgerErr, moveErr error
	// jobs are the newest job of each kind.
	jobs    map[string]*jobs.Job
	pending bool
	// onRead runs at each reading, with its number, under no lock.
	onRead func(n int)
}

func newFacts() *idFacts {
	return &idFacts{
		now: apiStart.Add(time.Minute), step: identityCommitRecheck,
		states: []identitystate.State{identitystate.Ready},
		exits:  [][]sysunit.Exit{{{Result: "success"}, {Result: "success"}}},
		jobs:   map[string]*jobs.Job{idConverge: {ID: "conv", Kind: idConverge, Status: jobs.StatusSucceeded, CreatedAt: apiStart.Add(time.Second)}},
	}
}

func (f *idFacts) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *idFacts) State(context.Context) (identitystate.State, error) {
	f.mu.Lock()
	n := f.readings
	f.readings++
	if n > 0 {
		f.now = f.now.Add(f.step)
	}
	st := f.states[min(n, len(f.states)-1)]
	on := f.onRead
	f.mu.Unlock()
	if on != nil {
		on(n)
	}
	return st, nil
}

func (f *idFacts) Exits(context.Context) ([]sysunit.Exit, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.exitsErr != nil {
		return nil, f.exitsErr
	}
	return f.exits[min(f.readings-1, len(f.exits)-1)], nil
}

func (f *idFacts) ListJobsByKind(_ context.Context, kind string, _ int) ([]*jobs.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ledgerErr != nil {
		return nil, f.ledgerErr
	}
	if j := f.jobs[kind]; j != nil {
		return []*jobs.Job{j}, nil
	}
	return nil, nil
}

func (f *idFacts) MovePending(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pending, f.moveErr
}

func (f *idFacts) set(fn func(f *idFacts)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// newIdentityCheck is a SelfIdentityCheck over f, ticking as fast as it can.
func newIdentityCheck(t *testing.T, f *idFacts, retirer CopyRetirer, log *slog.Logger) *SelfIdentityCheck {
	t.Helper()
	if retirer == nil {
		retirer = &recordingRetirer{}
	}
	c, err := NewSelfIdentityCheck(IdentityCheckDeps{
		State: f, Exits: f.Exits, Ledger: f, ConvergeKind: idConverge, MoveKind: idMove,
		MovePending: f.MovePending, Retirer: retirer, ApiStart: apiStart, Now: f.Now, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.recheck = time.Microsecond
	return c
}

// expiredWindow is a self-update window that has already ended.
func expiredWindow() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// notes records every note.
type notes struct {
	mu  sync.Mutex
	got []string
}

func (n *notes) note(s string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.got = append(n.got, s)
}

func (n *notes) all() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.got...)
}

// TC-1008-13: a state that serves, clean exits, this boot's converge
// succeeded and no move pending commits, with the window already expired,
// one INFO record, and no note.
func TestSelfIdentityCheck_Commits(t *testing.T) {
	for _, st := range []identitystate.State{identitystate.Ready, identitystate.AppsPaused, identitystate.HistoryBehind} {
		t.Run(string(st), func(t *testing.T) {
			f := newFacts()
			f.states = []identitystate.State{st}
			log, rec := logkittest.New()
			n := &notes{}
			ok, sentence, err := newIdentityCheck(t, f, nil, log).Pass(context.Background(), expiredWindow(), "cp", "j", n.note)
			if !ok || sentence != "" || err != nil {
				t.Fatalf("Pass = (%v, %q, %v), want a commit", ok, sentence, err)
			}
			if recs := rec.Matching(slog.LevelInfo, "identity service ready for the self-update commit"); len(recs) != 1 {
				t.Fatalf("%d ready record(s), want 1", len(recs))
			} else if e, _ := logkittest.Attr(recs[0], "event"); e != "updater.self_update_identity_ready" {
				t.Errorf("event %q", e)
			}
			if got := n.all(); len(got) > 1 {
				t.Errorf("notes %q, want at most one", got)
			}
		})
	}
}

// identityBadCase is one TC-1008-14 case: the facts, and what the sentence
// must and must not say.
type identityBadCase struct {
	set     func(f *idFacts)
	want    string
	oom     bool // the facts carry an out-of-memory fact
	reading int  // readings taken before the verdict, at least
}

func identityBadCases() map[string]identityBadCase {
	active := func(db, kc sysunit.Exit) func(f *idFacts) {
		return func(f *idFacts) { f.exits = [][]sysunit.Exit{{db, kc}} }
	}
	ok := sysunit.Exit{Result: "success"}
	return map[string]identityBadCase{
		"failed":     {set: func(f *idFacts) { f.states = []identitystate.State{identitystate.Failed} }, want: identitystate.Failed.Sentence()},
		"oom state":  {set: func(f *idFacts) { f.states = []identitystate.State{identitystate.OutOfMemory} }, want: identitystate.OutOfMemory.Sentence(), oom: true},
		"held gate":  {set: func(f *idFacts) { f.states = []identitystate.State{identitystate.Held} }, want: identitystate.Held.Sentence()},
		"held start": {set: func(f *idFacts) { f.states = []identitystate.State{identitystate.Starting, identitystate.Held} }, want: identitystate.Held.Sentence(), reading: 2},
		"db failed": {set: func(f *idFacts) {
			f.states = []identitystate.State{identitystate.DatabaseDown}
			f.exits = [][]sysunit.Exit{{{NRestarts: 5, Result: "exit-code"}, ok}}
		}, want: "The sign-in database stopped unexpectedly after the update and was restarted 5 times."},
		"db exit restarted": {set: active(sysunit.Exit{NRestarts: 1, Result: "success"}, ok),
			want: "The sign-in database stopped unexpectedly after the update and was restarted 1 time."},
		"db oom-kill": {set: active(sysunit.Exit{Result: "oom-kill"}, ok),
			want: "The sign-in database ran out of memory after the update and was restarted.", oom: true},
		"kc restarted twice": {set: active(ok, sysunit.Exit{NRestarts: 2, Result: "success"}),
			want: "The sign-in service stopped unexpectedly after the update and was restarted 2 times."},
		"kc restarted, exit job since start": {set: func(f *idFacts) {
			f.exits = [][]sysunit.Exit{{ok, {NRestarts: 1, Result: "success"}}}
			f.jobs[identitystate.ExitKind] = &jobs.Job{ID: "identity-exit-x", Kind: identitystate.ExitKind, Status: jobs.StatusFailed, CreatedAt: apiStart.Add(30 * time.Second)}
		}, want: "The sign-in service ran out of memory after the update and was restarted.", oom: true},
		"kc restarted, exit job before start": {set: func(f *idFacts) {
			f.exits = [][]sysunit.Exit{{ok, {NRestarts: 1, Result: "success"}}}
			f.jobs[identitystate.ExitKind] = &jobs.Job{ID: "identity-exit-old", Kind: identitystate.ExitKind, Status: jobs.StatusFailed, CreatedAt: apiStart.Add(-time.Hour)}
		}, want: "The sign-in service stopped unexpectedly after the update and was restarted 1 time."},
		"latch": {set: func(f *idFacts) {
			f.exits = [][]sysunit.Exit{{{NRestarts: 1, Result: "success"}, ok}, {ok, ok}}
		}, want: "The sign-in database stopped unexpectedly after the update and was restarted 1 time."},
		"move failed": {set: func(f *idFacts) {
			f.pending = true
			f.jobs[idMove] = &jobs.Job{ID: "mv", Kind: idMove, Status: jobs.StatusFailed, CreatedAt: apiStart.Add(time.Second)}
		}, want: identityMoveFailed},
	}
}

// TC-1008-14: each bad fact, read with the window expired and the store
// check passing, marks the update bad through healthCheckAndCommit: one
// mark-bad with a sentence naming the outcome, no mark-good, the row
// rolled_back, no Committed, and one WARN record carrying the reason. The
// sentence says out of memory only when a fact says it (F-1008-10).
func TestSelfIdentityCheck_BadOutcomes(t *testing.T) {
	for name, tc := range identityBadCases() {
		t.Run(name, func(t *testing.T) {
			const node = "cp"
			jid := "j-bad"
			nc := startNATS(t)
			store := newStoreFixture(t).store
			seedInProgressRow(t, store, jid, node)
			agent := startSelfAgent(t, nc, node, true, markBadAccepts, false)
			log, rec := logkittest.New()
			storeRet, idRet := &recordingRetirer{}, &recordingRetirer{}
			sc := newStoreCheckRetiring(t, &fakeStore{t: t, script: []storeAnswer{answerReady}}, storeRet, log)
			f := newFacts()
			tc.set(f)
			ic := newIdentityCheck(t, f, idRet, log)

			_, err := healthCheckAndCommit(context.Background(), windowCtx(t), nc, store, nil, []CommitCheck{sc, ic}, node, "sha", jid, nil)
			if err == nil {
				t.Fatal("healthCheckAndCommit committed")
			}
			if g, b := agent.markGood.Load(), agent.markBad.Load(); g != 0 || b != 1 {
				t.Fatalf("mark-good %d, mark-bad %d; want 0 and 1", g, b)
			}
			row := rowStatus(t, store, jid)
			if row.Status != NodeUpdateRolledBack || row.Error != "health check failed: "+wantSentence(tc.want) {
				t.Errorf("row %s %q, want rolled_back with %q", row.Status, row.Error, tc.want)
			}
			if !tc.oom && strings.Contains(row.Error, "out of memory") {
				t.Errorf("sentence %q says out of memory with no out-of-memory fact", row.Error)
			}
			if j, _ := storeRet.calls(); len(j) != 0 {
				t.Errorf("store Committed %v, want never", j)
			}
			if j, _ := idRet.calls(); len(j) != 0 {
				t.Errorf("identity Committed %v, want never", j)
			}
			recs := rec.Matching(slog.LevelWarn, "identity service not ready; marking the self-update bad")
			if len(recs) != 1 {
				t.Fatalf("%d bad record(s), want 1: %s", len(recs), rec.Text())
			}
			if r, _ := logkittest.Attr(recs[0], "reason"); r != wantSentence(tc.want) {
				t.Errorf("reason %q", r)
			}
			if tc.reading > 0 && f.readings < tc.reading {
				t.Errorf("verdict after %d reading(s), want at least %d", f.readings, tc.reading)
			}
		})
	}
}

// wantSentence is a bad case's full sentence: a state's own sentence is
// framed as a failed start.
func wantSentence(s string) string {
	for _, st := range []identitystate.State{identitystate.Failed, identitystate.OutOfMemory, identitystate.Held} {
		if s == st.Sentence() {
			return "Sign-in could not start after the update: " + s
		}
	}
	return s
}

// TC-1008-15: every fact that is not a verdict waits until the net, with
// the window expired: no verdict before it, a note on each change of reason
// and of the whole minute matching the fake clock, one INFO waiting record
// per change of state, and one WARN per outage of an unreadable input.
func TestSelfIdentityCheck_Waits(t *testing.T) {
	ok := sysunit.Exit{Result: "success"}
	for name, set := range map[string]func(f *idFacts){
		"upgrading":   func(f *idFacts) { f.states = []identitystate.State{identitystate.Upgrading} },
		"starting":    func(f *idFacts) { f.states = []identitystate.State{identitystate.Starting} },
		"paused":      func(f *idFacts) { f.states = []identitystate.State{identitystate.Paused} },
		"unreachable": func(f *idFacts) { f.states = []identitystate.State{identitystate.Unreachable} },
		"database down": func(f *idFacts) {
			f.states = []identitystate.State{identitystate.DatabaseDown}
			f.exits = [][]sysunit.Exit{{ok, ok}}
		},
		"blank":              func(f *idFacts) { f.states = []identitystate.State{identitystate.Blank} },
		"features mismatch":  func(f *idFacts) { f.states = []identitystate.State{identitystate.FeaturesMismatch} },
		"features unchecked": func(f *idFacts) { f.states = []identitystate.State{identitystate.FeaturesUnchecked} },
		"converge missing":   func(f *idFacts) { delete(f.jobs, idConverge) },
		"converge running":   func(f *idFacts) { f.jobs[idConverge].Status = jobs.StatusRunning },
		"converge failed":    func(f *idFacts) { f.jobs[idConverge].Status = jobs.StatusFailed },
		"converge before start": func(f *idFacts) {
			f.jobs[idConverge].CreatedAt = apiStart.Add(-time.Minute)
		},
		"move pending, no failed job": func(f *idFacts) { f.pending = true },
		"exits unreadable":            func(f *idFacts) { f.exitsErr = errors.New("systemctl: exit 1") },
		"ledger unreadable":           func(f *idFacts) { f.ledgerErr = errors.New("database is locked") },
		"move state unreadable":       func(f *idFacts) { f.moveErr = errors.New("database is locked") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFacts()
			set(f)
			log, rec := logkittest.New()
			n := &notes{}
			c := newIdentityCheck(t, f, nil, log)
			start := f.Now()
			okv, sentence, err := c.Pass(context.Background(), expiredWindow(), "cp", "j", n.note)
			if okv || err != nil || !strings.HasPrefix(sentence, "Sign-in did not become ready within 65 minutes") {
				t.Fatalf("Pass = (%v, %q, %v), want the net's verdict", okv, sentence, err)
			}
			waited := f.Now().Sub(start)
			if waited < identityStuckStartNet || waited > identityStuckStartNet+identityCommitRecheck {
				t.Fatalf("verdict after %s, want at the net (%s)", waited, identityStuckStartNet)
			}
			got := n.all()
			if len(got) != 65 {
				t.Fatalf("%d note(s), want one per whole minute (65)", len(got))
			}
			for i, s := range got {
				if want := fmt.Sprintf(" The update has waited %d min so far, and commits once sign-in is ready.", i); !strings.HasSuffix(s, want) {
					t.Fatalf("note %d = %q, want it to end %q", i, s, want)
				}
			}
			if recs := rec.Matching(slog.LevelInfo, "self-update commit waiting for the identity service"); len(recs) != 1 {
				t.Errorf("%d waiting record(s), want 1", len(recs))
			} else {
				for _, k := range []string{"node_id", "job_id", "state", "waited"} {
					if _, ok := logkittest.Attr(recs[0], k); !ok {
						t.Errorf("waiting record has no %s", k)
					}
				}
			}
			warns := len(rec.Matching(slog.LevelWarn, "could not be read; the commit waits"))
			wantWarns := 0
			if strings.HasSuffix(name, "unreadable") {
				wantWarns = 1
			}
			if warns != wantWarns {
				t.Errorf("%d outage WARN(s), want %d: %s", warns, wantWarns, rec.Text())
			}
		})
	}
}

// TC-1008-16: the net's verdict is bad and names the last reason seen: a
// failed converge after an upgrade, or Starting when that is all it read.
// The net is 65 minutes, and it never commits.
func TestSelfIdentityCheck_TheNet(t *testing.T) {
	if identityStuckStartNet != 65*time.Minute {
		t.Fatalf("identityStuckStartNet = %s, want 65m", identityStuckStartNet)
	}
	f := newFacts()
	f.states = []identitystate.State{identitystate.Upgrading}
	f.onRead = func(n int) {
		if n == 100 {
			f.set(func(f *idFacts) {
				f.states = []identitystate.State{identitystate.Ready}
				f.jobs[idConverge].Status = jobs.StatusFailed
			})
		}
	}
	log, _ := logkittest.New()
	ok, sentence, err := newIdentityCheck(t, f, nil, log).Pass(context.Background(), expiredWindow(), "cp", "j", func(string) {})
	want := "Sign-in did not become ready within 65 minutes of the update. The last thing it reported: " + identityConvergeFailed
	if ok || err != nil || sentence != want {
		t.Fatalf("Pass = (%v, %q, %v), want (false, %q, nil)", ok, sentence, err, want)
	}

	f = newFacts()
	f.states = []identitystate.State{identitystate.Starting}
	ok, sentence, err = newIdentityCheck(t, f, nil, log).Pass(context.Background(), expiredWindow(), "cp", "j", func(string) {})
	want = "Sign-in did not become ready within 65 minutes of the update. The last thing it reported: " + identitystate.Starting.Sentence()
	if ok || err != nil || sentence != want {
		t.Fatalf("Starting only: Pass = (%v, %q, %v), want (false, %q, nil)", ok, sentence, err, want)
	}
}

// TC-1008-17 (check half): a cancelled ctx ends the wait with ctx's error
// and no verdict.
func TestSelfIdentityCheck_ContextEnds(t *testing.T) {
	f := newFacts()
	f.states = []identitystate.State{identitystate.Starting}
	ctx, cancel := context.WithCancel(context.Background())
	f.onRead = func(n int) {
		if n == 3 {
			cancel()
		}
	}
	log, rec := logkittest.New()
	ok, sentence, err := newIdentityCheck(t, f, nil, log).Pass(ctx, expiredWindow(), "cp", "j", func(string) {})
	if ok || sentence != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("Pass = (%v, %q, %v), want ctx's error and no verdict", ok, sentence, err)
	}
	if n := len(rec.Matching(slog.LevelWarn, "marking the self-update bad")); n != 0 {
		t.Errorf("%d bad record(s), want none", n)
	}
}

// fakePublisher records every publish.
type fakePublisher struct {
	mu   sync.Mutex
	subj []string
	data [][]byte
}

func (p *fakePublisher) Publish(subject string, data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.subj = append(p.subj, subject)
	p.data = append(p.data, data)
	return nil
}

// TC-1008-22: SetNodeUpdateNote writes only an in-progress row, and
// ListUpdates returns it as the row's error; the note publishes one waiting
// event with the reason; the check calls note again only when the reason or
// the whole minute changes.
func TestSetNodeUpdateNote(t *testing.T) {
	ctx := context.Background()
	store := newStoreFixture(t).store
	seedInProgressRow(t, store, "j-wait", "cp")
	if err := store.SetNodeUpdateNote(ctx, "j-wait", "Sign-in is starting up. The update has waited 3 min so far, and commits once sign-in is ready."); err != nil {
		t.Fatal(err)
	}
	rows, err := store.ListNodeUpdates(ctx, "cp", 10)
	if err != nil || len(rows) != 1 || !strings.HasPrefix(rows[0].Error, "Sign-in is starting up.") {
		t.Fatalf("ListNodeUpdates = %+v, %v; want the note as the row's error", rows, err)
	}
	for _, st := range []NodeUpdateStatus{NodeUpdateCommitted, NodeUpdateRolledBack, NodeUpdateFailed} {
		jid := "j-" + string(st)
		seedInProgressRow(t, store, jid, "cp")
		if err := store.UpdateNodeUpdate(ctx, jid, st, proto.SlotB, "v1", "verdict", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := store.SetNodeUpdateNote(ctx, jid, "a note"); err != nil {
			t.Fatal(err)
		}
		if row := rowStatus(t, store, jid); row.Status != st || row.Error != "verdict" {
			t.Errorf("%s row became %s %q, want it unchanged", st, row.Status, row.Error)
		}
	}

	pub := &fakePublisher{}
	note := noteFunc(ctx, store, pub, "cp", "sha", "j-wait", nil)
	note("Sign-in is starting up. The update has waited 4 min so far, and commits once sign-in is ready.")
	if len(pub.subj) != 1 || pub.subj[0] != "rasputin.updates.cp.waiting" {
		t.Fatalf("published %v, want one event on rasputin.updates.cp.waiting", pub.subj)
	}
	if !strings.Contains(string(pub.data[0]), `"change":"waiting"`) || !strings.Contains(string(pub.data[0]), "waited 4 min so far") {
		t.Errorf("event %s", pub.data[0])
	}
	if row := rowStatus(t, store, "j-wait"); !strings.Contains(row.Error, "waited 4 min") {
		t.Errorf("row error %q, want the new note", row.Error)
	}

	// Two readings in the same minute with the same reason note once.
	f := newFacts()
	f.step = time.Second
	f.states = []identitystate.State{identitystate.Starting, identitystate.Starting, identitystate.Starting, identitystate.Ready}
	log, _ := logkittest.New()
	n := &notes{}
	if ok, _, err := newIdentityCheck(t, f, nil, log).Pass(ctx, expiredWindow(), "cp", "j", n.note); !ok || err != nil {
		t.Fatalf("Pass = (%v, %v), want a commit", ok, err)
	}
	if got := n.all(); len(got) != 1 {
		t.Errorf("notes %q, want one for three readings of one reason in one minute", got)
	}
}

// NewSelfIdentityCheck refuses each missing collaborator.
func TestNewSelfIdentityCheck_Refuses(t *testing.T) {
	f := newFacts()
	log, _ := logkittest.New()
	full := IdentityCheckDeps{State: f, Exits: f.Exits, Ledger: f, ConvergeKind: idConverge, MoveKind: idMove,
		MovePending: f.MovePending, Retirer: &recordingRetirer{}, ApiStart: apiStart, Now: f.Now, Log: log}
	for name, clear := range map[string]func(*IdentityCheckDeps){
		"State": func(d *IdentityCheckDeps) { d.State = nil }, "Exits": func(d *IdentityCheckDeps) { d.Exits = nil },
		"Ledger": func(d *IdentityCheckDeps) { d.Ledger = nil }, "ConvergeKind": func(d *IdentityCheckDeps) { d.ConvergeKind = "" },
		"MoveKind": func(d *IdentityCheckDeps) { d.MoveKind = "" }, "MovePending": func(d *IdentityCheckDeps) { d.MovePending = nil },
		"Retirer": func(d *IdentityCheckDeps) { d.Retirer = nil }, "ApiStart": func(d *IdentityCheckDeps) { d.ApiStart = time.Time{} },
		"Now": func(d *IdentityCheckDeps) { d.Now = nil }, "Log": func(d *IdentityCheckDeps) { d.Log = nil },
	} {
		d := full
		clear(&d)
		if c, err := NewSelfIdentityCheck(d); c != nil || err == nil {
			t.Errorf("%s: (%v, %v), want an error", name, c, err)
		}
	}
}
