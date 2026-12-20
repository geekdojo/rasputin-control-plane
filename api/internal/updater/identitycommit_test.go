package updater

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// The copy_identity step and the commit gate's list of checks
// (geekdojo/geekdojo-brain#1008).

// TC-1008-11: ten steps since copy_mesh (#1037), copy_identity after
// copy_store and before install, 20 min, never retried, not irreversible.
func TestUpdateWorkflow_CopyIdentityAfterCopyStore(t *testing.T) {
	wf := UpdateWorkflow(nil, nil, nil, Config{})
	var names []string
	for _, s := range wf.Steps {
		names = append(names, s.Name)
		if s.Name == "copy_identity" && (s.Retries != 0 || s.Irreversible || s.Timeout != 20*time.Minute) {
			t.Errorf("copy_identity = %+v, want Retries 0, not Irreversible, 20m", s)
		}
	}
	want := []string{"validate", "precheck", "download", "copy_store", "copy_identity", "copy_mesh", "install", "reboot", "wait_online_and_verify_slot", "health_check_and_commit"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("steps %v, want %v", names, want)
	}
}

// TC-1008-12: copy_identity's branches.
func TestCopyIdentity_Branches(t *testing.T) {
	t.Run("no identity service skips", func(t *testing.T) {
		r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane}, Config{SelfNodeID: sagaSelf})
		j := r.run(t, sagaSelf)
		if got := r.stepResultMap(t, j.ID, "copy_identity"); !reflect.DeepEqual(got, map[string]any{"copied": false, "reason": "no identity service"}) {
			t.Errorf("copy_identity result %v", got)
		}
		if r.installs.Load() != 1 {
			t.Errorf("installs %d, want 1", r.installs.Load())
		}
	})
	t.Run("self is copied once", func(t *testing.T) {
		cp := &fakeCopier{result: json.RawMessage(`{"copied":true,"files":2,"dirs":1}`)}
		r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane}, Config{SelfNodeID: sagaSelf, IdentityCopy: cp})
		j := r.run(t, sagaSelf)
		if got := cp.calls(); !reflect.DeepEqual(got, []string{j.ID}) {
			t.Errorf("copier calls %v, want [%s]", got, j.ID)
		}
		if got := r.stepResultMap(t, j.ID, "copy_identity"); got["copied"] != true {
			t.Errorf("copy_identity result %v", got)
		}
		if r.installs.Load() != 1 {
			t.Errorf("installs %d, want 1", r.installs.Load())
		}
	})
	t.Run("another control plane refuses", func(t *testing.T) {
		cp := &fakeCopier{}
		r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane, "cp2": proto.RoleControlPlane},
			Config{SelfNodeID: sagaSelf, IdentityCopy: cp})
		j := r.run(t, "cp2")
		if j.Error != errIdentityHostUnknown.Error() || r.installs.Load() != 0 || len(cp.calls()) != 0 {
			t.Fatalf("job %q, installs %d, copier %v", j.Error, r.installs.Load(), cp.calls())
		}
	})
	for _, role := range []proto.NodeRole{proto.RoleCompute, proto.RoleFirewall} {
		t.Run(string(role)+" skips", func(t *testing.T) {
			cp := &fakeCopier{}
			r := newSagaRig(t, map[string]proto.NodeRole{sagaSelf: proto.RoleControlPlane, "n1": role}, Config{SelfNodeID: sagaSelf, IdentityCopy: cp})
			j := r.run(t, "n1")
			if got := r.stepResultMap(t, j.ID, "copy_identity"); !reflect.DeepEqual(got, map[string]any{"copied": false, "reason": "not the identity host"}) {
				t.Errorf("copy_identity result %v", got)
			}
			if len(cp.calls()) != 0 || r.installs.Load() != 1 {
				t.Errorf("copier calls %v, installs %d; want none and one", cp.calls(), r.installs.Load())
			}
		})
	}
	t.Run("no logger refuses", func(t *testing.T) {
		cp := &fakeCopier{}
		sc := newUpdaterCtx("j", specJSON(sagaSelf, sagaSHA), nil)
		if _, err := updatePreUpdateCopy(nil, Config{SelfNodeID: sagaSelf, IdentityCopy: cp}, copyIdentityStep)(sc); err == nil || len(cp.calls()) != 0 {
			t.Fatalf("err = %v, copier calls %v", err, cp.calls())
		}
	})
}

// spyCheck is a CommitCheck that answers ok and sentence and records, in a
// shared order, when it was asked and told, with the agent's mark-good
// count at the telling.
type spyCheck struct {
	name     string
	ok       bool
	sentence string
	order    *callOrder
}

type callOrder struct {
	mu    sync.Mutex
	calls []string
}

func (o *callOrder) add(s string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls = append(o.calls, s)
}

func (o *callOrder) all() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.calls...)
}

func (s *spyCheck) Pass(context.Context, context.Context, string, string, func(string)) (bool, string, error) {
	s.order.add(s.name + ".pass")
	return s.ok, s.sentence, nil
}

func (s *spyCheck) Committed(context.Context, string) {
	s.order.add(s.name + ".committed")
}

// TC-1008-18: diag.health first, then the store check, then the identity
// check; the first that fails decides, and nothing after it is asked.
func TestHealthCheckAndCommit_CheckOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		healthy       bool
		storeOK       bool
		want          []string
		wantGood      int32
		wantRowReason string
	}{
		"diag.health fails":  {healthy: false, storeOK: true, want: nil, wantRowReason: "failed critical checks: nft-ruleset"},
		"store check fails":  {healthy: true, storeOK: false, want: []string{"store.pass"}, wantRowReason: "the store's sentence"},
		"both pass in order": {healthy: true, storeOK: true, want: []string{"store.pass", "identity.pass", "store.committed", "identity.committed"}, wantGood: 1},
	} {
		t.Run(name, func(t *testing.T) {
			const node, jid = "cp", "j-order"
			nc := startNATS(t)
			store := newStoreFixture(t).store
			seedInProgressRow(t, store, jid, node)
			agent := startSelfAgent(t, nc, node, tc.healthy, markBadAccepts, false)
			o := &callOrder{}
			checks := []CommitCheck{
				&spyCheck{name: "store", ok: tc.storeOK, sentence: "the store's sentence", order: o},
				&spyCheck{name: "identity", ok: true, order: o},
			}
			_, err := healthCheckAndCommit(windowCtx(t), windowCtx(t), nc, store, nil, checks, node, "sha", jid, nil)
			if got := o.all(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("calls %v, want %v", got, tc.want)
			}
			if agent.markGood.Load() != tc.wantGood {
				t.Errorf("mark-good %d, want %d", agent.markGood.Load(), tc.wantGood)
			}
			if tc.wantRowReason != "" {
				if err == nil {
					t.Fatal("committed")
				}
				if row := rowStatus(t, store, jid); row.Error != "health check failed: "+tc.wantRowReason {
					t.Errorf("row error %q, want the reason %q", row.Error, tc.wantRowReason)
				}
			}
		})
	}
}

// chainRetirer records the agent's mark-good count at the retirement, then
// retires through next.
type chainRetirer struct {
	rec  *recordingRetirer
	next CopyRetirer
}

func (c chainRetirer) RetireCopy(ctx context.Context, jobID string) error {
	_ = c.rec.RetireCopy(ctx, jobID)
	return c.next.RetireCopy(ctx, jobID)
}

// idleIdentitySource satisfies the identity copier's constructor; RetireCopy
// never calls it.
type idleIdentitySource struct{ storage.IdentitySource }

// realCopies are both real copiers over copy files that exist.
func realCopies(t *testing.T, log *slog.Logger) (storeCopy, identityCopy *storage.PreUpdateCopier, storePath, identityPath string) {
	t.Helper()
	dir := t.TempDir()
	storePath, identityPath = filepath.Join(dir, "openbao-preupdate.tar"), filepath.Join(dir, "identity-preupdate.tar")
	for _, p := range []string{storePath, identityPath} {
		if err := os.WriteFile(p, []byte("copy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	storeCopy, err = storage.NewPreUpdateCopier(storage.PreUpdateCopierDeps{Store: idleSecretStore{}, Lock: idleUpdateLock{},
		DataDir: t.TempDir(), CopyPath: storePath, Free: storage.FreeBytes, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	identityCopy, err = storage.NewIdentityPreUpdateCopier(storage.IdentityPreUpdateDeps{Source: idleIdentitySource{}, Lock: idleUpdateLock{},
		DataDir: t.TempDir(), CopyPath: identityPath, AsidePath: filepath.Join(filepath.Dir(identityPath), "identity-rolled-back.tar"),
		Free: storage.FreeBytes, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return storeCopy, identityCopy, storePath, identityPath
}

func exists(t *testing.T, p string) bool {
	t.Helper()
	_, err := os.Stat(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// TC-1008-19: both copies are retired only after the agent accepted
// mark-good, once each; a rejected or undelivered mark-good keeps both.
func TestHealthCheckAndCommit_RetiresBothCopiesAfterTheAck(t *testing.T) {
	for name, mode := range map[string]markGoodMode{"accepted": markGoodAccepts, "rejected": markGoodRejects, "not delivered": markGoodNoResponder} {
		t.Run(name, func(t *testing.T) {
			const node, jid = "cp", "j-retire-both"
			nc := startNATS(t)
			store := newStoreFixture(t).store
			seedInProgressRow(t, store, jid, node)
			agent := startSelfAgentOpts(t, nc, node, selfAgentOpts{healthy: true, markGood: mode})
			log, _ := logkittest.New()
			storeCopy, identityCopy, storePath, identityPath := realCopies(t, log)
			storeRec, idRec := &recordingRetirer{agent: agent}, &recordingRetirer{agent: agent}
			sc := newStoreCheckRetiring(t, &fakeStore{t: t, script: []storeAnswer{answerReady}}, chainRetirer{storeRec, storeCopy}, log)
			ic := newIdentityCheck(t, newFacts(), chainRetirer{idRec, identityCopy}, log)

			_, err := healthCheckAndCommit(windowCtx(t), windowCtx(t), nc, store, nil, []CommitCheck{sc, ic}, node, "sha", jid, nil)
			if mode != markGoodAccepts {
				if err == nil {
					t.Fatal("committed without an accepted mark-good")
				}
				assertNotRetired(t, storeRec)
				assertNotRetired(t, idRec)
				if !exists(t, storePath) || !exists(t, identityPath) {
					t.Error("a copy was removed without a commit")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertRetired(t, storeRec, jid)
			assertRetired(t, idRec, jid)
			if exists(t, storePath) || exists(t, identityPath) {
				t.Error("a copy remains after the commit")
			}
		})
	}
}

// TC-1008-20: an identity wait that outlasts the window commits: the store
// check still read on the window, mark-good is sent on its own bound after
// the window has ended, and the row reads committed with its note cleared.
func TestHealthCheckAndCommit_CommitsAfterAWaitLongerThanTheWindow(t *testing.T) {
	const node, jid = "cp", "j-long-wait"
	nc := startNATS(t)
	store := newStoreFixture(t).store
	seedInProgressRow(t, store, jid, node)
	window := windowCtx(t)

	var mu sync.Mutex
	var goods int
	var windowEndedAtGood bool
	good, err := nc.Subscribe(proto.UpdateMarkGoodSubject(node), func(m *nats.Msg) {
		mu.Lock()
		goods++
		windowEndedAtGood = window.Err() != nil
		mu.Unlock()
		_ = m.Respond(mustJSON(proto.UpdateMarkGoodAck{OK: true}))
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = good.Unsubscribe() }()
	health, err := nc.Subscribe(proto.NodeCmdSubject(node, "diag.health"), func(m *nats.Msg) {
		_ = m.Respond(mustJSON(proto.DiagHealthAck{OK: true}))
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = health.Unsubscribe() }()
	_ = nc.Flush()

	log, _ := logkittest.New()
	fs := &fakeStore{t: t, script: []storeAnswer{answerReady}}
	sc := newStoreCheck(t, fs, log)
	f := newFacts()
	f.states = []identitystate.State{identitystate.Starting}
	f.onRead = func(n int) {
		if n == 1 {
			// The second reading comes after the window, twice over.
			<-window.Done()
			time.Sleep(testWindow)
			f.set(func(f *idFacts) { f.states = []identitystate.State{identitystate.Ready} })
		}
	}
	ic := newIdentityCheck(t, f, nil, log)

	if _, err := healthCheckAndCommit(context.Background(), window, nc, store, nil, []CommitCheck{sc, ic}, node, "sha", jid, nil); err != nil {
		t.Fatalf("healthCheckAndCommit: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if goods != 1 || !windowEndedAtGood {
		t.Errorf("mark-good received %d time(s), window ended at it %v; want 1 and true", goods, windowEndedAtGood)
	}
	if fs.calls.Load() == 0 {
		t.Error("the store was never read")
	}
	if row := rowStatus(t, store, jid); row.Status != NodeUpdateCommitted || row.Error != "" {
		t.Errorf("row %s %q, want committed with the note cleared", row.Status, row.Error)
	}
}

// TC-1008-17: the api stopping while the identity check waits ends the
// reconcile with no verdict: no mark-good, no mark-bad, the job still
// running. A later resume with ready facts commits it.
func TestReconcileSelfUpdate_StoppingLeavesTheJobForTheNextStart(t *testing.T) {
	const self, jid = "cp", "j-stopping"
	nc := startNATS(t)
	store := newStoreFixture(t).store
	jobStore := newJobStore(t)
	runner := jobs.NewRunner(jobStore, nc)
	seedPreviousReleaseSelfJob(t, jobStore, store, jid, self)
	agent := startSelfAgent(t, nc, self, true, markBadAccepts, false)
	log, _ := logkittest.New()
	sc := newStoreCheck(t, &fakeStore{t: t, script: []storeAnswer{answerReady}}, log)

	ctx, cancel := context.WithCancel(context.Background())
	f := newFacts()
	f.states = []identitystate.State{identitystate.Starting}
	f.onRead = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	spec := UpdateSpec{NodeID: self, BundleSHA256: "sha"}
	rlog, rrec := logkittest.New()
	reconcileSelfUpdate(ctx, store, nil, runner, nc, []CommitCheck{sc, newIdentityCheck(t, f, nil, log)}, spec, jid, "boot-before", rlog)
	// F-1008-13: the undecided stop is one structured INFO record naming the
	// node and the job, through the injected logger.
	if recs := rrec.Matching(slog.LevelInfo, "not decided before the api stopped"); len(recs) != 1 {
		t.Errorf("%d undecided record(s), want 1: %s", len(recs), rrec.Text())
	} else {
		for k, want := range map[string]string{"event": "updater.self_update_undecided", "node_id": self, "job_id": jid} {
			if got, _ := logkittest.Attr(recs[0], k); got != want {
				t.Errorf("undecided record %s = %q, want %q", k, got, want)
			}
		}
	}
	if g, b := agent.markGood.Load(), agent.markBad.Load(); g != 0 || b != 0 {
		t.Fatalf("mark-good %d, mark-bad %d; want neither", g, b)
	}
	if j, _ := jobStore.GetJob(context.Background(), jid); j == nil || j.Status != jobs.StatusRunning {
		t.Fatalf("job %+v, want still running", j)
	}
	if row := rowStatus(t, store, jid); row.Status != NodeUpdateInProgress {
		t.Fatalf("row %s, want in_progress", row.Status)
	}

	sc = newStoreCheck(t, &fakeStore{t: t, script: []storeAnswer{answerReady}}, log)
	ResumeSelfUpdates(context.Background(), store, nil, jobStore, runner, nc, self, []CommitCheck{sc, newIdentityCheck(t, newFacts(), nil, log)}, slog.New(slog.DiscardHandler))
	waitJobStatus(t, jobStore, jid, jobs.StatusSucceeded)
	if row := rowStatus(t, store, jid); row.Status != NodeUpdateCommitted {
		t.Errorf("row %s, want committed", row.Status)
	}
}

// fakeChildClock is a childClock whose after advances now at once.
type fakeChildClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeChildClock) clock() childClock {
	return childClock{
		now: func() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now },
		after: func(d time.Duration) <-chan time.Time {
			c.mu.Lock()
			c.now = c.now.Add(d)
			c.mu.Unlock()
			ch := make(chan time.Time, 1)
			ch <- c.now
			return ch
		},
	}
}

// TC-1008-21: the fleet parent waits past the window's three uses and the
// identity net, so a self child that commits after 15 minutes is reported
// committed, not failed.
func TestAwaitChildTerminal_OutlastsTheIdentityWait(t *testing.T) {
	if resumeChildWait < 3*selfUpdateWindow+identityStuckStartNet {
		t.Fatalf("resumeChildWait %s, want at least %s", resumeChildWait, 3*selfUpdateWindow+identityStuckStartNet)
	}
	ctx := context.Background()
	jobStore := newJobStore(t)
	const child = "child-self"
	if err := jobStore.CreateJob(ctx, &jobs.Job{ID: child, Kind: "node.update", Spec: json.RawMessage(specJSON("cp", "sha")),
		Status: jobs.StatusRunning, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clk := &fakeChildClock{now: start}
	c := clk.clock()
	after := c.after
	c.after = func(d time.Duration) <-chan time.Time {
		ch := after(d)
		if c.now().Sub(start) >= 40*time.Minute {
			if err := jobStore.MarkJobSucceeded(ctx, child, time.Now().UTC()); err != nil {
				t.Error(err)
			}
		}
		return ch
	}
	status, err := awaitChildTerminal(ctx, jobStore, child, c)
	if err != nil || status != jobs.StatusSucceeded {
		t.Fatalf("awaitChildTerminal = (%s, %v), want succeeded", status, err)
	}
}

// TC-1008-25: a job the previous release wrote, with no copy_identity step,
// commits through the identity check, and the identity retirement finds no
// copy: outcome=absent, and no error.
func TestResumeSelfUpdates_PreviousReleaseJobCommitsThroughTheIdentityCheck(t *testing.T) {
	const self, jid = "cp", "j-previous"
	nc := startNATS(t)
	store := newStoreFixture(t).store
	jobStore := newJobStore(t)
	runner := jobs.NewRunner(jobStore, nc)
	seedPreviousReleaseSelfJob(t, jobStore, store, jid, self)
	steps, err := jobStore.ListSteps(context.Background(), jid)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if s.Name == "copy_identity" {
			t.Fatal("the previous release's job has a copy_identity step")
		}
	}
	agent := startSelfAgent(t, nc, self, true, markBadAccepts, false)
	log, rec := logkittest.New()
	identityCopy, err := storage.NewIdentityPreUpdateCopier(storage.IdentityPreUpdateDeps{Source: idleIdentitySource{}, Lock: idleUpdateLock{},
		DataDir: t.TempDir(), CopyPath: filepath.Join(t.TempDir(), "identity-preupdate.tar"),
		AsidePath: filepath.Join(t.TempDir(), "identity-rolled-back.tar"), Free: storage.FreeBytes, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ic := newIdentityCheck(t, newFacts(), identityCopy, log)

	ResumeSelfUpdates(context.Background(), store, nil, jobStore, runner, nc, self, []CommitCheck{ic}, slog.New(slog.DiscardHandler))
	waitJobStatus(t, jobStore, jid, jobs.StatusSucceeded)
	if agent.markGood.Load() != 1 {
		t.Errorf("mark-good %d, want 1", agent.markGood.Load())
	}
	if row := rowStatus(t, store, jid); row.Status != NodeUpdateCommitted {
		t.Errorf("row %s, want committed", row.Status)
	}
	var absent int
	for _, r := range rec.AtLevel(slog.LevelInfo) {
		e, _ := logkittest.Attr(r, "event")
		o, _ := logkittest.Attr(r, "outcome")
		j, _ := logkittest.Attr(r, "job_id")
		if e == "identity.preupdate_copy" && o == "absent" && j == jid {
			absent++
		}
	}
	if absent != 1 {
		t.Errorf("%d identity retirement record(s) with outcome=absent, want 1: %s", absent, rec.Text())
	}
	if n := len(rec.AtLevel(slog.LevelError)); n != 0 {
		t.Errorf("%d ERROR record(s): %s", n, rec.Text())
	}
}
