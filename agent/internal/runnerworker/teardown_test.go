package runnerworker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The unit half of geekdojo/geekdojo-brain#1220: remove, list, the exit
// watch and the owned record, on the fakes.

// refusalLine is jobgate's line followed by the runner's two lines after it.
var refusalLine = proto.FormatJobRefusal(proto.JobEventRefused, "issue_comment") + "\nKilled\nExiting runner...\n"

// ownedWorker puts generation gen's started worker on the node, owned, in
// state st.
func (h *harness) ownedWorker(gen uint64, st docker.WorkerState) proto.RunnerWorkerAdmitCmd {
	cmd := h.persistWorker(gen)
	h.store.rec.Started = true
	h.store.rec.Owned = []OwnedAttempt{{Scope: cmd.Scope, CorrelationID: cmd.CorrelationID, ContainerID: tWorker, Started: true}}
	h.setState(cmd, st)
	return cmd
}

// setState makes Inspect of the worker report st.
func (h *harness) setState(cmd proto.RunnerWorkerAdmitCmd, st docker.WorkerState) {
	spec := buildSpec(tNode, cmd, testBudget(), testAtt())
	h.rt.mu.Lock()
	defer h.rt.mu.Unlock()
	h.rt.inspect = func(id string) (docker.ObservedWorker, error) {
		if id != tWorker {
			return docker.ObservedWorker{}, errors.New("Error: No such container: " + id)
		}
		o := goodObserved(spec, id)
		o.State = st
		return o, nil
	}
}

var exited2 = docker.WorkerState{Status: "exited", ExitCode: 2}

// inOrder fails unless steps appear in calls in this order.
func inOrder(t *testing.T, calls, steps []string) {
	t.Helper()
	last := -1
	for _, step := range steps {
		i := slices.IndexFunc(calls[last+1:], func(c string) bool { return c == step || strings.HasPrefix(c, step+"(") })
		if i < 0 {
			t.Fatalf("step %s missing after position %d: %v", step, last, calls)
		}
		last += i + 1
	}
}

func wantRemove(t *testing.T, ack proto.RunnerWorkerRemoveAck, code proto.RunnerWorkerRefusal) {
	t.Helper()
	if code == "" {
		if !ack.OK {
			t.Fatalf("ack %+v, want OK", ack)
		}
		return
	}
	if ack.OK || ack.Refusal != code {
		t.Fatalf("ack %+v, want %s", ack, code)
	}
}

// TC-1220-01, TC-1220-23: the facts before the removal, in order, and the
// removed record's fields.
func TestRemoveSuccess(t *testing.T) {
	h := newHarness(t)
	cmd := h.ownedWorker(5, docker.WorkerState{Status: "exited", ExitCode: 137})
	h.rt.logs = "starting\n" + refusalLine
	ack := h.svc.Remove(ctx, testRemove(5, false))
	wantRemove(t, ack, "")
	inOrder(t, h.log.snapshot(), []string{"Inspect(" + tWorker + ")", fmt.Sprintf("Logs(%s, 64)", tWorker), "Save(5)",
		"Remove(" + tWorker + ")", "Release", "Containers", "Save(5)"})
	want := proto.RunnerWorkerExit{ExitCode: 137, RefusalReason: proto.JobEventRefused, RefusalEvent: "issue_comment"}
	if ack.Exit == nil || *ack.Exit != want || ack.CorrelationID != "corr-r" {
		t.Fatalf("ack %+v, exit %+v", ack, ack.Exit)
	}
	if len(h.store.get().Owned) != 0 {
		t.Errorf("the entry was kept: %+v", h.store.get().Owned)
	}
	recs := h.records("runnerworker.removed")
	if len(recs) != 1 || recs[0].level != slog.LevelInfo {
		t.Fatalf("records %v", recs)
	}
	for k, v := range map[string]any{"node_id": tNode, "pool_id": tPool, "generation": uint64(5), "attempt_id": tAttempt,
		"correlation_id": "corr-r", "container_id": tWorker, "exit_code": int64(137), "oom_killed": false, "refusal_reason": "event_refused"} {
		if got := recs[0].attrs[k]; fmt.Sprint(got) != fmt.Sprint(v) {
			t.Errorf("%s = %v, want %v", k, got, v)
		}
	}
	_ = cmd
}

// TC-1220-02: facts, not a classification.
func TestExitFacts(t *testing.T) {
	for _, c := range []struct {
		name string
		st   docker.WorkerState
		logs string
		want proto.RunnerWorkerExit
	}{
		{"137 with no line", docker.WorkerState{Status: "exited", ExitCode: 137}, "Killed\n", proto.RunnerWorkerExit{ExitCode: 137}},
		{"exit 2", exited2, "boom\n", proto.RunnerWorkerExit{ExitCode: 2}},
		{"137 OOM", docker.WorkerState{Status: "exited", ExitCode: 137, OOMKilled: true}, "", proto.RunnerWorkerExit{ExitCode: 137, OOMKilled: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.ownedWorker(5, c.st)
			h.rt.logs = c.logs
			ack := h.svc.Remove(ctx, testRemove(5, false))
			if !ack.OK || ack.Exit == nil || *ack.Exit != c.want {
				t.Errorf("removed: %+v %+v", ack, ack.Exit)
			}
			// The same facts from the exit watch.
			h = newHarness(t)
			cmd := h.ownedWorker(5, docker.WorkerState{Status: "running", Running: true})
			h.rt.logs = c.logs
			h.rt.waitGate = make(chan struct{})
			h.rt.waitCode = c.st.ExitCode
			h.pub.sent = make(chan struct{}, 1)
			h.svc.Run(ctx)
			waitUntil(t, "Run never started the exit watch's docker wait", func() bool { return h.rt.waitCount() > 0 })
			h.setState(cmd, c.st)
			close(h.rt.waitGate)
			waitSent(t, h.pub.sent, "the exit watch never published the worker's exit")
			var ev proto.RunnerWorkerExited
			if err := json.Unmarshal(h.pub.data[len(h.pub.data)-1], &ev); err != nil || ev.Exit != c.want {
				t.Errorf("event %+v, %v", ev, err)
			}
		})
	}
}

// TC-1220-03: a repeat is OK and touches nothing.
func TestRemoveAlreadyRemoved(t *testing.T) {
	h := newHarness(t)
	h.rt.lists = [][]docker.WorkerContainer{{appContainer("other-app")}}
	ack := h.svc.Remove(ctx, testRemove(5, false))
	wantRemove(t, ack, "")
	for _, m := range []string{"Remove", "Release", "Save"} {
		if h.log.has(m) {
			t.Errorf("%s was called: %v", m, h.log.snapshot())
		}
	}
	if len(h.records("runnerworker.already_removed")) != 1 {
		t.Error("no already_removed record")
	}
}

// TC-1220-04: a look-alike is never removed, and quarantines.
func TestRemoveLookAlike(t *testing.T) {
	h := newHarness(t)
	cmd := h.ownedWorker(5, exited2)
	look := docker.WorkerContainer{ID: "look", Name: "impostor", Labels: workerLabels(tNode, cmd.Scope)}
	h.rt.lists[0] = append(h.rt.lists[0], look)
	ack := h.svc.Remove(ctx, testRemove(5, false))
	wantRemove(t, ack, proto.RunnerWorkerCleanupUnresolved)
	if !slices.Equal(h.rt.removed, []string{tWorker}) {
		t.Errorf("Remove got %v", h.rt.removed)
	}
	if o := h.store.get().Owned; len(o) != 1 || !o[0].Quarantined {
		t.Errorf("record %+v", o)
	}
}

// TC-1220-05: unknown ownership touches nothing.
func TestRemoveUnknownOwnership(t *testing.T) {
	h := newHarness(t)
	h.rt.lists = [][]docker.WorkerContainer{{{ID: "stray", Name: workerName(testCmd(5).Scope), Labels: workerLabels(tNode, testCmd(5).Scope)}}}
	ack := h.svc.Remove(ctx, testRemove(5, false))
	wantRemove(t, ack, proto.RunnerWorkerCleanupUnresolved)
	for _, m := range []string{"Remove", "Release", "Save", "Inspect"} {
		if h.log.has(m) {
			t.Errorf("%s was called: %v", m, h.log.snapshot())
		}
	}
	recs := h.records("runnerworker.refused")
	if len(recs) != 1 || recs[0].level != slog.LevelWarn || !slices.Equal(recs[0].attrs["conflicts"].([]string), []string{"stray"}) {
		t.Fatalf("records %v", recs)
	}
}

// TC-1220-06, TC-1220-23: five failures quarantine, with the remedy and no
// Docker text in the ack.
func TestRemoveFailuresQuarantine(t *testing.T) {
	const fault = "DOCKER-FAULT-TEXT"
	for _, c := range []struct {
		name   string
		break_ func(h *harness, cmd proto.RunnerWorkerAdmitCmd)
		saved  bool
	}{
		{"Remove errors", func(h *harness, _ proto.RunnerWorkerAdmitCmd) { h.rt.removeErr = errors.New(fault) }, true},
		{"Release returns residue", func(h *harness, _ proto.RunnerWorkerAdmitCmd) { h.net.releaseErr = errors.New(fault) }, true},
		{"the recheck errors", func(h *harness, _ proto.RunnerWorkerAdmitCmd) {
			h.rt.inspect = wrapInspect(h.rt.inspect, func() { h.rt.listErr = errors.New(fault) })
		}, true},
		{"the recheck finds a scope container", func(h *harness, cmd proto.RunnerWorkerAdmitCmd) {
			h.rt.lists = append(h.rt.lists, []docker.WorkerContainer{{ID: "proxy", Name: "rrp-proxy", Labels: proto.RunnerWorkerScopeLabels(tNode, cmd.Scope)}})
		}, true},
		{"the final save errors", func(h *harness, _ proto.RunnerWorkerAdmitCmd) { h.store.failAfter = 1 }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			cmd := h.ownedWorker(5, exited2)
			c.break_(h, cmd)
			ack := h.svc.Remove(ctx, testRemove(5, false))
			wantRemove(t, ack, proto.RunnerWorkerCleanupUnresolved)
			b, _ := json.Marshal(ack)
			if ack.Message != proto.RunnerWorkerCleanupUnresolvedMessage || ack.CorrelationID != "corr-r" || strings.Contains(string(b), fault) ||
				strings.Contains(string(b), tWorker) || strings.Contains(string(b), "Killed") {
				t.Errorf("ack %s", b)
			}
			if o := h.store.get().Owned; c.saved && (len(o) != 1 || !o[0].Quarantined) {
				t.Errorf("record %+v", o)
			}
			recs := h.records("runnerworker.cleanup_unresolved")
			if len(recs) != 1 || recs[0].level != slog.LevelError || recs[0].attrs["correlation_id"] != ack.CorrelationID ||
				recs[0].attrs["detail"] == "" {
				t.Fatalf("records %v", recs)
			}
		})
	}
}

// wrapInspect calls then after each Inspect.
func wrapInspect(f func(string) (docker.ObservedWorker, error), then func()) func(string) (docker.ObservedWorker, error) {
	return func(id string) (docker.ObservedWorker, error) {
		o, err := f(id)
		then()
		return o, err
	}
}

// TC-1220-07: a dependency down before removal answers its code, never OK;
// a failed Logs goes on with partial facts.
func TestRemoveDependencyDown(t *testing.T) {
	h := newHarness(t)
	h.store.loadErr = errors.New("disk")
	wantRemove(t, h.svc.Remove(ctx, testRemove(5, false)), proto.RunnerWorkerGenerationRecordUnreadable)
	h = newHarness(t)
	h.ownedWorker(5, exited2)
	h.rt.listErr = errors.New("daemon")
	wantRemove(t, h.svc.Remove(ctx, testRemove(5, false)), proto.RunnerWorkerRuntimeError)
	if h.log.has("Remove") || h.log.has("Release") {
		t.Errorf("removed with the daemon down: %v", h.log.snapshot())
	}
	h = newHarness(t)
	h.ownedWorker(5, exited2)
	h.rt.logsErr = errors.New("logs")
	ack := h.svc.Remove(ctx, testRemove(5, false))
	if !ack.OK || ack.Exit == nil || ack.Exit.ExitCode != 2 || ack.Exit.RefusalReason != "" {
		t.Fatalf("ack %+v %+v", ack, ack.Exit)
	}
	if recs := h.records("runnerworker.logs_failed"); len(recs) != 1 || recs[0].level != slog.LevelWarn {
		t.Errorf("records %v", recs)
	}
}

// TC-1220-08: an entry with no container.
func TestRemoveNoContainer(t *testing.T) {
	saved := &proto.RunnerWorkerExit{ExitCode: 1}
	for name, o := range map[string]OwnedAttempt{
		"saved before Create":      {Scope: testCmd(5).Scope, CorrelationID: "corr-1"},
		"facts saved, worker gone": {Scope: testCmd(5).Scope, CorrelationID: "corr-1", ContainerID: tWorker, Started: true, Exit: saved},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.store.rec = Reservation{PoolID: tPool, Generation: 5, AttemptID: tAttempt, Owned: []OwnedAttempt{o}}
			ack := h.svc.Remove(ctx, testRemove(5, false))
			wantRemove(t, ack, "")
			if h.log.has("Inspect") || h.log.has("Remove") || !h.log.has("Release") || h.log.count("Containers") != 2 {
				t.Errorf("calls %v", h.log.snapshot())
			}
			if (o.Exit == nil) != (ack.Exit == nil) || (o.Exit != nil && *ack.Exit != *o.Exit) {
				t.Errorf("exit %+v, want %+v", ack.Exit, o.Exit)
			}
			if len(h.store.get().Owned) != 0 {
				t.Error("the entry was kept")
			}
		})
	}
}

// TC-1220-09: the entry is saved before Prepare, and a failed save
// prepares nothing.
func TestAdmitRecordsOwnershipFirst(t *testing.T) {
	h := newHarness(t)
	if ack := h.svc.Admit(ctx, testCmd(1)); !ack.OK {
		t.Fatalf("ack %+v", ack)
	}
	calls := h.log.snapshot()
	if p := h.log.index("Prepare"); p < 1 || calls[p-1] != "Save(1)" {
		t.Errorf("calls %v", calls)
	}
	if o := h.store.get().Owned; len(o) != 1 || o[0].Scope != testCmd(1).Scope || o[0].CorrelationID != "corr-1" {
		t.Errorf("owned %+v", o)
	}
	h = newHarness(t)
	h.store.failAfter = 1 // the fence saves, the entry does not
	wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerRuntimeError)
	if h.log.has("Prepare") || h.log.has("Create") {
		t.Errorf("calls %v", h.log.snapshot())
	}
}

// TC-1220-10: a clean rollback drops the entry; a failed one quarantines.
func TestAdmitRollbackOwnership(t *testing.T) {
	for _, c := range []struct {
		name   string
		break_ func(h *harness)
	}{
		{"create", func(h *harness) { h.rt.createErr = errors.New("x") }},
		{"inspect", func(h *harness) {
			h.rt.inspect = func(string) (docker.ObservedWorker, error) { return docker.ObservedWorker{}, errors.New("x") }
		}},
		{"verify", func(h *harness) { h.rt.mutate = func(o *docker.ObservedWorker) { o.Privileged = true } }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			c.break_(h)
			if h.svc.Admit(ctx, testCmd(1)).OK {
				t.Fatal("admitted")
			}
			if o := h.store.get().Owned; len(o) != 0 {
				t.Errorf("clean rollback kept %+v", o)
			}
			for name, fail := range map[string]func(*harness){
				"remove fails":  func(h *harness) { h.rt.removeErr = errors.New("rm") },
				"release fails": func(h *harness) { h.net.releaseErr = errors.New("rel") },
			} {
				h := newHarness(t)
				c.break_(h)
				fail(h)
				if h.svc.Admit(ctx, testCmd(1)).OK {
					t.Fatal("admitted")
				}
				if o := h.store.get().Owned; len(o) != 1 || !o[0].Quarantined {
					t.Errorf("%s: owned %+v", name, o)
				}
			}
		})
	}
}

// TC-1220-11: the slot stays out of service until removal is verified, and
// a quarantine clears.
func TestSlotOutOfServiceUntilRemoved(t *testing.T) {
	for _, quarantined := range []bool{false, true} {
		h := newHarness(t)
		h.store.rec = Reservation{PoolID: tPool, Generation: 5, AttemptID: tAttempt,
			Owned: []OwnedAttempt{{Scope: testCmd(5).Scope, CorrelationID: "corr-1", Quarantined: quarantined}}}
		other := testCmd(6)
		other.Scope.AttemptID = tOther
		ack := h.svc.Admit(ctx, other)
		wantRefusal(t, ack, proto.RunnerWorkerCleanupUnresolved)
		// F-1220-23: admission says an earlier worker is not removed yet,
		// not the removal failure's remedy.
		if ack.Message != earlierOwned {
			t.Errorf("message %q", ack.Message)
		}
		if h.log.has("Prepare") || h.log.has("Create") {
			t.Errorf("calls %v", h.log.snapshot())
		}
	}
	h := newHarness(t)
	h.ownedWorker(5, exited2)
	h.rt.removeErr = errors.New("busy")
	wantRemove(t, h.svc.Remove(ctx, testRemove(5, false)), proto.RunnerWorkerCleanupUnresolved)
	b := testCmd(6)
	b.Scope.AttemptID = tOther
	wantRefusal(t, h.svc.Admit(ctx, b), proto.RunnerWorkerCleanupUnresolved)
	h.rt.removeErr = nil
	if ack := h.svc.Remove(ctx, testRemove(5, false)); !ack.OK || len(h.store.get().Owned) != 0 {
		t.Fatalf("the second remove %+v, owned %+v", ack, h.store.get().Owned)
	}
	h.rt.inspect = nil
	b7 := testCmd(7)
	b7.Scope.AttemptID = tOther
	if ack := h.svc.Admit(ctx, b7); !ack.OK || h.log.count("Create") != 1 {
		t.Fatalf("admission after the clearing %+v", ack)
	}
}

// TC-1220-12: the fence advance keeps ownership.
func TestFenceAdvanceKeepsOwnership(t *testing.T) {
	h := newHarness(t)
	h.ownedWorker(5, exited2)
	six := testCmd(6)
	six.Scope.AttemptID = tOther
	wantRefusal(t, h.svc.Admit(ctx, six), proto.RunnerWorkerCleanupUnresolved)
	rec := h.store.get()
	if rec.Generation != 6 || len(rec.Owned) != 1 || rec.Owned[0].Scope != testCmd(5).Scope {
		b, _ := json.Marshal(rec)
		t.Fatalf("record %s", b)
	}
	wantRemove(t, h.svc.Remove(ctx, testRemove(5, false)), "")
	if !slices.Contains(h.rt.removed, tWorker) {
		t.Errorf("generation 5's worker was not removed: %v", h.log.snapshot())
	}
}

// TC-1220-13: old commands after a removal meet the existing fence.
func TestReplayAfterRemoval(t *testing.T) {
	h := newHarness(t)
	h.ownedWorker(5, exited2)
	wantRemove(t, h.svc.Remove(ctx, testRemove(5, false)), "")
	wantRefusal(t, h.svc.Admit(ctx, testCmd(5)), proto.RunnerWorkerStaleGeneration)
	wantStartRefusal(t, h.svc.Start(ctx, testStart(5)), proto.RunnerWorkerAlreadyStarted)
	wantRefusal(t, h.svc.Admit(ctx, testCmd(4)), proto.RunnerWorkerStaleGeneration)
	if h.log.has("Create") || len(h.rt.started) != 0 {
		t.Errorf("created or started: %v", h.log.snapshot())
	}
}

// TC-1220-14: Run reconciles once at agent start.
func TestRunReconciles(t *testing.T) {
	h := newHarness(t)
	scopes := []proto.RunnerWorkerScope{testCmd(5).Scope, testCmd(6).Scope, testCmd(7).Scope}
	var cs []docker.WorkerContainer
	ids := []string{"running-5", "exited-6"}
	for i, id := range ids {
		cs = append(cs, docker.WorkerContainer{ID: id, Name: workerName(scopes[i]), Labels: workerLabels(tNode, scopes[i])})
	}
	h.rt.lists = [][]docker.WorkerContainer{cs}
	for i, s := range scopes {
		id := "gone-7"
		if i < len(ids) {
			id = ids[i]
		}
		h.store.rec.Owned = append(h.store.rec.Owned, OwnedAttempt{Scope: s, CorrelationID: fmt.Sprint("c", i), ContainerID: id, Started: true})
	}
	h.rt.inspect = func(id string) (docker.ObservedWorker, error) {
		if id == "running-5" {
			return docker.ObservedWorker{ID: id, State: docker.WorkerState{Status: "running", Running: true}}, nil
		}
		return docker.ObservedWorker{ID: id, State: docker.WorkerState{Status: "exited", ExitCode: 3}}, nil
	}
	h.rt.waitGate = make(chan struct{}) // the running worker keeps running
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	h.svc.Run(runCtx)
	// F-1220-22: the reconcile's Docker calls are bounded, though Run's
	// context is not.
	if u := h.rt.takeUnbounded(); len(u) != 0 {
		t.Errorf("unbounded Docker calls in the reconcile: %v", u)
	}
	rec := h.store.get()
	if rec.Owned[1].Exit == nil || rec.Owned[1].Exit.ExitCode != 3 || rec.Owned[0].Exit != nil || rec.Owned[2].Exit != nil {
		t.Errorf("record %+v", rec.Owned)
	}
	if h.pub.count() != 1 || h.pub.subj[0] != proto.RunnerWorkerExitedSubject(tNode) {
		t.Errorf("published %v", h.pub.subj)
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.rt.waitCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := h.rt.waits; !slices.Equal(got, []string{"running-5"}) {
		t.Errorf("waits %v", got)
	}
	h.svc.Run(runCtx)
	if h.pub.count() != 1 || h.rt.waitCount() != 1 {
		t.Errorf("a second Run published %d, waited %d", h.pub.count(), h.rt.waitCount())
	}
}

// TC-1220-15 (F-1220-18): admission and Start on an on-disk store; the
// entry carries Create's id, and a live exit is reported.
func TestLiveExitOnDisk(t *testing.T) {
	for _, c := range []struct {
		name    string
		code    int
		waitErr error
		publish bool
	}{
		{"exit 2", 2, nil, true},
		{"no such container", 0, fmt.Errorf("docker wait: %w", docker.ErrNoSuchContainer), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			store := NewFileGenerationStore(t.TempDir())
			h.svc.o.Store = store
			h.rt.waitGate = make(chan struct{})
			h.rt.waitCode, h.rt.waitErr = c.code, c.waitErr
			h.pub.sent = make(chan struct{}, 1)
			h.svc.Run(ctx)
			if ack := h.svc.Admit(ctx, testCmd(5)); !ack.OK {
				t.Fatalf("admit %+v", ack)
			}
			if ack := h.svc.Start(ctx, testStart(5)); !ack.OK {
				t.Fatalf("start %+v", ack)
			}
			rec, err := store.Load()
			if err != nil || len(rec.Owned) != 1 || rec.Owned[0].ContainerID != tWorker || !rec.Owned[0].Started {
				b, _ := json.Marshal(rec)
				t.Fatalf("on disk %s, %v", b, err)
			}
			h.rt.mu.Lock()
			h.rt.inspect = func(id string) (docker.ObservedWorker, error) {
				return docker.ObservedWorker{ID: id, State: docker.WorkerState{Status: "exited", ExitCode: c.code}}, nil
			}
			h.rt.unbounded = nil // admission's and Start's calls run on the test's context
			h.rt.mu.Unlock()
			saves := h.log.count("Save")
			close(h.rt.waitGate)
			if !c.publish {
				deadline := time.Now().Add(5 * time.Second)
				for {
					h.svc.mu.Lock()
					w := len(h.svc.watching)
					h.svc.mu.Unlock()
					if w == 0 || time.Now().After(deadline) {
						break
					}
					time.Sleep(time.Millisecond)
				}
				if rec, _ := store.Load(); h.pub.count() != 0 || rec.Owned[0].Exit != nil || h.log.count("Save") != saves {
					t.Errorf("published %d, record %+v", h.pub.count(), rec.Owned)
				}
				return
			}
			waitSent(t, h.pub.sent, "the exit watch never published the worker's exit")
			// F-1220-22: the Docker calls after docker wait are bounded,
			// though the watch's context is not.
			if u := h.rt.takeUnbounded(); len(u) != 0 {
				t.Errorf("unbounded Docker calls after the wait: %v", u)
			}
			rec, _ = store.Load()
			if rec.Owned[0].Exit == nil || rec.Owned[0].Exit.ExitCode != 2 {
				t.Errorf("facts %+v", rec.Owned[0])
			}
			var ev proto.RunnerWorkerExited
			if err := json.Unmarshal(h.pub.data[0], &ev); err != nil || h.pub.subj[0] != proto.RunnerWorkerExitedSubject(tNode) ||
				ev != (proto.RunnerWorkerExited{Version: 1, NodeID: tNode, Scope: testCmd(5).Scope, CorrelationID: "corr-1", Exit: proto.RunnerWorkerExit{ExitCode: 2}}) {
				t.Errorf("event %s %+v, %v", h.pub.subj[0], ev, err)
			}
		})
	}
}

// TC-1220-16: a lost publish is recoverable through list.
func TestLostPublish(t *testing.T) {
	h := newHarness(t)
	h.ownedWorker(5, exited2)
	h.pub.err = errors.New("no bus connection")
	h.svc.Run(ctx)
	if recs := h.records("runnerworker.exit_unpublished"); len(recs) != 1 || recs[0].level != slog.LevelWarn {
		t.Fatalf("records %v", recs)
	}
	ack := h.svc.List(ctx, testList())
	if !ack.OK || len(ack.Owned) != 1 || ack.Owned[0].State != proto.RunnerWorkerOwnedExited || ack.Owned[0].Exit == nil || ack.Owned[0].Exit.ExitCode != 2 {
		t.Errorf("list %+v", ack)
	}
}

// TC-1220-17: no deadlock between Start and a finishing watch; a watch
// before Run is not started.
func TestWatchNeverBlocks(t *testing.T) {
	h := newHarness(t)
	h.persistWorker(5)
	h.svc.mu.Lock()
	h.svc.watch(testCmd(5).Scope, "corr-1", "early")
	h.svc.mu.Unlock()
	if h.rt.waitCount() != 0 || len(h.records("runnerworker.unwatched")) != 1 {
		t.Fatalf("a watch before Run: waits %d", h.rt.waitCount())
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	h.svc.Run(runCtx)
	// A watch whose Wait has returned, waiting on mu, while Start runs.
	h.store.rec.Owned = []OwnedAttempt{{Scope: testCmd(4).Scope, CorrelationID: "c4", ContainerID: "old", Started: true}}
	h.svc.mu.Lock()
	h.svc.watch(testCmd(4).Scope, "c4", "old")
	waited := within(func() bool { return h.rt.waitCount() > 0 })
	h.svc.mu.Unlock()
	if !waited {
		t.Fatalf("after %v: the watch of c4 never called docker wait", waitBound)
	}
	if ack := h.svc.Start(runCtx, testStart(5)); !ack.OK {
		t.Fatalf("start %+v", ack)
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.rt.waitCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if runCtx.Err() != nil || !slices.Contains(h.rt.waits, tWorker) {
		t.Fatalf("waits %v", h.rt.waits)
	}
}

// TC-1220-18: a docker wait error re-inspects.
func TestWaitError(t *testing.T) {
	for _, c := range []struct {
		name    string
		st      docker.WorkerState
		publish bool
	}{
		{"exited", docker.WorkerState{Status: "exited", ExitCode: 1}, true},
		{"still running", docker.WorkerState{Status: "running", Running: true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			cmd := h.ownedWorker(5, c.st)
			h.rt.waitErr = errors.New("docker wait: exit status 125")
			h.svc.Run(context.Background()) // a running worker is watched here; an exited one recorded
			if c.publish {
				// Run recorded it; drop the facts and watch again.
				h.store.rec.Owned[0].Exit = nil
				h.pub = &fakePublisher{}
				h.svc.o.Publisher = h.pub
			}
			h.pub.sent = make(chan struct{}, 1)
			h.svc.mu.Lock()
			h.svc.watch(cmd.Scope, "corr-1", tWorker)
			h.svc.mu.Unlock()
			if c.publish {
				waitSent(t, h.pub.sent, "the re-inspect after the docker wait error never published the exit")
				if h.store.get().Owned[0].Exit == nil {
					t.Error("no facts saved")
				}
				return
			}
			deadline := time.Now().Add(5 * time.Second)
			for len(h.records("runnerworker.wait_failed")) == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			recs := h.records("runnerworker.wait_failed")
			if len(recs) == 0 || recs[0].level != slog.LevelWarn || recs[0].attrs["node_id"] != tNode ||
				recs[0].attrs["attempt_id"] != tAttempt || recs[0].attrs["correlation_id"] != "corr-1" || h.pub.count() != 0 {
				t.Fatalf("records %v", recs)
			}
			if ack := h.svc.List(ctx, testList()); !ack.OK || ack.Owned[0].State != proto.RunnerWorkerOwnedRunning {
				t.Errorf("list %+v", ack)
			}
		})
	}
}

// TC-1220-19: list reports every state and mutates nothing.
func TestListStates(t *testing.T) {
	h := newHarness(t)
	mk := func(gen uint64) proto.RunnerWorkerScope { return testCmd(gen).Scope }
	states := map[string]docker.WorkerState{
		"c-created": {Status: "created"}, "c-running": {Status: "running", Running: true}, "c-exited": {Status: "exited", ExitCode: 2},
		"c-quarantined": {Status: "exited", ExitCode: 1},
	}
	var cs []docker.WorkerContainer
	for gen, id := range map[uint64]string{1: "c-created", 2: "c-running", 3: "c-exited", 5: "c-quarantined"} {
		cs = append(cs, docker.WorkerContainer{ID: id, Name: workerName(mk(gen)), Labels: workerLabels(tNode, mk(gen))})
	}
	h.rt.lists = [][]docker.WorkerContainer{cs}
	h.rt.inspect = func(id string) (docker.ObservedWorker, error) {
		return docker.ObservedWorker{ID: id, State: states[id]}, nil
	}
	facts := &proto.RunnerWorkerExit{ExitCode: 2}
	h.store.rec.Owned = []OwnedAttempt{
		{Scope: mk(1), CorrelationID: "a"},
		{Scope: mk(2), CorrelationID: "b", Started: true},
		{Scope: mk(3), CorrelationID: "c", Started: true, Exit: facts},
		{Scope: mk(4), CorrelationID: "d", Started: true},
		{Scope: mk(5), CorrelationID: "e", Started: true, Quarantined: true},
	}
	ack := h.svc.List(ctx, testList())
	want := []proto.RunnerWorkerOwned{
		{Scope: mk(1), CorrelationID: "a", State: proto.RunnerWorkerOwnedCreated},
		{Scope: mk(2), CorrelationID: "b", Started: true, State: proto.RunnerWorkerOwnedRunning},
		{Scope: mk(3), CorrelationID: "c", Started: true, State: proto.RunnerWorkerOwnedExited, Exit: facts},
		{Scope: mk(4), CorrelationID: "d", Started: true, State: proto.RunnerWorkerOwnedAbsent},
		{Scope: mk(5), CorrelationID: "e", Started: true, State: proto.RunnerWorkerOwnedQuarantined},
	}
	if !ack.OK || fmt.Sprint(ack.Owned) != fmt.Sprint(want) {
		t.Fatalf("list\n got %+v\nwant %+v", ack.Owned, want)
	}
	for _, m := range []string{"Save", "Remove", "Release"} {
		if h.log.has(m) {
			t.Errorf("list called %s", m)
		}
	}
	h.store.loadErr = errors.New("x")
	if a := h.svc.List(ctx, testList()); a.Refusal != proto.RunnerWorkerGenerationRecordUnreadable {
		t.Errorf("unreadable record: %+v", a)
	}
}

// TC-1220-20: the two verbs' handlers reuse decode, and the Service checks
// the node.
func TestTeardownHandlers(t *testing.T) {
	v := &recordingVerbs{}
	for name, c := range map[string]struct {
		extra map[string]any
		want  proto.RunnerWorkerRefusal
	}{
		"malformed":   {map[string]any{"privileged": true}, proto.RunnerWorkerMalformed},
		"version 2":   {map[string]any{"version": 2}, proto.RunnerWorkerUnsupportedVersion},
		"no version":  {map[string]any{"version": deleteKey}, proto.RunnerWorkerUnsupportedVersion},
		"bad version": {map[string]any{"version": "1"}, proto.RunnerWorkerMalformed},
	} {
		r := handleRemove(ctx, tNode, v, discardLog(), removeBody(t, c.extra))
		l := handleList(ctx, tNode, v, discardLog(), listBody(t, c.extra))
		if r.Refusal != c.want || l.Refusal != c.want {
			t.Errorf("%s: %+v %+v", name, r, l)
		}
		if c.want == proto.RunnerWorkerUnsupportedVersion && (!slices.Equal(r.SupportedVersions, []int{1}) || !slices.Equal(l.SupportedVersions, []int{1})) {
			t.Errorf("%s: supported %v %v", name, r.SupportedVersions, l.SupportedVersions)
		}
	}
	if len(v.removes)+len(v.lists) != 0 {
		t.Fatal("the service was called")
	}
	h := newHarness(t)
	r := handleRemove(ctx, tNode, h.svc, discardLog(), removeBody(t, map[string]any{"nodeId": "n2"}))
	l := handleList(ctx, tNode, h.svc, discardLog(), listBody(t, map[string]any{"nodeId": "n2"}))
	if r.Refusal != proto.RunnerWorkerWrongNode || l.Refusal != proto.RunnerWorkerWrongNode {
		t.Errorf("wrong node: %+v %+v", r, l)
	}
	if a := h.svc.Remove(ctx, proto.RunnerWorkerRemoveCmd{Version: 1, CorrelationID: "c", NodeID: tNode}); a.Refusal != proto.RunnerWorkerMalformed {
		t.Errorf("a remove with no scope: %+v", a)
	}
}

// TC-1220-42: a late exit never undoes a remove.
func TestLateExitAfterRemove(t *testing.T) {
	h := newHarness(t)
	cmd := h.ownedWorker(5, docker.WorkerState{Status: "running", Running: true})
	h.rt.waitGate = make(chan struct{})
	h.rt.waitCode = 137
	h.svc.Run(ctx)
	waitUntil(t, "Run never started the exit watch's docker wait", func() bool { return h.rt.waitCount() > 0 })
	wantRemove(t, h.svc.Remove(ctx, testRemove(5, true)), "")
	saves := h.log.count("Save")
	close(h.rt.waitGate)
	deadline := time.Now().Add(5 * time.Second)
	for len(h.records("runnerworker.exit_after_remove")) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if recs := h.records("runnerworker.exit_after_remove"); len(recs) != 1 || recs[0].level != slog.LevelDebug {
		t.Fatalf("records %v", recs)
	}
	if h.log.count("Save") != saves || len(h.store.get().Owned) != 0 || h.pub.count() != 0 {
		t.Errorf("a late exit saved or published: owned %+v, published %d", h.store.get().Owned, h.pub.count())
	}
	next := testCmd(6)
	next.Scope.AttemptID = tOther
	h.rt.mu.Lock()
	h.rt.inspect = nil
	h.rt.mu.Unlock()
	if ack := h.svc.Admit(ctx, next); ack.Refusal == proto.RunnerWorkerCleanupUnresolved {
		t.Errorf("the next admission %+v", ack)
	}
	_ = cmd
}

// TC-1220-43: a running worker is preserved unless the api asks.
func TestRemoveRunning(t *testing.T) {
	h := newHarness(t)
	h.ownedWorker(5, docker.WorkerState{Status: "running", Running: true})
	wantRemove(t, h.svc.Remove(ctx, testRemove(5, false)), proto.RunnerWorkerRunning)
	for _, m := range []string{"Logs", "Remove", "Release", "Save"} {
		if h.log.has(m) {
			t.Errorf("%s was called", m)
		}
	}
	if recs := h.records("runnerworker.refused"); len(recs) != 1 || recs[0].level != slog.LevelWarn {
		t.Errorf("records %v", recs)
	}
	ack := h.svc.Remove(ctx, testRemove(5, true))
	wantRemove(t, ack, "")
	inOrder(t, h.log.snapshot(), []string{"Logs", "Save", "Remove(" + tWorker + ")", "Release", "Containers", "Save"})
	if ack.Exit == nil {
		t.Error("no facts")
	}
}
