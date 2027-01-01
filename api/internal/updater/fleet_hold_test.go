package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

func newFleetRunner(t *testing.T) (fleetRunner, *poolHolds) {
	h := newPoolHolds(t)
	return fleetRunner{t: t, holds: h, log: &logCapture{}}, h
}

// TC-1229-41 (a, c): the plan step holds every target and marks the busy
// one waiting; a board whose only row is freed is not waiting; the free
// boards update first and the busy one once freed, with no failure.
func TestFleetHold_TC1229_41_HoldThenUpdate(t *testing.T) {
	r, h := newFleetRunner(t)
	h.row("x3", "started", "", "")
	h.row("x4", "releasing", "", "")
	h.free("x4") // only a freed row: free
	targets := r.plan("run-A", computeTargets("x1", "x2", "x3", "x4"))
	if got := h.Held(); len(got) != 4 {
		t.Errorf("TC-1229-41(a) held %v, want all 4", got)
	}
	for _, tg := range targets {
		if tg.WaitsForJob != (tg.NodeID == "x3") {
			t.Errorf("TC-1229-41(a,c) %s waitsForJob %v", tg.NodeID, tg.WaitsForJob)
		}
	}
	ff := newFakeFleet(h, "x1", "x2", "x3", "x4")
	done := r.start(context.Background(), "run-A", "V", targets, serialBudget(1), ff.driver("V"))
	within(t, "the free boards updated", func() bool { return len(ff.startedList()) == 3 })
	if got := ff.startedList(); !slices.Equal(got, []string{"run-A:x1", "run-A:x2", "run-A:x4"}) {
		t.Errorf("TC-1229-41(a) %v", got)
	}
	within(t, "the free boards released after their own updates", func() bool { return len(h.Held()) == 1 })
	h.free("x3")
	res := result(t, done)
	if ff.count("x3") != 1 || len(res.Failed) != 0 || res.terminalError() != nil {
		t.Errorf("TC-1229-41(a) x3 children %d, failed %v, err %v", ff.count("x3"), res.Failed, res.terminalError())
	}
	if len(h.Held()) != 0 {
		t.Errorf("TC-1229-41(b) held after the run: %v", h.Held())
	}
}

// TC-1229-41 (a), both plan branches: buildPlan marks the busy target and
// picks a free canary for the version-keyed and the bundle-keyed spec.
func TestFleetHold_TC1229_41_BothPlanBranches(t *testing.T) {
	f := newFleet(t, computeFleet(4, "arm64"), osBundles(fleetVersion))
	f.holds.row("c01", "started", "", "")
	specs := map[string]proto.SystemUpdateSpec{"version": releaseSpec(fleetVersion)}
	bundles, _ := f.store.ListBundles(context.Background())
	for _, b := range bundles {
		if b.Compatible == "rasputin-rpi-arm64" {
			specs["bundle"] = proto.SystemUpdateSpec{BundleSHA256: b.SHA256}
		}
	}
	for name, spec := range specs {
		run := "run-" + name
		state, err := buildPlanMarked(context.Background(), f.store, f.inv, spec, SystemUpdateConfig{Holds: f.holds},
			markPlan(context.Background(), f.holds, run, true))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(state.Targets) != 4 || !state.Targets[0].WaitsForJob || state.Targets[0].Canary || !state.Targets[1].Canary {
			t.Errorf("TC-1229-41 %s branch: %+v", name, state.Targets)
		}
		if got := f.holds.Waiting(run); len(got) != 4 {
			t.Errorf("TC-1229-41 %s branch holds %v", name, got)
		}
		f.holds.Release(run)
	}
}

// delayedBusy is holds whose Busy answers busy for a board once, then frees
// it (commits) before returning: the commit lands between waitReady's read
// and its wait (F-1229-47).
type delayedBusy struct {
	*poolHolds
	node string
	once sync.Once
}

func (d *delayedBusy) Busy(ctx context.Context, nodes []string) (map[string]runnerpools.BoardUse, error) {
	use, err := d.poolHolds.Busy(ctx, nodes)
	if _, busy := use[d.node]; busy {
		d.once.Do(func() { d.poolHolds.free(d.node) })
	}
	return use, err
}

// TC-1229-61: a waiting board holds no slot and no grid row, is woken by
// Changed() with no timer, a commit between its read and its wait still
// wakes it, and a spent budget or failed canary stops the waiting.
func TestFleetHold_TC1229_61_WaitWithoutSlot(t *testing.T) {
	t.Run("no slot, woken by a change", func(t *testing.T) {
		r, h := newFleetRunner(t)
		h.row("x1", "started", "", "")
		targets := r.plan("run", computeTargets("x0", "x1", "x2", "x3"))
		ff := newFakeFleet(h, "x0", "x1", "x2", "x3")
		release := ff.blockChildren("x2")
		done := r.start(context.Background(), "run", "V", targets, serialBudget(1), ff.driver("V"))
		within(t, "x2 runs while x1 waits", func() bool { return ff.count("x2") == 1 })
		release["x2"]()
		within(t, "x3 runs while x1 waits (k=1: x1 holds no slot)", func() bool { return ff.count("x3") == 1 })
		h.free("x1")
		res := result(t, done)
		if ff.count("x1") != 1 || len(res.Failed) != 0 {
			t.Errorf("TC-1229-61 x1 children %d, failed %v", ff.count("x1"), res.Failed)
		}
	})
	t.Run("a commit between the read and the wait", func(t *testing.T) {
		r, h := newFleetRunner(t)
		h.row("x1", "started", "", "")
		targets := r.plan("run", computeTargets("x0", "x1"))
		r.holds = &delayedBusy{poolHolds: h, node: "x1"}
		ff := newFakeFleet(h, "x0", "x1")
		res := result(t, r.start(context.Background(), "run", "V", targets, serialBudget(1), ff.driver("V")))
		if ff.count("x1") != 1 || len(res.Failed) != 0 {
			t.Errorf("TC-1229-61 injected commit: x1 children %d (the wake-up was lost)", ff.count("x1"))
		}
	})
	t.Run("the cascade step's bound is above the wait", func(t *testing.T) {
		wf := SystemUpdateWorkflow(nil, nil, nil, nil, nil, SystemUpdateConfig{})
		if wf.Steps[1].Timeout <= 5*24*time.Hour {
			t.Errorf("TC-1229-61 cascade timeout %s ends a wait short of 5 days", wf.Steps[1].Timeout)
		}
	})
	for _, c := range []struct {
		name, detail string
		fail         string
	}{
		{"a spent budget", "failure budget", "x2"},
		{"a failed canary", "canary gate", "x0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, h := newFleetRunner(t)
			h.row("x1", "started", "", "")
			targets := r.plan("run", computeTargets("x0", "x1", "x2"))
			ff := newFakeFleet(h, "x0", "x1", "x2")
			ff.rollback[c.fail] = true
			res := result(t, r.start(context.Background(), "run", "V", targets, serialBudget(1), ff.driver("V")))
			row := rowOf(res, "x1")
			if ff.count("x1") != 0 || row.Outcome != proto.NodeOutcomeNotAttempted || !strings.Contains(row.Detail, c.detail) {
				t.Errorf("TC-1229-61 %s: x1 children %d, row %+v", c.name, ff.count("x1"), row)
			}
			if len(h.Held()) != 0 {
				t.Errorf("TC-1229-60(c) %s: held after the cascade, before OnTerminal: %v", c.name, h.Held())
			}
		})
	}
}

// TC-1229-62: the canary choice and the waiting canary.
func TestFleetHold_TC1229_62_Canary(t *testing.T) {
	t.Run("a free canary, and today's choice with no busy board", func(t *testing.T) {
		r, h := newFleetRunner(t)
		if got := canaryIDsOf(r.plan("a", computeTargets("x0", "x1", "x2"))); !slices.Equal(got, []string{"x0"}) {
			t.Errorf("TC-1229-62 no busy board: canary %v", got)
		}
		h.row("x0", "started", "", "")
		if got := canaryIDsOf(r.plan("b", computeTargets("x0", "x1", "x2"))); !slices.Equal(got, []string{"x1"}) {
			t.Errorf("TC-1229-62 busy first board: canary %v, want x1", got)
		}
	})
	for _, c := range []struct {
		name     string
		override []string
		canary   string
	}{{"all busy: the first board", nil, "x0"}, {"a busy override", []string{"x1"}, "x1"}} {
		t.Run(c.name, func(t *testing.T) {
			r, h := newFleetRunner(t)
			for _, id := range []string{"x0", "x1", "x2"} {
				h.row(id, "started", "", "")
			}
			targets := r.plan("run", computeTargets("x0", "x1", "x2"), c.override...)
			if got := canaryIDsOf(targets); !slices.Equal(got, []string{c.canary}) {
				t.Fatalf("TC-1229-62 canary %v, want %s", got, c.canary)
			}
			ff := newFakeFleet(h, "x0", "x1", "x2")
			done := r.start(context.Background(), "run", "V", targets, serialBudget(0), ff.driver("V"))
			for _, id := range []string{"x0", "x1", "x2"} {
				if id != c.canary {
					h.free(id)
				}
			}
			view := waitingView(t, r.holds, ff, "run", targets)
			if len(view.Boards) != 1 || view.Boards[0].NodeID != c.canary || !view.Boards[0].Canary ||
				view.Boards[0].Sentence != fmt.Sprintf("The canary %s is waiting for its CI job to finish; the rest of its group waits for it.", c.canary) {
				t.Errorf("TC-1229-62 view %+v", view.Boards)
			}
			never(t, "a child of the group while the canary waits", 100*time.Millisecond, func() bool { return len(ff.startedList()) > 0 })
			h.free(c.canary)
			result(t, done)
			if got := ff.startedList(); len(got) != 3 || got[0] != "run:"+c.canary {
				t.Errorf("TC-1229-62 start order %v, want the canary first", got)
			}
		})
	}
	t.Run("per architecture", func(t *testing.T) {
		r, h := newFleetRunner(t)
		h.row("a0", "started", "", "")
		targets := []plannedTarget{tgt("a0", proto.RoleCompute, arm), tgt("a1", proto.RoleCompute, arm),
			tgt("b0", proto.RoleCompute, x86), tgt("b1", proto.RoleCompute, x86)}
		if got := canaryIDsOf(r.plan("run", targets)); !slices.Equal(got, []string{"a1", "b0"}) {
			t.Errorf("TC-1229-62 mixed tier canaries %v, want a1 and b0", got)
		}
	})
}

// waitingView reads FleetWaiting for an open run over a real job store.
func waitingView(t *testing.T, holds PoolHolds, ff *fakeFleet, runID string, targets []plannedTarget, self ...string) proto.FleetWaiting {
	t.Helper()
	ctx := context.Background()
	js := openRunStore(t, runID, targets)
	d := FleetWaitingDeps{Jobs: js, Nodes: nodeFunc(ff.driver("").node), Holds: holds}
	if len(self) > 0 {
		d.SelfNodeID = self[0]
	}
	v, err := FleetWaiting(ctx, d, runID)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type nodeFunc func(ctx context.Context, id string) (*proto.Node, error)

func (f nodeFunc) Get(ctx context.Context, id string) (*proto.Node, error) { return f(ctx, id) }

// openRunStore is a job store holding runID as a running system.update
// whose plan step stashed targets.
func openRunStore(t *testing.T, runID string, targets []plannedTarget) *jobs.Store {
	t.Helper()
	ctx := context.Background()
	js, err := jobs.OpenStore(ctx, t.TempDir()+"/jobs.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	if err := js.CreateJob(ctx, &jobs.Job{ID: runID, Kind: "system.update", Spec: json.RawMessage(`{}`), Status: jobs.StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(systemPlanState{Targets: targets})
	if err := js.CreateStep(ctx, &jobs.JobStep{JobID: runID, Seq: 0, Name: "plan", Status: jobs.StepRunning}); err != nil {
		t.Fatal(err)
	}
	if err := js.MarkStepSucceeded(ctx, runID, 0, 1, raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	return js
}

// TC-1229-63 and TC-1229-65: the waiting view's sentences.
func TestFleetHold_TC1229_63_65_View(t *testing.T) {
	r, h := newFleetRunner(t)
	h.row("wait", "started", "", "")
	h.row("unres", "releasing", runnerpools.CodeCleanupUnresolved, "corr-7")
	h.row("noans", "releasing", runnerpools.CodeAgentUnavailable, "")
	h.row("nosup", "releasing", runnerpools.CodeAgentUnsupported, "")
	h.row("down", "started", "", "")
	h.row("behind", "started", "", "")
	h.row("canary", "started", "", "")
	ids := []string{"canary", "wait", "unres", "noans", "nosup", "down", "behind", "free"}
	targets := r.plan("run", computeTargets(ids...), "canary")
	targets = append(targets, tgt("cp", proto.RoleControlPlane, arm))
	ff := newFakeFleet(h, append(ids, "cp")...)
	ff.nodes["down"].LastSeen = time.Now().Add(-time.Hour)
	if _, err := h.HoldForUpdate(context.Background(), "behind", "single-9"); err != nil {
		t.Fatal(err)
	}
	h.MarkStart("free", "run") // started: not waiting
	view := waitingView(t, r.holds, ff, "run", targets, "cp")
	want := map[string]struct {
		sentence    string
		confirmable bool
	}{
		"canary": {"The canary canary is waiting for its CI job to finish; the rest of its group waits for it.", true},
		"wait":   {"Waiting for the CI job on wait to finish.", true},
		"unres":  {"The runner on unres could not be verified removed (reference corr-7), so the run cannot tell when the board is free. Update now updates it anyway.", false},
		"noans":  {"noans is not answering, so the run cannot tell when its CI job ends. Update now updates it anyway.", false},
		"nosup":  {"The agent on nosup cannot report when its CI job ends, so the run cannot tell when the board is free. Update now updates it anyway.", false},
		"down":   {"down is not answering, so the run cannot tell when its CI job ends. Update now updates it anyway.", false},
		"behind": {"Waiting for the update by job single-9 on behind to finish.", true},
	}
	var shown []string
	for _, b := range view.Boards {
		shown = append(shown, b.NodeID)
		w := want[b.NodeID]
		if b.Sentence != w.sentence || b.Confirmable != w.confirmable || b.Canary != (b.NodeID == "canary") ||
			b.UpdateNowNote != fmt.Sprintf("Update now stops the CI job on %s and updates the board. GitHub marks that job failed, which can take about 10 minutes.", b.NodeID) {
			t.Errorf("TC-1229-63/65 %s: %+v, want %+v", b.NodeID, b, w)
		}
	}
	if len(shown) != len(want) {
		t.Errorf("TC-1229-65 boards %v, want %d", shown, len(want))
	}
	if view.ControlPlaneNote != "The control plane updates last, after the boards still waiting for CI jobs: "+strings.Join(shown, ", ")+"." {
		t.Errorf("TC-1229-65 control-plane note %q", view.ControlPlaneNote)
	}
	// No control plane in the run: no note. A closed run, or one with no
	// waits: no boards.
	if v := waitingView(t, r.holds, ff, "run", targets[:len(targets)-1], "cp"); v.ControlPlaneNote != "" {
		t.Errorf("TC-1229-65 note with no control plane target: %q", v.ControlPlaneNote)
	}
	if v := waitingView(t, r.holds, ff, "other-run", targets); len(v.Boards) != 0 {
		t.Errorf("TC-1229-65 a run with no waits: %+v", v.Boards)
	}
	js := openRunStore(t, "run", targets)
	_ = js.MarkJobSucceeded(context.Background(), "run", time.Now())
	if v, _ := FleetWaiting(context.Background(), FleetWaitingDeps{Jobs: js, Nodes: nodeFunc(ff.driver("").node), Holds: r.holds}, "run"); len(v.Boards) != 0 {
		t.Errorf("TC-1229-65 a closed run: %+v", v.Boards)
	}
	raw, _ := json.Marshal(proto.FleetWaiting{Boards: []proto.FleetWaitingBoard{}})
	if string(raw) != `{"boards":[]}` {
		t.Errorf("TC-1229-65 empty view JSON %s", raw)
	}
}

// TC-1229-66: the wait is bounded above GitHub's job limit; expiry and a
// cancelled run.
func TestFleetHold_TC1229_66_Bound(t *testing.T) {
	if fleetWaitLimit != 5*24*time.Hour+time.Hour {
		t.Errorf("TC-1229-66 fleetWaitLimit %s", fleetWaitLimit)
	}
	wf := SystemUpdateWorkflow(nil, nil, nil, nil, nil, SystemUpdateConfig{})
	if wf.Steps[1].Name != "cascade" || wf.Steps[1].Timeout != fleetWaitLimit+2*time.Hour {
		t.Errorf("TC-1229-66 cascade step %+v", wf.Steps[1])
	}
	t.Run("expiry", func(t *testing.T) {
		r, h := newFleetRunner(t)
		h.row("x1", "started", "", "")
		targets := append(r.plan("run", computeTargets("x0", "x1", "x2")), tgt("s0", proto.RoleStorage, arm))
		ff := newFakeFleet(h, "x0", "x1", "x2", "s0")
		release := ff.blockChildren("x2")
		drv := ff.driver("V")
		expire := make(chan struct{})
		drv.waitCtx = func(sc *jobs.StepCtx) (context.Context, context.CancelFunc) {
			// The fake clock: the deadline passes when the test says so.
			dctx, dcancel := context.WithCancelCause(sc.Ctx)
			go func() { <-expire; dcancel(context.DeadlineExceeded) }()
			return deadlineCtx{dctx}, func() { dcancel(nil) }
		}
		// The other run holds x1 too: expiry releases only this run's hold.
		if _, err := h.HoldForFleet(context.Background(), []string{"x1"}, "run-B"); err != nil {
			t.Fatal(err)
		}
		done := r.start(context.Background(), "run", "V", targets, serialBudget(0), drv)
		within(t, "x2 runs", func() bool { return ff.count("x2") == 1 })
		close(expire)
		within(t, "this run's hold on x1 released at once", func() bool { return !slices.Contains(h.Waiting("run"), "x1") })
		if h.Held()["x1"] == "" {
			t.Error("TC-1229-66 run-B's hold on x1 went too")
		}
		release["x2"]()
		res := result(t, done)
		if row := rowOf(res, "x1"); row.Outcome != proto.NodeOutcomeNotAttempted ||
			row.Detail != "The run's wait limit (5 days 1 hour, above GitHub's 5-day limit for a self-hosted job) was reached while this board was still waiting for its CI job; it is untouched." {
			t.Errorf("TC-1229-66 x1 row %+v", row)
		}
		if row := rowOf(res, "s0"); row.Outcome != proto.NodeOutcomeNotAttempted || row.Detail != "the run stopped before this node was started; it is untouched" {
			t.Errorf("TC-1229-66 later tier row %+v", row)
		}
		if !slices.Equal(res.WaitExpired, []string{"x1"}) || ff.count("s0") != 0 {
			t.Errorf("TC-1229-66 waitExpired %v, s0 children %d", res.WaitExpired, ff.count("s0"))
		}
		want := "The run waited 5 days 1 hour for CI jobs and stopped: 1 board(s) were still waiting (x1); 2 node(s) untouched."
		if err := res.terminalError(); err == nil || err.Error() != want {
			t.Errorf("TC-1229-66 terminal error %v, want %q", err, want)
		}
		ev := r.log.events("updater.fleet_wait_expired")
		if len(ev) != 1 || ev[0]["level"] != "ERROR" || ev[0]["job_id"] != "run" || ev[0]["nodes"] != "x1" {
			t.Errorf("TC-1229-27 fleet_wait_expired %v", ev)
		}
		releaseRunHolds(r.holds)(context.Background(), "run", false, "")
		if slices.Contains(h.Waiting("run"), "x1") || len(h.Waiting("run")) != 0 {
			t.Errorf("TC-1229-66 this run's holds after OnTerminal: %v", h.Waiting("run"))
		}
	})
	t.Run("a cancelled run", func(t *testing.T) {
		r, h := newFleetRunner(t)
		h.row("x1", "started", "", "")
		targets := r.plan("run", computeTargets("x0", "x1"))
		ff := newFakeFleet(h, "x0", "x1")
		ctx, cancel := context.WithCancel(context.Background())
		done := r.start(ctx, "run", "V", targets, serialBudget(0), ff.driver("V"))
		within(t, "x0 ran", func() bool { return ff.count("x0") == 1 && len(h.Held()) == 1 })
		cancel()
		res := result(t, done)
		if row := rowOf(res, "x1"); row.Outcome != proto.NodeOutcomeNotAttempted || ff.count("x1") != 0 || len(res.WaitExpired) != 0 {
			t.Errorf("TC-1229-66 cancelled: x1 %+v, children %d", row, ff.count("x1"))
		}
	})
}

// deadlineCtx is a context whose cancel cause reads as its error: the
// test's fake clock passing the wait deadline.
type deadlineCtx struct{ context.Context }

func (d deadlineCtx) Err() error {
	if d.Context.Err() == nil {
		return nil
	}
	return context.Cause(d.Context)
}

// TC-1229-68: a fleet hold whose read fails waits instead of updating.
func TestFleetHold_TC1229_68_UnreadWaits(t *testing.T) {
	r, h := newFleetRunner(t)
	unlock := h.lockDB()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	targets := append(computeTargets("x0", "x1"), tgt("cp", proto.RoleControlPlane, arm))
	markPlan(ctx, r.holds, "run", true)(targets)
	cancel()
	unlock()
	if err := assignCanaries(targets, nil); err != nil {
		t.Fatal(err)
	}
	if ev := h.log.events("runnerpools.hold_unread"); len(ev) != 1 || ev[0]["level"] != "ERROR" || ev[0]["kind"] != "fleet" || ev[0]["nodes"] != "3" {
		t.Errorf("TC-1229-68 hold_unread %v", ev)
	}
	if held := h.Held(); len(held) != 3 {
		t.Errorf("TC-1229-68 held %v, want every target", held)
	}
	for _, tg := range targets {
		if tg.WaitUnread != (tg.Tier == proto.RoleCompute) {
			t.Errorf("TC-1229-68 %s waitUnread %v", tg.NodeID, tg.WaitUnread)
		}
	}
	ff := newFakeFleet(h, "x0", "x1", "cp")
	if v := waitingView(t, r.holds, ff, "run", targets); len(v.Boards) != 2 || v.Boards[1].Confirmable ||
		v.Boards[1].Sentence != "The control plane could not read whether a CI job is running on x1, so this board waits. Update now updates it anyway." {
		t.Errorf("TC-1229-68 view %+v", v.Boards)
	}
	// Busy reads again on the next change: the free boards pass the start
	// point and are fed.
	h.row("x1", "started", "", "")
	done := r.start(context.Background(), "run", "V", targets, serialBudget(0), ff.driver("V"))
	within(t, "x0 fed once Busy reads", func() bool { return ff.count("x0") == 1 })
	never(t, "x1, busy, is updated", 50*time.Millisecond, func() bool { return ff.count("x1") > 0 })
	h.free("x1")
	result(t, done)
	if got := ff.startedList(); !slices.Equal(got, []string{"run:x0", "run:x1", "run:cp"}) {
		t.Errorf("TC-1229-68 order %v", got)
	}
}

// TC-1229-70: two runs wait on one board; exactly one updates it, and the
// other records it already current, or updates it after a rollback.
func TestFleetHold_TC1229_70_TwoRuns(t *testing.T) {
	for i := 0; i < 20; i++ {
		for _, rolled := range []bool{false, true} {
			r, h := newFleetRunner(t)
			h.row("x", "started", "", "")
			a := r.plan("A", computeTargets("x"))
			b := r.plan("B", computeTargets("x"))
			ff := newFakeFleet(h, "x")
			ff.rollback["x"] = rolled
			release := ff.blockChildren("x")
			da := r.start(context.Background(), "A", "V", a, serialBudget(0), ff.driver("V"))
			db := r.start(context.Background(), "B", "V", b, serialBudget(0), ff.driver("V"))
			h.free("x")
			within(t, "one child for x", func() bool { return ff.count("x") == 1 })
			first := strings.SplitN(ff.startedList()[0], ":", 2)[0]
			other := map[string]string{"A": "B", "B": "A"}[first]
			otherTargets := map[string][]plannedTarget{"A": a, "B": b}[other]
			view := waitingView(t, r.holds, ff, other, otherTargets)
			if len(view.Boards) != 1 || view.Boards[0].Sentence != "Waiting for the update by job "+first+"-child-x on x to finish." {
				t.Fatalf("TC-1229-70 %s's view %+v", other, view.Boards)
			}
			never(t, "a second child while the first runs", 20*time.Millisecond, func() bool { return ff.count("x") > 1 })
			release["x"]()
			ra, rb := result(t, da), result(t, db)
			res := map[string]cascadeResult{"A": ra, "B": rb}[other]
			if len(ff.overlap) != 0 {
				t.Fatalf("TC-1229-70 two children at once on %v", ff.overlap)
			}
			if !rolled {
				row := rowOf(res, "x")
				if ff.count("x") != 1 || row.Outcome != proto.NodeOutcomeSucceeded || row.ChildJobID != "" ||
					row.Detail != "Already at V, updated by job "+first+"-child-x; not updated or rebooted again." || len(res.Failed) != 0 {
					t.Fatalf("TC-1229-70 run %d: children %d, %s's row %+v", i, ff.count("x"), other, row)
				}
				if ev := r.log.events("updater.fleet_already_current"); len(ev) != 1 || ev[0]["other_job_id"] != first+"-child-x" {
					t.Fatalf("TC-1229-27 fleet_already_current %v", ev)
				}
			} else if ff.count("x") != 2 {
				t.Fatalf("TC-1229-70 rollback: children %d, want the other run to update x after", ff.count("x"))
			}
		}
	}
	t.Run("unwaited for A", func(t *testing.T) {
		r, h := newFleetRunner(t)
		a := r.plan("A", computeTargets("x"))
		ff := newFakeFleet(h, "x")
		release := ff.blockChildren("x")
		da := r.start(context.Background(), "A", "V", a, serialBudget(0), ff.driver("V"))
		within(t, "A's child on x", func() bool { return ff.count("x") == 1 })
		h.row("x", "started", "", "") // B plans with x busy
		b := r.plan("B", computeTargets("x"))
		h.free("x")
		db := r.start(context.Background(), "B", "V", b, serialBudget(0), ff.driver("V"))
		never(t, "B starts x while A's child runs", 50*time.Millisecond, func() bool { return ff.count("x") > 1 })
		release["x"]()
		result(t, da)
		if row := rowOf(result(t, db), "x"); ff.count("x") != 1 || row.Outcome != proto.NodeOutcomeSucceeded || row.ChildJobID != "" {
			t.Errorf("TC-1229-70 unwaited: children %d, B's row %+v", ff.count("x"), row)
		}
	})
}

// TC-1229-71: the owner updates a waiting board on its own.
func TestFleetHold_TC1229_71_OwnerUpdate(t *testing.T) {
	for _, c := range []struct {
		name      string
		version   string
		confirmed bool
		children  int
	}{
		{"to the run's version", "V", true, 0},
		{"to another version", "W", true, 1},
		{"rolled back", "2026.07.0", true, 1},
		{"unconfirmed", "V", false, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, h := newFleetRunner(t)
			h.row("x", "started", "", "")
			a := r.plan("A", computeTargets("x"))
			ff := newFakeFleet(h, "x")
			done := r.start(context.Background(), "A", "V", a, serialBudget(0), ff.driver("V"))
			if _, err := h.HoldForUpdate(context.Background(), "x", "single-1"); err != nil {
				t.Fatal(err)
			}
			h.free("x") // the single update's reboot ended the job
			never(t, "A updates x while the single update runs", 50*time.Millisecond, func() bool { return ff.count("x") > 0 })
			ff.setVersion("x", c.version, c.confirmed)
			ff.mu.Lock()
			ff.latest["x"] = "single-1"
			ff.mu.Unlock()
			h.Release("single-1")
			res := result(t, done)
			row := rowOf(res, "x")
			if ff.count("x") != c.children || row.Outcome != proto.NodeOutcomeSucceeded {
				t.Errorf("TC-1229-71 %s: children %d, row %+v", c.name, ff.count("x"), row)
			}
			if c.children == 0 && !strings.Contains(row.Detail, "updated by job single-1") {
				t.Errorf("TC-1229-71 detail %q", row.Detail)
			}
			if len(h.Held()) != 0 {
				t.Errorf("TC-1229-71 held %v", h.Held())
			}
		})
	}
}

// TC-1229-72: one of two runs ends; the other's hold and mark stay.
func TestFleetHold_TC1229_72_OneRunEnds(t *testing.T) {
	for _, end := range []string{"terminal", "per-board release"} {
		t.Run(end, func(t *testing.T) {
			_, h := newFleetRunner(t)
			_, _ = h.HoldForFleet(context.Background(), []string{"x"}, "A")
			_, _ = h.HoldForFleet(context.Background(), []string{"x"}, "B")
			h.MarkStart("x", "B")
			if end == "terminal" {
				releaseRunHolds(h)(context.Background(), "A", true, "")
			} else {
				h.Release("A", "x")
			}
			if h.Held()["x"] == "" || h.UpdateHolder("x", "C") != "B" {
				t.Errorf("TC-1229-72 %s: held %v, B's mark %q", end, h.Held(), h.UpdateHolder("x", "C"))
			}
			releaseRunHolds(h)(context.Background(), "B", false, "")
			if len(h.Held()) != 0 || h.UpdateHolder("x", "C") != "" {
				t.Errorf("TC-1229-72 after B: held %v, mark %q", h.Held(), h.UpdateHolder("x", "C"))
			}
		})
	}
}

// racyHolds injects a release right after B's 5.1 read, or after B's
// failed BeginUpdate, before B waits.
type racyHolds struct {
	*poolHolds
	after   string // "holder" or "begin"
	release string
	fired   atomic.Bool
	lost    atomic.Bool
}

func (r *racyHolds) UpdateHolder(node, runID string) string {
	got := r.poolHolds.UpdateHolder(node, runID)
	if r.after == "holder" && got != "" && r.fired.CompareAndSwap(false, true) {
		r.poolHolds.Release(r.release)
	}
	return got
}

func (r *racyHolds) BeginUpdate(node, runID string) bool {
	if r.after == "begin" && r.lost.CompareAndSwap(false, true) {
		// B loses the compare-and-set to a job that ends at once.
		r.poolHolds.Release(r.release)
		return false
	}
	return r.poolHolds.BeginUpdate(node, runID)
}

// TC-1229-73: the start point never loses a wake-up or leaks a mark.
func TestFleetHold_TC1229_73_NoLostWakeup(t *testing.T) {
	for _, after := range []string{"holder", "begin"} {
		t.Run("(b) release after "+after, func(t *testing.T) {
			r, h := newFleetRunner(t)
			h.row("x", "started", "", "")
			b := r.plan("B", computeTargets("x"))
			h.free("x")
			_, _ = h.HoldForUpdate(context.Background(), "x", "A-child-x")
			if after == "begin" {
				h.Release("A-child-x")
			}
			r.holds = &racyHolds{poolHolds: h, after: after, release: "A-child-x"}
			ff := newFakeFleet(h, "x")
			res := result(t, r.start(context.Background(), "B", "V", b, serialBudget(0), ff.driver("V")))
			if ff.count("x") != 1 || len(res.Failed) != 0 {
				t.Errorf("TC-1229-73(b) %s: children %d", after, ff.count("x"))
			}
		})
	}
	t.Run("(c) a failed submit removes the mark at once", func(t *testing.T) {
		r, h := newFleetRunner(t)
		a := r.plan("A", computeTargets("x"))
		h.row("x", "started", "", "")
		b := r.plan("B", computeTargets("x"))
		h.free("x")
		ff := newFakeFleet(h, "x")
		ff.submitErr["x"] = true
		ra := result(t, r.start(context.Background(), "A", "V", a, serialBudget(0), ff.driver("V")))
		if len(ra.Failed) != 1 || h.UpdateHolder("x", "B") != "" {
			t.Fatalf("TC-1229-73(c) A failed %v; mark left %q", ra.Failed, h.UpdateHolder("x", "B"))
		}
		ff.submitErr["x"] = false
		result(t, r.start(context.Background(), "B", "V", b, serialBudget(0), ff.driver("V")))
		if ff.count("x") != 1 {
			t.Errorf("TC-1229-73(c) B's children %d", ff.count("x"))
		}
	})
	t.Run("(d) OnTerminal removes every mark", func(t *testing.T) {
		_, h := newFleetRunner(t)
		h.MarkStart("x", "A")
		h.BeginUpdate("y", "A")
		releaseRunHolds(h)(context.Background(), "A", false, "")
		if h.UpdateHolder("x", "B") != "" || h.UpdateHolder("y", "B") != "" {
			t.Error("TC-1229-73(d) a mark leaked")
		}
	})
}

// TC-1229-74: a run planned during a waited board's update waits too; with
// no pool, overlapping runs do not delay each other.
func TestFleetHold_TC1229_74_PlannedDuringUpdate(t *testing.T) {
	for _, canary := range []bool{false, true} {
		t.Run(fmt.Sprintf("canary=%v", canary), func(t *testing.T) {
			r, h := newFleetRunner(t)
			h.row("x", "started", "", "")
			b := r.plan("B", computeTargets("x"))
			h.free("x")
			ff := newFakeFleet(h, "x", "y")
			release := ff.blockChildren("x")
			db := r.start(context.Background(), "B", "V", b, serialBudget(0), ff.driver("V"))
			within(t, "B's child on x", func() bool { return ff.count("x") == 1 })
			ids := []string{"y", "x"}
			if canary {
				ids = []string{"x", "y"}
			}
			a := r.plan("A", computeTargets(ids...))
			if a[slices.IndexFunc(a, func(t plannedTarget) bool { return t.NodeID == "x" })].Canary != canary {
				t.Fatalf("TC-1229-74 canary setup %+v", a)
			}
			da := r.start(context.Background(), "A", "V", a, serialBudget(0), ff.driver("V"))
			if !canary {
				within(t, "A's y", func() bool { return ff.count("y") == 1 })
			}
			within(t, "A's view names B's child", func() bool {
				v := waitingView(t, r.holds, ff, "A", a)
				return len(v.Boards) == 1 && v.Boards[0].Sentence == "Waiting for the update by job B-child-x on x to finish."
			})
			if h.Waiting("A")[0] != "x" {
				t.Errorf("TC-1229-74 A marked a start on x")
			}
			never(t, "A starts x while B's child runs", 30*time.Millisecond, func() bool { return ff.count("x") > 1 })
			release["x"]()
			result(t, db)
			if row := rowOf(result(t, da), "x"); ff.count("x") != 1 || row.Outcome != proto.NodeOutcomeSucceeded || row.ChildJobID != "" {
				t.Errorf("TC-1229-74 A's x %+v, children %d", row, ff.count("x"))
			}
		})
	}
}

// countingHolds counts the start point's calls.
type countingHolds struct {
	*poolHolds
	begin, holder atomic.Int32
}

func (c *countingHolds) BeginUpdate(node, runID string) bool {
	c.begin.Add(1)
	return c.poolHolds.BeginUpdate(node, runID)
}

func (c *countingHolds) UpdateHolder(node, runID string) string {
	c.holder.Add(1)
	return c.poolHolds.UpdateHolder(node, runID)
}

// TC-1229-42 (the updater): with no pool, two overlapping runs over the same
// boards submit every child at once, as on main, and never reach the start
// point's checks.
func TestFleetHold_TC1229_42_NoPool(t *testing.T) {
	r, h := newFleetRunner(t)
	ch := &countingHolds{poolHolds: h}
	r.holds = ch
	a, b := r.plan("A", computeTargets("x", "y")), r.plan("B", computeTargets("x", "y"))
	plain := computeTargets("x", "y")
	if err := assignCanaries(plain, nil); err != nil {
		t.Fatal(err)
	}
	pa, _ := json.Marshal(a)
	pp, _ := json.Marshal(plain)
	if string(pa) != string(pp) {
		t.Errorf("TC-1229-42 plan JSON %s, main's %s", pa, pp)
	}
	ff := newFakeFleet(h, "x", "y")
	release := ff.blockChildren("x")
	da := r.start(context.Background(), "A", "V", a, serialBudget(0), ff.driver("V"))
	db := r.start(context.Background(), "B", "V", b, serialBudget(0), ff.driver("V"))
	within(t, "both runs' canaries on x in flight at once", func() bool { return ff.count("x") == 2 })
	release["x"]()
	result(t, da)
	result(t, db)
	if ch.begin.Load() != 0 || ch.holder.Load() != 0 || ff.nodeReads != 0 || ff.latestCt != 0 {
		t.Errorf("TC-1229-42 start point reached: BeginUpdate %d, UpdateHolder %d, node %d, latest %d",
			ch.begin.Load(), ch.holder.Load(), ff.nodeReads, ff.latestCt)
	}
}

// TC-1229-60 (f): the control plane's child is never submitted while a
// compute board waits.
func TestFleetHold_TC1229_60_SelfLast(t *testing.T) {
	r, h := newFleetRunner(t)
	h.row("x1", "started", "", "")
	targets := append(r.plan("run", computeTargets("x0", "x1")), tgt("cp", proto.RoleControlPlane, arm))
	ff := newFakeFleet(h, "x0", "x1", "cp")
	done := r.start(context.Background(), "run", "V", targets, serialBudget(0), ff.driver("V"))
	within(t, "x0 ran", func() bool { return ff.count("x0") == 1 })
	never(t, "the control plane while x1 waits", 50*time.Millisecond, func() bool { return ff.count("cp") > 0 })
	h.free("x1")
	result(t, done)
	if got := ff.startedList(); !slices.Equal(got, []string{"run:x0", "run:x1", "run:cp"}) {
		t.Errorf("TC-1229-60(f) %v", got)
	}
}

// TC-1229-27 (the updater): fleet_waiting once per board, fleet_released
// with freed, fleet_start_deferred once per wait.
func TestFleetHold_TC1229_27_Logs(t *testing.T) {
	r, h := newFleetRunner(t)
	h.row("x", "started", "", "")
	a := r.plan("A", computeTargets("x"))
	ff := newFakeFleet(h, "x")
	done := r.start(context.Background(), "A", "V", a, serialBudget(0), ff.driver("V"))
	within(t, "x seen waiting", func() bool { return len(r.log.events("updater.fleet_waiting")) == 1 })
	for i := 0; i < 3; i++ {
		h.Release("nudge") // wake-ups with nothing changed
	}
	_, _ = h.HoldForUpdate(context.Background(), "x", "single-1")
	h.free("x")
	within(t, "deferred logged", func() bool { return len(r.log.events("updater.fleet_start_deferred")) == 1 })
	h.Release("nudge")
	h.Release("single-1")
	result(t, done)
	if ev := r.log.events("updater.fleet_waiting"); len(ev) != 1 || ev[0]["node_id"] != "x" || ev[0]["component"] != "updater" {
		t.Errorf("fleet_waiting %v", ev)
	}
	if ev := r.log.events("updater.fleet_released"); len(ev) != 1 || ev[0]["freed"] != "true" {
		t.Errorf("fleet_released %v", ev)
	}
	if ev := r.log.events("updater.fleet_start_deferred"); len(ev) != 1 || ev[0]["other_job_id"] != "single-1" {
		t.Errorf("fleet_start_deferred %v", ev)
	}
	if ev := h.log.events("runnerpools.fleet_hold"); len(ev) != 1 || ev[0]["job_id"] != "A" {
		t.Errorf("runnerpools.fleet_hold %v", ev)
	}
}
