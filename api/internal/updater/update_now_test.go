package updater

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Update now (geekdojo/geekdojo-brain#1229, plan Fleet step 9) and the
// bounded re-read of a waiter whose read failed (F-1229-56).

// updateNowDeps is the waiting view's deps for runID over h, with targets
// as the run's plan.
func updateNowDeps(t *testing.T, h PoolHolds, ff *fakeFleet, runID string, targets []plannedTarget) FleetWaitingDeps {
	t.Helper()
	return FleetWaitingDeps{Jobs: openRunStore(t, runID, targets), Nodes: nodeFunc(ff.driver("").node), Holds: h}
}

func refusalOf(err error) string {
	var r *UpdateNowRefusal
	if errors.As(err, &r) {
		return r.Message
	}
	return ""
}

// rowState is node's row as "<phase> clean=<n> stop=<n> <code>", or "".
func (p *poolHolds) rowState(node string) string {
	p.t.Helper()
	var phase, code string
	var clean, stop int
	err := p.db.QueryRow(`SELECT phase, node_clean, stop_requested, refusal_code FROM runner_pool_reservations WHERE node_id = ?`, node).
		Scan(&phase, &clean, &stop, &code)
	if err != nil {
		return ""
	}
	return phase + " clean=" + itoa(clean) + " stop=" + itoa(stop) + " " + code
}

func itoa(n int) string { return string(rune('0' + n)) }

// TC-1229-64: Update now, at the updater, through the one stop path.
func TestUpdateNow_TC1229_64(t *testing.T) {
	ctx := context.Background()
	for _, phase := range []string{"started", "exited", "start_refused"} {
		t.Run(phase, func(t *testing.T) {
			r, h := newFleetRunner(t)
			h.row("x", phase, "", "")
			if _, err := h.db.Exec(`UPDATE runner_pool_reservations SET runner_id = 7`); err != nil {
				t.Fatal(err)
			}
			targets := r.plan("run", computeTargets("x"))
			ff := newFakeFleet(h, "x")
			done := r.start(ctx, "run", "V", targets, serialBudget(0), ff.driver("V"))
			never(t, "x updated before Update now", 30*time.Millisecond, func() bool { return ff.count("x") > 0 })
			if err := UpdateNow(ctx, updateNowDeps(t, r.holds, ff, "run", targets), "run", "x"); err != nil {
				t.Fatal(err)
			}
			res := result(t, done)
			h.runner.Wait()
			if ff.count("x") != 1 || rowOf(res, "x").Outcome != proto.NodeOutcomeSucceeded || h.td.stops.Load() != 1 {
				t.Errorf("TC-1229-64 %s: children %d, row %+v, stops %d", phase, ff.count("x"), rowOf(res, "x"), h.td.stops.Load())
			}
			// The stop went through releasing; GitHub still holds the
			// registration, so the row stays counted.
			if got := h.rowState("x"); got != "releasing clean=1 stop=1 registration_busy" {
				t.Errorf("TC-1229-64 %s: row %q", phase, got)
			}
			if ev := r.log.events("updater.fleet_released"); len(ev) != 1 || ev[0]["forced"] != "true" {
				t.Errorf("TC-1229-27 fleet_released %v", ev)
			}
		})
	}
	t.Run("starting", func(t *testing.T) {
		r, h := newFleetRunner(t)
		h.row("x", "starting", "", "")
		targets := r.plan("run", computeTargets("x"))
		ff := newFakeFleet(h, "x")
		err := UpdateNow(ctx, updateNowDeps(t, r.holds, ff, "run", targets), "run", "x")
		if got := refusalOf(err); got != "The runner on x is still starting; try Update now again in a moment." {
			t.Errorf("TC-1229-64 starting: %v", err)
		}
		if h.Forced("run", "x") || h.rowState("x") != "starting clean=0 stop=0 " {
			t.Errorf("TC-1229-64 starting wrote: forced %v, row %q", h.Forced("run", "x"), h.rowState("x"))
		}
		h.Release("run")
	})
	t.Run("not waiting, or a closed run", func(t *testing.T) {
		r, h := newFleetRunner(t)
		h.row("x", "started", "", "")
		targets := r.plan("run", computeTargets("x", "y"))
		ff := newFakeFleet(h, "x", "y")
		d := updateNowDeps(t, r.holds, ff, "run", targets)
		if got := refusalOf(UpdateNow(ctx, d, "run", "y")); got != "y is not waiting in this run." {
			t.Errorf("TC-1229-64 a free board: %q", got)
		}
		if err := d.Jobs.MarkJobSucceeded(ctx, "run", time.Now()); err != nil {
			t.Fatal(err)
		}
		if got := refusalOf(UpdateNow(ctx, d, "run", "x")); got != "x is not waiting in this run." {
			t.Errorf("TC-1229-64 a closed run: %q", got)
		}
		if h.Forced("run", "x") || h.rowState("x") != "started clean=0 stop=0 " {
			t.Errorf("TC-1229-64 a refusal wrote: %q", h.rowState("x"))
		}
		h.Release("run")
	})
}

// TC-1229-63, TC-1229-68 (their Update now parts): a board whose end cannot
// be confirmed, or whose use could not be read, is updated at once.
func TestUpdateNow_TC1229_63_68_AtOnce(t *testing.T) {
	ctx := context.Background()
	for _, code := range []string{runnerpools.CodeCleanupUnresolved, runnerpools.CodeAgentUnavailable, runnerpools.CodeAgentUnsupported} {
		t.Run(code, func(t *testing.T) {
			r, h := newFleetRunner(t)
			h.row("x", "releasing", code, "corr-1")
			targets := r.plan("run", computeTargets("x"))
			ff := newFakeFleet(h, "x")
			done := r.start(ctx, "run", "V", targets, serialBudget(0), ff.driver("V"))
			never(t, "x updated before Update now", 30*time.Millisecond, func() bool { return ff.count("x") > 0 })
			if err := UpdateNow(ctx, updateNowDeps(t, r.holds, ff, "run", targets), "run", "x"); err != nil {
				t.Fatal(err)
			}
			result(t, done)
			if ff.count("x") != 1 || h.td.stops.Load() != 0 {
				t.Errorf("TC-1229-63 %s: children %d, stops %d", code, ff.count("x"), h.td.stops.Load())
			}
		})
	}
	t.Run("unread", func(t *testing.T) {
		// Every read of the board fails, and the re-read never comes due:
		// only Update now ends the wait.
		r, h := newFleetRunner(t)
		fr := &failingReads{poolHolds: h, busyFails: 1 << 30}
		r.holds = fr
		targets := r.plan("run", computeTargets("x"))
		ff := newFakeFleet(h, "x")
		drv := ff.driver("V")
		drv.after = func(time.Duration) <-chan time.Time { return nil }
		done := r.start(ctx, "run", "V", targets, serialBudget(0), drv)
		never(t, "x updated before Update now", 30*time.Millisecond, func() bool { return ff.count("x") > 0 })
		if err := UpdateNow(ctx, updateNowDeps(t, r.holds, ff, "run", targets), "run", "x"); err != nil {
			t.Fatal(err)
		}
		result(t, done)
		if ff.count("x") != 1 {
			t.Errorf("TC-1229-68 Update now: children %d", ff.count("x"))
		}
	})
}

// TC-1229-71 (its Update now part): Update now ends the CI job's wait, not
// another update's.
func TestUpdateNow_TC1229_71_NotAnotherUpdate(t *testing.T) {
	ctx := context.Background()
	r, h := newFleetRunner(t)
	h.row("x", "releasing", runnerpools.CodeCleanupUnresolved, "corr-1")
	targets := r.plan("run", computeTargets("x"))
	ff := newFakeFleet(h, "x")
	if _, err := h.HoldForUpdate(ctx, "x", "single-1"); err != nil {
		t.Fatal(err)
	}
	done := r.start(ctx, "run", "V", targets, serialBudget(0), ff.driver("V"))
	if err := UpdateNow(ctx, updateNowDeps(t, r.holds, ff, "run", targets), "run", "x"); err != nil {
		t.Fatal(err)
	}
	never(t, "Update now passes another job's update", 50*time.Millisecond, func() bool { return ff.count("x") > 0 })
	h.Release("single-1")
	result(t, done)
	if ff.count("x") != 1 {
		t.Errorf("TC-1229-71 children %d after the single update ended", ff.count("x"))
	}
}

// failingReads is holds whose HoldForFleet read fails, and whose Busy fails
// the first busyFails times: the ledger itself never changes.
type failingReads struct {
	*poolHolds
	mu        sync.Mutex
	busyFails int
}

func (f *failingReads) HoldForFleet(ctx context.Context, nodes []string, runID string) (map[string]runnerpools.BoardUse, error) {
	_, _ = f.poolHolds.HoldForFleet(ctx, nodes, runID)
	return nil, errors.New("database is locked")
}

func (f *failingReads) Busy(ctx context.Context, nodes []string) (map[string]runnerpools.BoardUse, error) {
	f.mu.Lock()
	fail := f.busyFails > 0
	if fail {
		f.busyFails--
	}
	f.mu.Unlock()
	if fail {
		return nil, errors.New("database is locked")
	}
	return f.poolHolds.Busy(ctx, nodes)
}

// F-1229-56: with no pool, a fleet run whose plan-time read failed waits,
// re-reads on its own on a capped backoff, and updates once a read
// succeeds, with no ledger change and no owner action.
func TestFleetHold_F1229_56_UnreadRereads(t *testing.T) {
	r, h := newFleetRunner(t)
	fr := &failingReads{poolHolds: h, busyFails: 7}
	r.holds = fr
	targets := r.plan("run", computeTargets("x"))
	if !targets[0].WaitUnread {
		t.Fatalf("F-1229-56 x is not waiting unread: %+v", targets[0])
	}
	ff := newFakeFleet(h, "x")
	drv := ff.driver("V")
	var mu sync.Mutex
	var waits []time.Duration
	drv.after = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		ch := make(chan time.Time, 1)
		ch <- time.Time{} // the fake clock: each re-read is due at once
		return ch
	}
	res := result(t, r.start(context.Background(), "run", "V", targets, serialBudget(0), drv))
	if ff.count("x") != 1 || rowOf(res, "x").Outcome != proto.NodeOutcomeSucceeded {
		t.Errorf("F-1229-56 children %d, row %+v", ff.count("x"), rowOf(res, "x"))
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(waits, want) {
		t.Errorf("F-1229-56 re-read schedule %v, want %v", waits, want)
	}
}
