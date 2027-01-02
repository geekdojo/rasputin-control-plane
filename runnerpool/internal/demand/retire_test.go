package demand

import (
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// seed puts rows straight into the fake ledger, as an api restart or an
// earlier run would leave them, and has the scheduler adopt them with no
// statistics yet, so nothing is retired for demand.
func (h *harness) seed(rows ...Reservation) {
	h.pool.mu.Lock()
	for i := range rows {
		r := rows[i]
		h.pool.rows[r.AttemptID] = &r
	}
	h.pool.touch()
	h.pool.mu.Unlock()
	h.cycle()
}

// started is a started row of key's set on runner.
func started(id, key string, runner int64) Reservation {
	return Reservation{AttemptID: id, TargetKey: key, NodeID: "node-" + id, Phase: PhaseStarted, RunnerID: runner, ScaleSetID: 11}
}

// ghStats is a message carrying exactly these statistics and the JobStarted
// of busy.
func ghStats(assigned, running, busyRunners int, busy ...int64) *scaleset.RunnerScaleSetMessage {
	m := &scaleset.RunnerScaleSetMessage{Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: assigned,
		TotalRunningJobs: running, TotalBusyRunners: busyRunners, TotalRegisteredRunners: busyRunners}}
	for _, r := range busy {
		m.JobStartedMessages = append(m.JobStartedMessages, &scaleset.JobStarted{RunnerID: int(r)})
	}
	return m
}

// retires is the attempt IDs of every Retire call, in order.
func (h *harness) retires() []string {
	var out []string
	for _, c := range h.calls {
		if id, ok := strings.CutPrefix(c, "Retire "); ok {
			out = append(out, id)
		}
	}
	return out
}

// retiredReasons is the reason of every demand.retired record, by attempt.
func (h *harness) retiredReasons() map[string]string {
	out := map[string]string{}
	for _, r := range h.events("demand.retired") {
		if r.Level != slog.LevelInfo {
			continue
		}
		id, _ := logkittest.Attr(r, "attempt_id")
		reason, _ := logkittest.Attr(r, "reason")
		out[id] = reason
	}
	return out
}

func (h *harness) cycles(n int) {
	for range n {
		h.cycle()
	}
}

// TC-1230-08: with no demand, each idle started worker is retired exactly
// once, in attempt-ID order; the busy and the starting one are not.
func TestRetire_EmptyDemand_TC1230_08(t *testing.T) {
	h := newHarness(t, 6, 6, privSet)
	h.seed(started("att-001", privSet.Key, 101), started("att-002", privSet.Key, 102), started("att-003", privSet.Key, 103),
		started("att-004", privSet.Key, 104), Reservation{AttemptID: "att-005", TargetKey: privSet.Key, NodeID: "n5", Phase: PhaseStarting})
	if got := h.retires(); len(got) != 0 {
		t.Fatalf("retired %v before any statistics", got)
	}
	h.s.Observe(privSet.Key, ghStats(0, 0, 0, 102))
	h.cycles(5)
	if got, want := h.retires(), []string{"att-001", "att-003", "att-004"}; !slices.Equal(got, want) {
		t.Fatalf("Retire calls %v, want %v", got, want)
	}
	reasons := h.retiredReasons()
	for _, id := range []string{"att-001", "att-003", "att-004"} {
		if reasons[id] != "idle" {
			t.Errorf("%s: demand.retired reason %q, want idle", id, reasons[id])
		}
	}
}

// TC-1230-09: a waiting job keeps its idle worker; with two idle and one
// waiting, only the lowest ID is retired.
func TestRetire_WaitingJobKeepsWorker_TC1230_09(t *testing.T) {
	h := newHarness(t, 6, 6, privSet)
	h.seed(started("att-001", privSet.Key, 101))
	h.s.Observe(privSet.Key, ghStats(1, 0, 0))
	h.cycles(3)
	if got := h.retires(); len(got) != 0 {
		t.Fatalf("one waiting job, one idle worker: retired %v", got)
	}

	h = newHarness(t, 6, 6, privSet)
	h.seed(started("att-001", privSet.Key, 101), started("att-002", privSet.Key, 102))
	h.s.Observe(privSet.Key, ghStats(1, 0, 0))
	h.cycles(3)
	if got := h.retires(); !slices.Equal(got, []string{"att-001"}) {
		t.Fatalf("one waiting job, two idle workers: retired %v, want [att-001]", got)
	}
}

// TC-1230-10, F-1230-03: a cap cut from 6 to 4 with 2 busy and 4 idle
// retires exactly 2 idle attempts with reason over_limit, no busy one, and
// no more while those 2 are retiring.
func TestRetire_CapCut_TC1230_10(t *testing.T) {
	h := newHarness(t, 6, 6, privSet)
	h.seed(started("att-001", privSet.Key, 101), started("att-002", privSet.Key, 102), started("att-003", privSet.Key, 103),
		started("att-004", privSet.Key, 104), started("att-005", privSet.Key, 105), started("att-006", privSet.Key, 106))
	// Six jobs assigned, two running on att-001 and att-004: four wait for
	// the four idle workers.
	h.s.Observe(privSet.Key, ghStats(6, 2, 2, 101, 104))
	h.cycles(2)
	if got := h.retires(); len(got) != 0 {
		t.Fatalf("retired %v before the cap cut", got)
	}
	h.pool.mu.Lock()
	h.pool.capc.Limit = 4
	h.pool.mu.Unlock()
	h.cycles(4)
	if got, want := h.retires(), []string{"att-002", "att-003"}; !slices.Equal(got, want) {
		t.Fatalf("Retire calls %v, want %v", got, want)
	}
	for id, reason := range h.retiredReasons() {
		if reason != "over_limit" {
			t.Errorf("%s: reason %q, want over_limit", id, reason)
		}
	}
	if got := h.pool.ids(PhaseRetiring); !slices.Equal(got, []string{"att-002", "att-003"}) {
		t.Fatalf("retiring rows %v", got)
	}
}

// TC-1230-11: a paused refusal retires every idle attempt and no busy one;
// an unread capacity, a set with no statistics and an eligible drop retire
// nothing.
func TestRetire_PauseUnreadNoStatsEligible_TC1230_11(t *testing.T) {
	rows := func() []Reservation {
		return []Reservation{started("att-001", privSet.Key, 101), started("att-002", privSet.Key, 102), started("att-003", privSet.Key, 103)}
	}
	t.Run("paused", func(t *testing.T) {
		h := newHarness(t, 6, 6, privSet)
		h.seed(rows()...)
		h.s.Observe(privSet.Key, ghStats(3, 1, 1, 102))
		h.pool.capErr = refuse("capacity", CodePaused)
		h.cycles(3)
		if got := h.retires(); !slices.Equal(got, []string{"att-001", "att-003"}) {
			t.Fatalf("Retire calls %v, want [att-001 att-003]", got)
		}
		for id, reason := range h.retiredReasons() {
			if reason != "over_limit" {
				t.Errorf("%s: reason %q", id, reason)
			}
		}
	})
	t.Run("unread", func(t *testing.T) {
		h := newHarness(t, 6, 6, privSet)
		h.seed(rows()...)
		h.s.Observe(privSet.Key, ghStats(3, 1, 1, 102))
		// The limit is cut to 1, but the capacity cannot be read.
		h.pool.capc.Limit, h.pool.capErr = 1, errTransport
		h.cycles(3)
		if got := h.retires(); len(got) != 0 {
			t.Fatalf("an unread capacity retired %v", got)
		}
	})
	t.Run("no statistics", func(t *testing.T) {
		h := newHarness(t, 6, 6, privSet)
		h.seed(rows()...)
		h.cycles(3)
		if got := h.retires(); len(got) != 0 {
			t.Fatalf("a set with no statistics retired %v", got)
		}
	})
	t.Run("eligible drop", func(t *testing.T) {
		h := newHarness(t, 6, 6, privSet)
		h.seed(rows()...)
		h.s.Observe(privSet.Key, ghStats(3, 1, 1, 102))
		h.pool.capc.Eligible = 0 // an api restart with nothing verified yet
		h.cycles(3)
		if got := h.retires(); len(got) != 0 {
			t.Fatalf("an eligible drop retired %v", got)
		}
	})
}

// TC-1230-12: a retire refused with conflict stays counted, is not retried,
// and logs WARN demand.retire_refused; after a restart with none seen busy
// and 2 of 3 busy, rounds retire only until the one idle attempt is
// retired, each busy one tried at most once.
func TestRetire_RefusedAsBusy_TC1230_12(t *testing.T) {
	h := newHarness(t, 6, 6, privSet)
	h.seed(started("att-001", privSet.Key, 101))
	h.pool.retire = func(string) (error, bool) { return refuse("retire", CodeConflict), false }
	h.s.Observe(privSet.Key, ghStats(0, 0, 0))
	h.cycles(4)
	if got := h.retires(); !slices.Equal(got, []string{"att-001"}) {
		t.Fatalf("Retire calls %v, want one", got)
	}
	if h.occupied() != 1 || h.attempt("att-001").phase != PhaseStarted {
		t.Fatalf("the refused attempt is not counted: occupied %d", h.occupied())
	}
	recs := h.events("demand.retire_refused")
	if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
		t.Fatalf("%d retire_refused records, want one WARN", len(recs))
	}
	if code, _ := logkittest.Attr(recs[0], "code"); code != CodeConflict {
		t.Errorf("code %q", code)
	}
	if cid, _ := logkittest.Attr(recs[0], "correlation_id"); cid != "CID-conflict" {
		t.Errorf("correlation_id %q", cid)
	}

	h = newHarness(t, 6, 6, privSet)
	h.seed(started("att-001", privSet.Key, 101), started("att-002", privSet.Key, 102), started("att-003", privSet.Key, 103))
	h.pool.retire = func(id string) (error, bool) {
		if id == "att-003" {
			return nil, true
		}
		return refuse("retire", CodeConflict), false
	}
	h.s.Observe(privSet.Key, ghStats(2, 2, 2))
	h.cycles(6)
	if got, want := h.retires(), []string{"att-001", "att-002", "att-003"}; !slices.Equal(got, want) {
		t.Fatalf("Retire calls %v, want %v", got, want)
	}
	if got := h.pool.ids(PhaseStarted); !slices.Equal(got, []string{"att-001", "att-002"}) {
		t.Fatalf("started rows %v, want the two busy ones", got)
	}
	if got := h.pool.ids(PhaseRetiring); !slices.Equal(got, []string{"att-003"}) {
		t.Fatalf("retiring rows %v", got)
	}
}

// TC-1230-13, F-1230-01: the coordinator side of criterion 1. The real
// Scheduler over the fake Pool enforcing limit 6, with seven jobs assigned
// on one set: B's JobStarted never arrives, B's job runs on D's runner, and
// F's Start is refused. Six Reserves, F released, the seventh Reserve only
// after a snapshot shows F gone, no extra Reserve for B's silent runner,
// one Start per attempt, and never more than six live.
func TestCriterion1_CoordinatorSide_TC1230_13(t *testing.T) {
	h := newHarness(t, 6, 6, privSet)
	h.pool.enforce, h.pool.cleanup = true, true
	h.pool.start = func(id string) (error, bool) {
		if id == "att-006" { // F
			return refuse("start", "node_refused"), false
		}
		return nil, true
	}
	h.s.Observe(privSet.Key, ghStats(7, 0, 0))
	h.cycle()
	if got := h.reserves(); len(got) != 6 {
		t.Fatalf("%d Reserves, want 6: %v", len(got), h.calls)
	}
	if got := h.retires(); len(got) != 0 {
		t.Fatalf("retired %v", got)
	}
	if n := h.count("Release att-006"); n != 1 {
		t.Fatalf("F released %d times, want 1", n)
	}
	// A to E start. GitHub runs five jobs: A, C, D and E say so; B's
	// JobStarted never arrives, and the job B was launched for runs on D's
	// runner (no preassignment), so GitHub counts five busy runners.
	for i, id := range []string{"att-001", "att-002", "att-003", "att-004", "att-005"} {
		h.pool.setPhase(id, PhaseStarted, int64(101+i), "")
	}
	h.cycle()
	h.s.Observe(privSet.Key, ghStats(7, 5, 5, 101, 103, 104, 105))
	h.cycles(4)
	if got := h.reserves(); len(got) != 6 {
		t.Fatalf("a Reserve before F's cleanup, or for B's silent runner: %v", h.calls)
	}
	if got := h.retires(); len(got) != 0 {
		t.Fatalf("retired %v: B is busy by GitHub's count", got)
	}
	// F's cleanup is verified: the next snapshot no longer shows it.
	h.pool.cleaned("att-006")
	h.cycle()
	if got := h.reserves(); len(got) != 7 {
		t.Fatalf("%d Reserves after F's cleanup, want 7", len(got))
	}
	h.cycles(3)
	if got := h.reserves(); len(got) != 7 {
		t.Fatalf("%d Reserves, want 7: no extra for B's silent runner", len(got))
	}
	for id, n := range h.pool.starts {
		if n != 1 {
			t.Errorf("%s was started %d times", id, n)
		}
	}
	if len(h.pool.starts) != 7 {
		t.Errorf("%d attempts started, want 7", len(h.pool.starts))
	}
	if h.pool.maxLive > 6 {
		t.Fatalf("%d live at once, want at most 6", h.pool.maxLive)
	}
}
