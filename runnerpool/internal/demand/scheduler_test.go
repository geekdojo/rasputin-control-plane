package demand

import (
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolscope"
)

// TC-1225-01: demand comes from the statistics, never from counting
// messages: 60 assigned with only 50 JobAssigned entries is 60 Reserves,
// and a repeat with no entries adds none.
func TestScheduler_DemandFromStatistics_TC1225_01(t *testing.T) {
	h := newHarness(t, 100, 100, privSet)
	m := &scaleset.RunnerScaleSetMessage{MessageID: 1, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 60}}
	for i := 0; i < 50; i++ {
		m.JobAssignedMessages = append(m.JobAssignedMessages, &scaleset.JobAssigned{})
	}
	h.s.Observe(privSet.Key, m)
	h.cycle()
	if n := h.count("Reserve "); n != 60 {
		t.Fatalf("%d Reserve calls, want 60", n)
	}
	h.s.Observe(privSet.Key, &scaleset.RunnerScaleSetMessage{MessageID: 2, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 60}})
	h.cycle()
	if n := h.count("Reserve "); n != 60 {
		t.Fatalf("a message with no job entries and the same statistics made %d Reserves, want 60", n)
	}
}

// TC-1225-01: the need is capped by free.
func TestScheduler_DemandCappedByFree_TC1225_01(t *testing.T) {
	h := newHarness(t, 7, 100, privSet)
	h.assign(privSet.Key, 60)
	h.cycle()
	if n := h.count("Reserve "); n != 7 {
		t.Fatalf("%d Reserve calls, want 7 (the free boards)", n)
	}
}

// TC-1225-02: two organization sets with 3 jobs each under effective
// capacity 4: 4 Reserves, alternating in target order, private first.
func TestScheduler_RotationUnderOneCap_TC1225_02(t *testing.T) {
	h := newHarness(t, 4, 4, privSet, pubSet)
	h.assign(privSet.Key, 3)
	h.assign(pubSet.Key, 3)
	h.cycle()
	want := []string{privSet.Key, pubSet.Key, privSet.Key, pubSet.Key}
	if got := h.reserves(); !slices.Equal(got, want) {
		t.Fatalf("Reserve order %v, want %v", got, want)
	}
}

// TC-1225-03: three repository sets share the cap on reservations: live
// attempts never exceed 4 and each set gets at least one; the advertised
// values are recorded with no cap on their sum.
func TestScheduler_RepositorySetsShareCap_TC1225_03(t *testing.T) {
	h := newHarness(t, 4, 6, repoSet(1), repoSet(2), repoSet(3))
	for i := 1; i <= 3; i++ {
		h.assign(repoSet(i).Key, 3)
	}
	h.drain(4)
	if h.pool.maxLive > 4 {
		t.Fatalf("the ledger held %d live attempts, want at most 4", h.pool.maxLive)
	}
	for i := 1; i <= 3; i++ {
		if !slices.Contains(h.reserves(), repoSet(i).Key) {
			t.Errorf("%s got no Reserve", repoSet(i).Key)
		}
	}
	if n := h.count("Reserve "); n != 9 {
		t.Errorf("%d Reserves, want 9 (one per job)", n)
	}
	t.Logf("advertised per set: %v", h.pub)
}

// TC-1225-04: Eligible counts the pool's own reservations, so 3 busy of 6
// leaves 3 to reserve.
func TestScheduler_EligibleIncludesOwn_TC1225_04(t *testing.T) {
	h := newHarness(t, 6, 6, privSet)
	h.assign(privSet.Key, 3)
	h.cycle()
	h.startWorkers()
	if n := h.count("Reserve "); n != 3 {
		t.Fatalf("setup: %d Reserves, want 3", n)
	}
	h.assign(privSet.Key, 3)
	h.cycle()
	if n := h.count("Reserve "); n != 6 {
		t.Fatalf("%d Reserves after 3 more jobs, want 6", n)
	}
}

// TC-1225-05: unread or zero capacity takes no work, every set advertises 0
// and one WARN demand.capacity_unavailable is logged per change.
func TestScheduler_UnreadOrZeroCapacity_TC1225_05(t *testing.T) {
	cases := []struct {
		name string
		set  func(p *fakePool)
	}{
		{"transport", func(p *fakePool) { p.capErr = errTransport }},
		{"unbound", func(p *fakePool) { p.capErr = refuse("capacity", "unbound") }},
		{"paused", func(p *fakePool) { p.capErr = refuse("capacity", CodePaused) }},
		{"unsupported", func(p *fakePool) { p.capErr = refuse("capacity", CodeUnsupported) }},
		{"limit 0", func(p *fakePool) { p.capc.Limit = 0 }},
		{"eligible 0", func(p *fakePool) { p.capc.Eligible = 0 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, 4, 4, privSet, pubSet)
			c.set(h.pool)
			h.assign(privSet.Key, 2)
			h.assign(pubSet.Key, 2)
			h.cycle()
			h.cycle()
			if n := h.count("Reserve "); n != 0 {
				t.Fatalf("%d Reserves, want 0", n)
			}
			for _, k := range []string{privSet.Key, pubSet.Key} {
				if a, p := h.adv(k), h.lastPub(k); a != 0 || p != 0 {
					t.Errorf("%s advertises %d (published %d), want 0", k, a, p)
				}
			}
			if n := len(h.events("demand.capacity_unavailable")); n != 1 {
				t.Errorf("%d capacity_unavailable records over two rounds, want 1", n)
			}
			for _, r := range h.events("demand.capacity_unavailable") {
				if r.Level != slog.LevelWarn {
					t.Errorf("level %v, want WARN", r.Level)
				}
			}
		})
	}
	// One record per change: each of the six, then a usable capacity, then
	// the first again.
	h := newHarness(t, 4, 4, privSet)
	for _, c := range cases {
		h.pool.capErr, h.pool.capc = nil, Capacity{PoolID: "pool-1", Generation: 3, Limit: 4, Eligible: 4}
		c.set(h.pool)
		h.round()
		h.round()
	}
	h.pool.capErr, h.pool.capc = nil, Capacity{PoolID: "pool-1", Generation: 3, Limit: 4, Eligible: 4}
	h.round()
	cases[0].set(h.pool)
	h.round()
	if n := len(h.events("demand.capacity_unavailable")); n != 7 {
		t.Fatalf("%d records across 7 changes, want 7", n)
	}
}

// TC-1225-06: each set advertises occupied_s + max(free, need_s, 1); 0 when
// paused, at zero or unread capacity, with its session down, or latched.
// The value pushed at the end of each round equals Advertised.
func TestScheduler_Advertised_TC1225_06(t *testing.T) {
	check := func(t *testing.T, h *harness, priv, pub int) {
		t.Helper()
		if got := h.adv(privSet.Key); got != priv {
			t.Errorf("private advertises %d, want %d", got, priv)
		}
		if got := h.adv(pubSet.Key); got != pub {
			t.Errorf("public advertises %d, want %d", got, pub)
		}
		h.round()
		if h.lastPub(privSet.Key) != h.adv(privSet.Key) || h.lastPub(pubSet.Key) != h.adv(pubSet.Key) {
			t.Errorf("published %d/%d, Advertised %d/%d", h.lastPub(privSet.Key), h.lastPub(pubSet.Key), h.adv(privSet.Key), h.adv(pubSet.Key))
		}
	}
	busyPrivate := func(t *testing.T, limit int) *harness {
		h := newHarness(t, limit, limit, privSet, pubSet)
		h.assign(privSet.Key, 1)
		h.cycle()
		h.startWorkers()
		return h
	}
	t.Run("a", func(t *testing.T) { check(t, busyPrivate(t, 4), 4, 3) })
	t.Run("b", func(t *testing.T) { check(t, busyPrivate(t, 1), 2, 1) })
	t.Run("c", func(t *testing.T) {
		h := busyPrivate(t, 1)
		h.assign(privSet.Key, 2)
		check(t, h, 3, 1)
	})
	t.Run("d", func(t *testing.T) {
		h := busyPrivate(t, 1)
		h.assign(pubSet.Key, 1)
		check(t, h, 2, 1)
		h.assign(pubSet.Key, 1)
		check(t, h, 2, 2)
		for i := 0; i < 3; i++ {
			h.round()
		}
		check(t, h, 2, 2)
	})
	t.Run("e", func(t *testing.T) {
		h := newHarness(t, 2, 2, privSet, pubSet)
		h.assign(privSet.Key, 1)
		h.cycle()
		if a := h.attempt("att-001"); a == nil || a.phase != PhaseStarting {
			t.Fatalf("setup: attempt %+v, want starting", a)
		}
		check(t, h, 2, 1)
	})
	t.Run("f", func(t *testing.T) {
		h := newHarness(t, 3, 3, privSet, pubSet)
		h.assign(privSet.Key, 2)
		h.assign(pubSet.Key, 1)
		h.cycle()
		h.startWorkers()
		h.pool.capc.Limit = 1
		mark := h.count("Reserve ")
		check(t, h, 3, 2)
		if h.count("Reserve ") != mark {
			t.Error("a Reserve was made above the lowered limit")
		}
	})
	for _, v := range []string{"limit 0", "paused"} {
		t.Run("g "+v, func(t *testing.T) {
			h := busyPrivate(t, 1)
			h.assign(pubSet.Key, 1)
			if v == "limit 0" {
				h.pool.capc.Limit = 0
			} else {
				h.pool.capErr = refuse("capacity", CodePaused)
			}
			h.round()
			check(t, h, 0, 0)
		})
	}
	for _, v := range []string{"eligible 0", "unread"} {
		t.Run("h "+v, func(t *testing.T) {
			h := busyPrivate(t, 2)
			if v == "eligible 0" {
				h.pool.capc.Eligible = 0
			} else {
				h.pool.capErr = errTransport
			}
			h.round()
			check(t, h, 0, 0)
		})
	}
	t.Run("h session down", func(t *testing.T) {
		h := busyPrivate(t, 2)
		h.s.SetSession(pubSet.Key, false)
		if h.lastPub(pubSet.Key) != 0 {
			t.Error("a session going down was not published at once")
		}
		check(t, h, 1+1, 0)
	})
	t.Run("h latched", func(t *testing.T) {
		h := busyPrivate(t, 2)
		h.adm.err = errScopeChanged()
		h.assign(pubSet.Key, 1)
		h.round()
		check(t, h, 0, 0)
	})
}

// TC-1225-15: a killed worker whose job is still counted running and busy
// is released, and its set gets no new Reserve until the statistics drop
// the job.
func TestScheduler_NoRelaunchForKilledWorker_TC1225_15(t *testing.T) {
	h := newHarness(t, 2, 2, privSet)
	h.assign(privSet.Key, 1)
	h.cycle()
	h.startWorkers()
	id := h.pool.ids(PhaseStarted)[0]
	if !h.attempt(id).seenBusy {
		t.Fatal("setup: the attempt was not seen busy")
	}
	// Killed: the row exits; GitHub still shows the job running.
	h.pool.setPhase(id, PhaseExited, 0, "")
	h.s.Observe(privSet.Key, h.msg(privSet.Key))
	h.cycle()
	h.cycle()
	if n := h.count("Reserve "); n != 1 {
		t.Fatalf("%d Reserves, want 1: the killed worker was relaunched", n)
	}
	if h.count("Release "+id) != 1 {
		t.Fatalf("the exited attempt was not released: %v", h.calls)
	}
}

// TC-1225-17: the same message observed twice leaves the state identical
// and launches nothing more; a nil message (a 202) keeps the statistics and
// still asks for a round.
func TestScheduler_DuplicateAndEmpty_TC1225_17(t *testing.T) {
	h := newHarness(t, 4, 4, privSet)
	m := h.msg(privSet.Key)
	h.gh[privSet.Key].waiting = 2
	m.Statistics = h.stats(privSet.Key)
	h.s.Observe(privSet.Key, m)
	h.cycle()
	before := fmt.Sprint(*h.s.byKey[privSet.Key].stats, h.occupied(), h.count("Reserve "))
	h.s.Observe(privSet.Key, m)
	h.cycle()
	after := fmt.Sprint(*h.s.byKey[privSet.Key].stats, h.occupied(), h.count("Reserve "))
	if before != after {
		t.Fatalf("a duplicate changed the state: %s then %s", before, after)
	}
	<-h.s.kick // drain
	rounds := h.s.rounds
	h.s.Observe(privSet.Key, nil)
	select {
	case <-h.s.kick:
	default:
		t.Fatal("a nil message did not ask for a round")
	}
	h.round()
	if h.s.rounds != rounds+1 {
		t.Fatal("no round ran")
	}
	if got := *h.s.byKey[privSet.Key].stats; got.TotalAssignedJobs != 2 {
		t.Fatalf("a nil message changed the cached statistics: %+v", got)
	}
	h.s.Observe(privSet.Key, &scaleset.RunnerScaleSetMessage{MessageID: 9})
	if got := *h.s.byKey[privSet.Key].stats; got.TotalAssignedJobs != 2 {
		t.Fatalf("a message with nil Statistics changed the cached ones: %+v", got)
	}
}

// TC-1225-18: 20 jobs at capacity 2: 2 reservations, then exactly 1 more
// after each exit and release, with the live count at 2 or less.
func TestScheduler_Burst_TC1225_18(t *testing.T) {
	h := newHarness(t, 2, 2, privSet)
	h.assign(privSet.Key, 20)
	h.cycle()
	if n := h.count("Reserve "); n != 2 {
		t.Fatalf("%d Reserves at first, want 2", n)
	}
	h.startWorkers()
	for i := 1; i <= 18; i++ {
		h.exit(h.pool.ids(PhaseStarted)[0])
		h.cycle()
		if n := h.count("Reserve "); n != 2+i {
			t.Fatalf("after exit %d: %d Reserves, want %d", i, n, 2+i)
		}
		h.startWorkers()
		if h.pool.live() > 2 || h.occupied() > 2 {
			t.Fatalf("live %d / %d, want at most 2", h.pool.live(), h.occupied())
		}
	}
	h.drain(2)
	if n := h.count("Reserve "); n != 20 {
		t.Fatalf("%d Reserves in all, want 20", n)
	}
}

// TC-1225-19: JobStarted for an unknown runner changes nothing; for a known
// one it marks it busy; JobCompleted marks it done; a cancelled assignment
// (runner ID 0) changes no attempt.
func TestScheduler_JobMessages_TC1225_19(t *testing.T) {
	h := newHarness(t, 2, 2, privSet)
	h.gh[privSet.Key].waiting = 1
	h.s.Observe(privSet.Key, h.msg(privSet.Key))
	h.cycle()
	id := h.pool.ids("")[0]
	h.pool.setPhase(id, PhaseStarted, 555, "")
	h.cycle()
	state := func() string { a := h.attempt(id); return fmt.Sprint(a.seenBusy, a.completed) }
	h.s.Observe(privSet.Key, &scaleset.RunnerScaleSetMessage{MessageID: 50, JobStartedMessages: []*scaleset.JobStarted{{RunnerID: 999}}})
	if state() != "false false" {
		t.Fatalf("JobStarted for an unknown runner changed the attempt: %s", state())
	}
	h.s.Observe(privSet.Key, &scaleset.RunnerScaleSetMessage{MessageID: 51, JobCompletedMessages: []*scaleset.JobCompleted{{Result: "canceled", RunnerID: 0}}})
	if state() != "false false" {
		t.Fatalf("a cancelled assignment changed the attempt: %s", state())
	}
	h.s.Observe(privSet.Key, &scaleset.RunnerScaleSetMessage{MessageID: 52, JobStartedMessages: []*scaleset.JobStarted{{RunnerID: 555}}})
	if state() != "true false" {
		t.Fatalf("JobStarted for the known runner: %s, want busy", state())
	}
	h.s.Observe(privSet.Key, &scaleset.RunnerScaleSetMessage{MessageID: 53, JobCompletedMessages: []*scaleset.JobCompleted{{Result: "succeeded", RunnerID: 555}}})
	if state() != "true true" {
		t.Fatalf("JobCompleted for the known runner: %s, want done", state())
	}
	// A message for a key no set has is ignored.
	h.s.Observe("group:404", h.msg(privSet.Key))
}

// TC-1225-43: the scheduler holds the cap with a ledger that never refuses
// at_limit, while the advertised sum exceeds it.
func TestScheduler_CapWithoutLedger_TC1225_43(t *testing.T) {
	h := newHarness(t, 2, 3, privSet, pubSet)
	h.assign(privSet.Key, 50)
	h.assign(pubSet.Key, 50)
	sumAbove := false
	for i := 0; i < 40; i++ {
		h.cycle()
		h.startWorkers()
		if h.pool.live() > 2 || h.occupied() > 2 {
			t.Fatalf("live %d / %d after round %d, want at most 2", h.pool.live(), h.occupied(), i)
		}
		if h.adv(privSet.Key)+h.adv(pubSet.Key) > 2 {
			sumAbove = true
		}
		h.exit(h.pool.ids(PhaseStarted)[0])
	}
	if h.pool.maxLive > 2 {
		t.Fatalf("the ledger held %d at once, want at most 2", h.pool.maxLive)
	}
	if !sumAbove {
		t.Fatal("the advertised sum never exceeded the limit")
	}
}

// TC-1225-44: the ledger's at_limit ends the round with no Start and
// nothing counted, logged at DEBUG; after a lost Reserve and an at_limit in
// the same window, the live count after the next snapshot is the ledger's.
func TestScheduler_LedgerAtLimit_TC1225_44(t *testing.T) {
	h := newHarness(t, 2, 2, privSet)
	h.pool.reserve = func(string) (error, bool) { return refuse("reserve", CodeAtLimit), false }
	h.assign(privSet.Key, 3)
	h.cycle()
	if got := h.callsSince(0); !slices.Equal(got[len(got)-2:], []string{"Admit", "Reserve group:7"}) || h.count("Reserve ") != 1 || h.count("Start ") != 0 {
		t.Fatalf("calls %v, want the round to end at the refused Reserve", got)
	}
	if h.occupied() != 0 {
		t.Fatalf("a refused Reserve was counted: %d", h.occupied())
	}
	recs := h.events("demand.reserve_refused")
	if len(recs) != 1 || recs[0].Level != slog.LevelDebug {
		t.Fatalf("records %v, want one DEBUG", recs)
	}

	h = newHarness(t, 1, 1, privSet)
	h.pool.enforce = true
	first := true
	h.pool.reserve = func(string) (error, bool) {
		if first {
			first = false
			return errTransport, true // the ledger reserved; the reply was lost
		}
		return nil, true
	}
	h.assign(privSet.Key, 2)
	h.cycle()
	h.round() // a second Reserve in the same window: at_limit
	if h.count("Reserve ") != 2 || h.pool.live() != 1 {
		t.Fatalf("setup: %d Reserves, ledger live %d", h.count("Reserve "), h.pool.live())
	}
	h.cycle()
	if h.occupied() != h.pool.live() {
		t.Fatalf("live count %d after the snapshot, ledger %d", h.occupied(), h.pool.live())
	}
}

// TC-1225-45: at limit 1 with five jobs across two sets, exactly five
// attempts with one Start each, never more than one live, each reserved
// only after the previous one was released.
func TestScheduler_ExtraJobsWait_TC1225_45(t *testing.T) {
	h := newHarness(t, 1, 1, privSet, pubSet)
	h.assign(privSet.Key, 3)
	h.assign(pubSet.Key, 2)
	h.drain(1)
	if r, s := h.count("Reserve "), h.count("Start "); r != 5 || s != 5 {
		t.Fatalf("%d Reserves and %d Starts, want 5 and 5", r, s)
	}
	for id, n := range h.pool.starts {
		if n != 1 {
			t.Errorf("%s was started %d times", id, n)
		}
	}
	reserved := 0
	for _, c := range h.calls {
		switch {
		case len(c) > 8 && c[:8] == "Reserve ":
			if reserved > 0 {
				t.Fatalf("a Reserve while another attempt was live: %v", h.calls)
			}
			reserved++
		case len(c) > 8 && c[:8] == "Release ":
			reserved--
		}
	}
	if h.pool.maxLive > 1 {
		t.Fatalf("%d live at once", h.pool.maxLive)
	}
}

// TC-1225-46, F-1225-28: a set whose Reserve is always refused for its own
// target (forbidden) never holds the rotation: the healthy set with waiting
// jobs gets every free board, in the same round as the refusal. A pool-wide
// refusal (at_limit) still ends the round with no further Reserve.
func TestScheduler_RefusedSetNotStarving_TC1225_46(t *testing.T) {
	h := newHarness(t, 2, 2, privSet, pubSet)
	a, b := privSet.Key, pubSet.Key
	h.pool.reserve = func(key string) (error, bool) {
		if key == b {
			return refuse("reserve", "forbidden"), false
		}
		return nil, true
	}
	h.assign(b, 1)
	h.assign(a, 2)
	h.cycle()
	if got := h.reserves(); !slices.Equal(got, []string{a, b, a}) {
		t.Fatalf("reserves %v, want [A B A]: the refused set passed over, not ending the round", got)
	}
	h.startWorkers()
	// Each time one of A's boards frees (A always has another job waiting),
	// the rotation's pointer sits on A, so B is tried first, refused, and A
	// still gets the board in that round.
	for i := 0; i < 5; i++ {
		h.exit(h.pool.ids(PhaseStarted)[0])
		h.assign(a, 1)
		mark := len(h.calls)
		h.cycle()
		var got []string
		for _, c := range h.callsSince(mark) {
			if k, ok := strings.CutPrefix(c, "Reserve "); ok {
				got = append(got, k)
			}
		}
		if !slices.Equal(got, []string{b, a}) {
			t.Fatalf("free board %d: reserves %v, want [B A]", i, got)
		}
		h.startWorkers()
	}
	if r := h.events("demand.reserve_refused"); len(r) != 6 || r[0].Level != slog.LevelWarn {
		t.Fatalf("%d reserve_refused records, want one WARN per refusal (6)", len(r))
	}

	// A pool-wide refusal ends the round: B is not tried after A's at_limit.
	h = newHarness(t, 2, 2, privSet, pubSet)
	h.pool.reserve = func(string) (error, bool) { return refuse("reserve", CodeAtLimit), false }
	h.assign(a, 1)
	h.assign(b, 1)
	h.cycle()
	if got := h.reserves(); !slices.Equal(got, []string{a}) {
		t.Fatalf("reserves %v, want only A's: at_limit ends the round", got)
	}
}

// TC-1225-46: no set starves while another is always busy.
func TestScheduler_NoStarvation_TC1225_46(t *testing.T) {
	h := newHarness(t, 1, 1, privSet, pubSet)
	a, b := privSet.Key, pubSet.Key
	h.assign(a, 3)
	h.cycle()
	h.startWorkers()
	if h.adv(b) != 1 || h.adv(a) != 3 {
		t.Fatalf("at free 0: A %d, B %d; want 3 and 1", h.adv(a), h.adv(b))
	}
	h.assign(b, 1)
	for i := 0; i < 3; i++ {
		h.round()
		if h.adv(b) != 1 {
			t.Fatalf("round %d: B advertises %d, want 1", i, h.adv(b))
		}
	}
	h.exit(h.pool.ids(PhaseStarted)[0])
	h.assign(a, 1) // A keeps 2 waiting
	h.cycle()
	if r := h.reserves(); r[len(r)-1] != b {
		t.Fatalf("after A's board freed the next Reserve was %v, want B's", r)
	}
	h.startWorkers()

	// B has a new job; its need reads 0 at the moment the board frees (a
	// GitHub cancel before the re-assignment), then 1 on the next message.
	h.exit(h.pool.ids(PhaseStarted)[0]) // B's worker
	h.cycle()                           // the grant goes to A
	h.startWorkers()
	h.gh[b].waiting = 0
	h.s.Observe(b, &scaleset.RunnerScaleSetMessage{MessageID: 900, Statistics: h.stats(b),
		JobCompletedMessages: []*scaleset.JobCompleted{{Result: "canceled"}}})
	h.exit(h.pool.ids(PhaseStarted)[0]) // A's board frees at B's zero-need moment
	h.assign(a, 1)
	h.cycle()
	h.startWorkers()
	h.assign(b, 1) // re-assigned
	h.exit(h.pool.ids(PhaseStarted)[0])
	h.assign(a, 1)
	h.cycle()
	r := h.reserves()
	want := []string{a, b, a, a, b}
	if !slices.Equal(r, want) {
		t.Fatalf("grants %v, want %v (B within one more grant to A)", r, want)
	}
}

// TC-1225-46: with three repository sets, the third waiting and the other
// two always waiting, its Reserve comes within 2 grants to others, and
// within 4 when a zero-need moment falls on a freed board.
func TestScheduler_NoStarvationThreeSets_TC1225_46(t *testing.T) {
	for _, zero := range []bool{false, true} {
		t.Run(fmt.Sprint("zero-need ", zero), func(t *testing.T) {
			r1, r2, r3 := repoSet(1), repoSet(2), repoSet(3)
			h := newHarness(t, 1, 1, r1, r2, r3)
			h.assign(r1.Key, 2)
			h.assign(r2.Key, 2)
			h.assign(r3.Key, 1)
			others := 0
			for grant := 0; grant < 10; grant++ {
				if zero && grant == 2 {
					h.gh[r3.Key].waiting = 0
					h.s.Observe(r3.Key, h.msg(r3.Key))
				}
				if zero && grant == 3 {
					h.assign(r3.Key, 1)
				}
				h.cycle()
				r := h.reserves()
				last := r[len(r)-1]
				if last == r3.Key {
					break
				}
				others++
				h.startWorkers()
				h.exit(h.pool.ids(PhaseStarted)[0])
				h.assign(last, 1) // keep it waiting
			}
			limit := 2
			if zero {
				limit = 4
			}
			if others > limit {
				t.Fatalf("R3 waited %d grants to others, want at most %d: %v", others, limit, h.reserves())
			}
		})
	}
}

// TC-1225-51: with both sets waiting, freed boards alternate A, B, A, B
// starting with A; with A refilled they keep alternating; three repository
// sets rotate R1, R2, R3.
func TestScheduler_BothWaitingAlternate_TC1225_51(t *testing.T) {
	a, b := privSet.Key, pubSet.Key
	h := newHarness(t, 1, 1, privSet, pubSet)
	h.assign(a, 2)
	h.assign(b, 2)
	h.drain(1)
	if got, want := h.reserves(), []string{a, b, a, b}; !slices.Equal(got, want) {
		t.Fatalf("grants %v, want %v", got, want)
	}

	h = newHarness(t, 1, 1, privSet, pubSet)
	h.assign(a, 2)
	h.assign(b, 2)
	for i := 0; i < 6; i++ {
		h.cycle()
		h.startWorkers()
		if r := h.reserves(); r[len(r)-1] == a {
			h.assign(a, 1)
		}
		h.exit(h.pool.ids(PhaseStarted)[0])
	}
	h.cycle()
	if got, want := h.reserves()[:5], []string{a, b, a, b, a}; !slices.Equal(got, want) {
		t.Fatalf("grants %v, want %v first", h.reserves(), want)
	}
	if h.pool.maxLive > 1 {
		t.Fatalf("%d live at once", h.pool.maxLive)
	}

	r1, r2, r3 := repoSet(1), repoSet(2), repoSet(3)
	h = newHarness(t, 1, 1, r1, r2, r3)
	for _, s := range []string{r1.Key, r2.Key, r3.Key} {
		h.assign(s, 2)
	}
	h.drain(1)
	if got, want := h.reserves(), []string{r1.Key, r2.Key, r3.Key, r1.Key, r2.Key, r3.Key}; !slices.Equal(got, want) {
		t.Fatalf("grants %v, want %v", got, want)
	}
}

// TC-1225-52: a paused limit advertises 0 on every set, below a busy
// attempt's occupancy, takes no work and leaves the busy attempt alone;
// after it lifts, the formula returns and B gets the next Reserve.
func TestScheduler_PausedLimit_TC1225_52(t *testing.T) {
	for _, v := range []string{"limit 0", "paused"} {
		t.Run(v, func(t *testing.T) {
			a, b := privSet.Key, pubSet.Key
			h := newHarness(t, 1, 1, privSet, pubSet)
			h.assign(a, 1)
			h.cycle()
			h.startWorkers()
			h.assign(b, 1)
			if h.adv(b) != 1 {
				t.Fatalf("setup: B advertises %d", h.adv(b))
			}
			aID := h.pool.ids(PhaseStarted)[0]
			mark := len(h.calls)
			if v == "limit 0" {
				h.pool.capc.Limit = 0
			} else {
				h.pool.capErr = refuse("capacity", CodePaused)
			}
			h.cycle()
			h.cycle()
			if h.adv(a) != 0 || h.adv(b) != 0 || h.lastPub(a) != 0 || h.lastPub(b) != 0 {
				t.Fatalf("paused: A %d, B %d; want 0 and 0", h.adv(a), h.adv(b))
			}
			for _, c := range h.callsSince(mark) {
				if c != "Capacity" {
					t.Fatalf("paused made %q", c)
				}
			}
			h.pool.capc.Limit, h.pool.capErr = 1, nil
			h.exit(aID)
			h.assign(b, 0)
			h.cycle()
			if r := h.reserves(); r[len(r)-1] != b {
				t.Fatalf("after the pause the next Reserve was %v, want B's", r)
			}
			if got := h.adv(b); got != 1+max(0, 0, 1) {
				t.Fatalf("B advertises %d after the pause, want 2", got)
			}
		})
	}
}

// TC-1225-53: GitHub's cancel-and-reassign pair keeps the waiting set's
// slot and makes no Pool call beyond Capacity.
func TestScheduler_CancelReassignMoment_TC1225_53(t *testing.T) {
	a, b := privSet.Key, pubSet.Key
	h := newHarness(t, 1, 1, privSet, pubSet)
	h.assign(a, 1)
	h.cycle()
	h.startWorkers()
	h.assign(b, 1)
	if h.adv(b) != 1 {
		t.Fatalf("setup: B advertises %d", h.adv(b))
	}
	snapshot := func() string {
		h.s.mu.Lock()
		defer h.s.mu.Unlock()
		out := ""
		for _, at := range h.s.sortedLocked() {
			out += fmt.Sprintf("%+v;", *at)
		}
		return out
	}
	before, mark := snapshot(), len(h.calls)
	h.s.Observe(b, &scaleset.RunnerScaleSetMessage{MessageID: 700, Statistics: &scaleset.RunnerScaleSetStatistic{},
		JobCompletedMessages: []*scaleset.JobCompleted{{Result: "canceled", RunnerID: 0}}})
	h.round()
	if h.adv(b) != 1 {
		t.Fatalf("after the cancel B advertises %d, want 1", h.adv(b))
	}
	h.s.Observe(b, &scaleset.RunnerScaleSetMessage{MessageID: 701, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 1},
		JobAssignedMessages: []*scaleset.JobAssigned{{}}})
	h.round()
	if h.adv(b) != 1 {
		t.Fatalf("after the re-assignment B advertises %d, want 1", h.adv(b))
	}
	for _, c := range h.callsSince(mark) {
		if c != "Capacity" {
			t.Fatalf("the pair made %q", c)
		}
	}
	if snapshot() != before {
		t.Fatal("the pair changed an attempt")
	}
}

// NewScheduler refuses a missing collaborator or a bad set list.
func TestNewScheduler_Refuses(t *testing.T) {
	h := newHarness(t, 1, 1, privSet)
	ok := Deps{Pool: h.pool, Admitter: h.adm, Sets: []poolscope.OwnedSet{privSet}, Clock: &fakeClock{}, Log: slog.New(slog.DiscardHandler)}
	bad := []func(d *Deps){
		func(d *Deps) { d.Pool = nil }, func(d *Deps) { d.Admitter = nil }, func(d *Deps) { d.Sets = nil },
		func(d *Deps) { d.Clock = nil }, func(d *Deps) { d.Log = nil },
		func(d *Deps) { d.Sets = []poolscope.OwnedSet{privSet, privSet} },
	}
	for i, f := range bad {
		d := ok
		f(&d)
		if _, err := NewScheduler(d); err == nil {
			t.Errorf("case %d: NewScheduler accepted it", i)
		}
	}
	if _, err := NewScheduler(ok); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(h.s.Advertised("nope"), 0) {
		t.Fatal("an unknown key advertises")
	}
}
