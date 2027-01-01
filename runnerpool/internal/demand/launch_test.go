package demand

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
)

// TC-1225-08: exactly one Admit precedes each Reserve; an Admit transport
// error makes no Reserve and no Retire and ends the round.
func TestScheduler_AdmitBeforeEveryLaunch_TC1225_08(t *testing.T) {
	h := newHarness(t, 3, 3, privSet)
	h.assign(privSet.Key, 3)
	h.cycle()
	var seq []string
	for _, c := range h.calls {
		if c == "Admit" || strings.HasPrefix(c, "Reserve ") {
			seq = append(seq, strings.Fields(c)[0])
		}
	}
	if want := []string{"Admit", "Reserve", "Admit", "Reserve", "Admit", "Reserve"}; !slices.Equal(seq, want) {
		t.Fatalf("calls %v, want %v", seq, want)
	}

	h = newHarness(t, 3, 3, privSet)
	h.assign(privSet.Key, 1)
	h.cycle()
	h.startWorkers()
	h.adm.err = fmt.Errorf("poolscope: admission refused: %w", errTransport)
	h.assign(privSet.Key, 2)
	mark := len(h.calls)
	h.cycle()
	if got := h.callsSince(mark); !slices.Equal(got, []string{"Capacity", "Admit"}) {
		t.Fatalf("calls %v, want the round to end at Admit", got)
	}
}

// scopeSetup builds TC-1225-09's attempts: A started and not seen busy, B
// started and seen busy, C reserved (its Start reply lost, no snapshot yet),
// D starting; with one board free.
func scopeSetup(t *testing.T) (h *harness, a, b, c, d string) {
	h = newHarness(t, 5, 5, privSet)
	h.assign(privSet.Key, 2)
	h.cycle()
	h.startWorkers() // both take a job: seen busy
	ids := h.pool.ids(PhaseStarted)
	a, b = ids[0], ids[1]
	// A's job was cancelled before it began: not seen busy.
	h.attempt(a).seenBusy = false
	h.gh[privSet.Key].waiting = 2
	h.s.Observe(privSet.Key, h.msg(privSet.Key))
	h.pool.start = func(string) (error, bool) { return errTransport, false }
	h.round() // C: Reserve, then a lost Start; the round ends
	h.pool.start = nil
	h.round() // D: Reserve, accepted Start
	c, d = "att-003", "att-004"
	h.pool.setPhase(d, PhaseStarting, 0, "")
	if h.attempt(c).phase != PhaseReserved || h.attempt(d).phase != PhaseStarting {
		t.Fatalf("setup: C %+v, D %+v", h.attempt(c), h.attempt(d))
	}
	return h, a, b, c, d
}

// TC-1225-09: on a scope refusal, Retire goes only through the Pool and
// only to A (started, not seen busy); B (busy) never; C (reserved) is
// released; D (starting) waits, then is retired once started and not busy,
// or released once start_refused. No new Reserve follows; a Retire refused
// with conflict stays counted and is not retried.
func TestScheduler_ScopeRefusal_TC1225_09(t *testing.T) {
	for _, refusal := range []error{errScopeChanged(), fmt.Errorf("poolscope: admission refused: %w",
		&ghclient.RelayError{Status: 403, Code: "other_scope", CorrelationID: "C1"})} {
		for _, dEnd := range []string{PhaseStarted, PhaseStartRefused} {
			t.Run(fmt.Sprintf("%T/%s", refusal, dEnd), func(t *testing.T) {
				h, a, b, c, d := scopeSetup(t)
				h.adm.err = refusal
				h.assign(privSet.Key, 1)
				mark := len(h.calls)
				h.round()
				got := h.callsSince(mark)
				if !slices.Contains(got, "Retire "+a) || slices.Contains(got, "Retire "+b) || slices.Contains(got, "Retire "+c) ||
					!slices.Contains(got, "Release "+c) || slices.ContainsFunc(got, func(s string) bool { return strings.HasSuffix(s, " "+d) }) ||
					slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "Reserve ") }) {
					t.Fatalf("calls %v: want Retire A, Release C, nothing for B or D, no Reserve", got)
				}
				mark = len(h.calls)
				h.pool.setPhase(d, dEnd, 901, "node_refused")
				h.cycle()
				got = h.callsSince(mark)
				want := "Retire " + d
				if dEnd == PhaseStartRefused {
					want = "Release " + d
				}
				if !slices.Contains(got, want) || slices.Contains(got, "Retire "+b) {
					t.Fatalf("after D settled: %v, want %q", got, want)
				}
			})
		}
	}
	h, a, _, _, _ := scopeSetup(t)
	h.pool.retire = func(string) (error, bool) { return refuse("retire", CodeConflict), false }
	h.adm.err = errScopeChanged()
	h.assign(privSet.Key, 1)
	h.round()
	h.cycle()
	h.round()
	if n := h.count("Retire " + a); n != 1 {
		t.Fatalf("Retire(A) called %d times, want 1", n)
	}
	if at := h.attempt(a); at == nil || at.phase == PhaseReleased {
		t.Fatal("A stopped being counted after the refused Retire")
	}
	if len(h.events("demand.retire_refused")) != 1 {
		t.Fatal("no retire_refused record")
	}
}

// startRefusedLevels is the plan's table for codes in a snapshot.
var startRefusedLevels = map[string]slog.Level{
	"malformed": slog.LevelWarn, "other_scope": slog.LevelWarn, "duplicate": slog.LevelWarn, "unbound": slog.LevelWarn,
	"github_unavailable": slog.LevelError, "not_ephemeral": slog.LevelWarn, "agent_unavailable": slog.LevelError,
	"node_refused": slog.LevelError, "cleanup_failed": slog.LevelError,
}

// TC-1225-10: an accepted start counts as starting until a snapshot; started
// adopts the runner and scale set IDs; start_refused with each code releases
// the attempt, logged at its level, and the next launch is a new Admit and
// Reserve with a new attempt ID.
func TestScheduler_AsyncStart_TC1225_10(t *testing.T) {
	h := newHarness(t, 1, 1, privSet)
	h.assign(privSet.Key, 1)
	h.cycle()
	if a := h.attempt("att-001"); a == nil || a.phase != PhaseStarting || h.occupied() != 1 {
		t.Fatalf("after the accepted start: %+v, occupied %d", a, h.occupied())
	}
	h.pool.setPhase("att-001", PhaseStarted, 4242, "")
	h.cycle()
	if a := h.attempt("att-001"); a.runnerID != 4242 || a.scaleSetID != 11 {
		t.Fatalf("started not adopted: %+v", a)
	}
	for code, lvl := range startRefusedLevels {
		t.Run(code, func(t *testing.T) {
			h := newHarness(t, 1, 1, privSet)
			h.assign(privSet.Key, 1)
			h.cycle()
			h.pool.setPhase("att-001", PhaseStartRefused, 0, code)
			mark := len(h.calls)
			h.cycle()
			got := h.callsSince(mark)
			if want := []string{"Capacity", "Release att-001", "Admit", "Reserve group:7", "Start att-002"}; !slices.Equal(got, want) {
				t.Fatalf("calls %v, want %v", got, want)
			}
			recs := h.events("demand.start_refused")
			if len(recs) != 1 || recs[0].Level != lvl {
				t.Fatalf("records %v, want one at %v", recs, lvl)
			}
			if c, _ := logkittest.Attr(recs[0], "code"); c != code {
				t.Fatalf("code %q, want %q", c, code)
			}
			for id, n := range h.pool.starts {
				if n != 1 {
					t.Fatalf("%s started %d times", id, n)
				}
			}
		})
	}
}

// TC-1225-11: a synchronous Start refusal releases the attempt at once and
// ends the round; after stale_generation the next call is Capacity; the
// next fact starts a new attempt.
func TestScheduler_SyncStartRefusal_TC1225_11(t *testing.T) {
	for _, code := range []string{CodeStaleGeneration, CodeConflict, "invalid", "forbidden", CodeUnsupported, CodeUnavailable} {
		t.Run(code, func(t *testing.T) {
			h := newHarness(t, 2, 2, privSet)
			refused := false
			h.pool.start = func(string) (error, bool) {
				if refused {
					return nil, true
				}
				refused = true
				return refuse("start", code), false
			}
			h.assign(privSet.Key, 2)
			h.cycle()
			got := h.calls[len(h.calls)-3:]
			if want := []string{"Reserve group:7", "Start att-001", "Release att-001"}; !slices.Equal(got, want) {
				t.Fatalf("calls end %v, want %v and nothing after", h.calls, want)
			}
			mark := len(h.calls)
			h.round()
			got = h.callsSince(mark)
			if got[0] != "Capacity" || !slices.Contains(got, "Start att-002") {
				t.Fatalf("next round %v, want Capacity first and a new attempt", got)
			}
			lvl := slog.LevelWarn
			if code == CodeUnavailable {
				lvl = slog.LevelError
			}
			if r := h.events("demand.start_refused"); len(r) != 1 || r[0].Level != lvl {
				t.Fatalf("records %v, want one at %v", r, lvl)
			}
		})
	}
}

// TC-1225-50: any other Start refusal, including a code the coordinator
// does not know, releases and spends the attempt; the live count drops once
// Release answers.
func TestScheduler_AnyStartRefusal_TC1225_50(t *testing.T) {
	for _, code := range []string{CodePaused, CodeNotFound, "unbound", "other_scope", "unsupported_version", "brand_new_code"} {
		t.Run(code, func(t *testing.T) {
			h := newHarness(t, 1, 1, privSet)
			h.pool.start = func(string) (error, bool) { return refuse("start", code), false }
			h.assign(privSet.Key, 1)
			h.cycle()
			if got := h.calls[len(h.calls)-2:]; !slices.Equal(got, []string{"Start att-001", "Release att-001"}) {
				t.Fatalf("calls %v, want Release after the refused Start", h.calls)
			}
			if h.occupied() != 0 {
				t.Fatalf("occupied %d after Release answered, want 0", h.occupied())
			}
		})
	}
}

// TC-1225-11 and TC-1225-14, F-1225-25: a Start refused as unavailable
// whose Release then fails (both mean the api's ledger is down) keeps the
// attempt counted, and every later snapshot retries the Release until one
// takes; only then is the board free for the next job. At limit 1 a lost
// retry would stall the whole pool. A later snapshot that still shows the
// row reserved is released again: the retry ends on the ledger's word, not
// on an ok reply alone.
func TestScheduler_StartRefusalReleaseRetried_TC1225_11(t *testing.T) {
	h := newHarness(t, 1, 1, privSet)
	h.pool.start = func(id string) (error, bool) {
		if id == "att-001" {
			return refuse("start", CodeUnavailable), false
		}
		return nil, true
	}
	fails := []error{errTransport, refuse("release", CodeUnavailable), errTransport}
	h.pool.release = func(string) (error, bool) {
		if len(fails) > 0 {
			err := fails[0]
			fails = fails[1:]
			return err, false
		}
		return nil, true
	}
	h.assign(privSet.Key, 2)
	h.cycle()
	if got := h.calls[len(h.calls)-3:]; !slices.Equal(got, []string{"Reserve group:7", "Start att-001", "Release att-001"}) {
		t.Fatalf("calls %v, want the refused Start then its Release", h.calls)
	}
	for i := 0; i < 2; i++ {
		h.cycle()
		if h.occupied() != 1 || h.pool.live() != 1 {
			t.Fatalf("after failed Release %d: occupied %d, ledger %d, want 1 and 1", i+1, h.occupied(), h.pool.live())
		}
	}
	if n := h.count("Release att-001"); n != 3 {
		t.Fatalf("%d Releases after three snapshots, want 3 (one per snapshot)", n)
	}
	if n := len(h.reserves()); n != 1 {
		t.Fatalf("%d Reserves while the spent attempt held the board, want 1", n)
	}
	if r := h.events("demand.release_failed"); len(r) != 3 {
		t.Fatalf("%d release_failed records, want 3", len(r))
	}
	// The fourth snapshot's Release takes; the board goes to the next job
	// in the same round.
	h.cycle()
	if n := h.count("Release att-001"); n != 4 {
		t.Fatalf("%d Releases, want 4", n)
	}
	if a := h.attempt("att-001"); a != nil && a.phase != PhaseReleased {
		t.Fatalf("att-001 is %q after its Release took, want released", a.phase)
	}
	if got := h.reserves(); len(got) != 2 || h.pool.starts["att-002"] != 1 {
		t.Fatalf("reserves %v, starts %v: want the next job on the freed board", got, h.pool.starts)
	}
	// The ledger still showing the row (at a newer seq) brings it back into
	// the count and releases it again.
	h.pool.mu.Lock()
	h.pool.rows["att-001"] = &Reservation{AttemptID: "att-001", TargetKey: privSet.Key, NodeID: "node-1", Phase: PhaseReserved}
	h.pool.touch()
	h.pool.mu.Unlock()
	h.cycle()
	if n := h.count("Release att-001"); n != 5 || h.pool.live() != 1 {
		t.Fatalf("%d Releases, ledger %d: want the row still shown released again", n, h.pool.live())
	}
	h.cycle()
	if h.attempt("att-001") != nil || h.occupied() != 1 || h.count("Release att-001") != 5 {
		t.Fatalf("att-001 %v, occupied %d, %d Releases: want it gone, only att-002 counted, no further Release",
			h.attempt("att-001"), h.occupied(), h.count("Release att-001"))
	}
}

// TC-1225-12: a lost Start keeps the attempt counted and is never re-sent;
// the next snapshot settles it.
func TestScheduler_LostStart_TC1225_12(t *testing.T) {
	for _, end := range []string{PhaseStarted, PhaseAdmitted, PhaseStarting, PhaseStartRefused, PhaseReserved} {
		t.Run(end, func(t *testing.T) {
			h := newHarness(t, 1, 1, privSet)
			h.pool.start = func(string) (error, bool) { return errTransport, end != PhaseReserved }
			h.assign(privSet.Key, 1)
			h.cycle()
			if h.occupied() != 1 || len(h.events("demand.start_unknown")) != 1 {
				t.Fatalf("occupied %d after a lost Start, want 1 and a start_unknown record", h.occupied())
			}
			h.pool.start = nil
			if end != PhaseReserved && end != PhaseAdmitted {
				h.pool.setPhase("att-001", end, 77, "node_refused")
			}
			mark := len(h.calls)
			h.cycle()
			got := h.callsSince(mark)
			switch end {
			case PhaseStarted:
				if h.attempt("att-001").runnerID != 77 || slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "Release") }) {
					t.Fatalf("started: %v, runner %d", got, h.attempt("att-001").runnerID)
				}
			case PhaseAdmitted, PhaseStarting:
				if !slices.Equal(got, []string{"Capacity"}) || h.occupied() != 1 {
					t.Fatalf("%s: %v, want a wait", end, got)
				}
			case PhaseStartRefused, PhaseReserved:
				if !slices.Contains(got, "Release att-001") {
					t.Fatalf("%s: %v, want Release", end, got)
				}
			}
			if h.pool.starts["att-001"] != 1 {
				t.Fatalf("Start called %d times for att-001", h.pool.starts["att-001"])
			}
		})
	}
	// Release answering starting: the attempt stays counted and waits.
	h := newHarness(t, 1, 1, privSet)
	h.pool.start = func(string) (error, bool) { return errTransport, false }
	h.pool.release = func(string) (error, bool) { return refuse("release", CodeStarting), false }
	h.assign(privSet.Key, 1)
	h.cycle()
	h.cycle()
	if h.count("Release att-001") != 1 || h.occupied() != 1 {
		t.Fatalf("Release %d, occupied %d; want 1 and still counted", h.count("Release att-001"), h.occupied())
	}
	if len(h.events("demand.release_failed")) != 0 {
		t.Fatal("a starting answer was logged as a failure")
	}
}

// TC-1225-13: a lost Reserve is settled by adopting and releasing the row;
// the live count includes it until the Release reply.
func TestScheduler_LostReserve_TC1225_13(t *testing.T) {
	h := newHarness(t, 1, 1, privSet)
	h.pool.reserve = func(string) (error, bool) { return errTransport, true }
	var during int
	h.pool.release = func(string) (error, bool) { during = h.occupied(); return nil, true }
	h.assign(privSet.Key, 1)
	h.cycle()
	if h.occupied() != 0 || h.pool.live() != 1 {
		t.Fatalf("setup: occupied %d, ledger %d", h.occupied(), h.pool.live())
	}
	h.pool.reserve = func(string) (error, bool) { return refuse("reserve", CodeAtLimit), false }
	h.cycle()
	if during != 1 {
		t.Fatalf("the adopted row counted %d before the Release reply, want 1", during)
	}
	if h.count("Release att-001") != 1 {
		t.Fatalf("the adopted row was not released: %v", h.calls)
	}
}

// TC-1225-14: exited rows are released; a failed or refused Release keeps
// the attempt counted and is retried at the next snapshot; not_found
// removes it; an older snapshot does not remove it; releasing, retiring and
// an unknown phase count, and an unknown phase is never released and warns
// once.
func TestScheduler_ReleaseAndSeq_TC1225_14(t *testing.T) {
	h := newHarness(t, 2, 2, privSet)
	h.assign(privSet.Key, 1)
	h.cycle()
	h.startWorkers()
	h.exit("att-001")
	fail := 2
	h.pool.release = func(string) (error, bool) {
		if fail > 0 {
			fail--
			if fail == 1 {
				return errTransport, false
			}
			return refuse("release", CodeUnavailable), false
		}
		return nil, true
	}
	h.cycle()
	if h.occupied() != 1 {
		t.Fatal("a failed Release stopped counting the attempt")
	}
	h.cycle()
	if h.occupied() != 1 || h.count("Release att-001") != 2 {
		t.Fatalf("a refused Release: occupied %d, %d calls", h.occupied(), h.count("Release att-001"))
	}
	if r := h.events("demand.release_failed"); len(r) != 2 || r[0].Level != slog.LevelError {
		t.Fatalf("release_failed records %v", r)
	}
	h.cycle()
	if h.occupied() != 0 || h.count("Release att-001") != 3 {
		t.Fatalf("the retried Release: occupied %d, %d calls", h.occupied(), h.count("Release att-001"))
	}

	// not_found removes it.
	h = newHarness(t, 2, 2, privSet)
	h.assign(privSet.Key, 1)
	h.cycle()
	h.pool.setPhase("att-001", PhaseExited, 0, "")
	h.s.offer(h.pool.snapshot())
	delete(h.pool.rows, "att-001")
	h.round()
	if h.attempt("att-001") != nil {
		t.Fatal("not_found did not remove the attempt")
	}

	// An older snapshot does not remove it.
	h = newHarness(t, 2, 2, privSet)
	old := h.pool.snapshot()
	h.assign(privSet.Key, 1)
	h.cycle()
	h.s.offer(old)
	h.round()
	if h.attempt("att-001") == nil {
		t.Fatal("a snapshot older than the attempt removed it")
	}

	// releasing, retiring and an unknown phase are counted; the unknown one
	// is never released and warns once.
	for _, ph := range []string{PhaseReleasing, PhaseRetiring, "hibernating"} {
		h = newHarness(t, 1, 1, privSet)
		h.assign(privSet.Key, 1)
		h.cycle()
		h.pool.setPhase("att-001", ph, 0, "")
		h.cycle()
		h.cycle()
		if h.occupied() != 1 || h.count("Release ") != 0 {
			t.Fatalf("%s: occupied %d, releases %d", ph, h.occupied(), h.count("Release "))
		}
		if n := len(h.events("demand.phase_unknown")); (ph == "hibernating") != (n == 1) || n > 1 {
			t.Fatalf("%s: %d phase_unknown records", ph, n)
		}
	}
}

// TC-1225-16: a new scheduler recovers 2 started rows and 1 reserved row:
// the reserved row is released, the started rows are counted with no
// Reserve for their jobs, the queued job gets exactly one Reserve, and
// nothing launches before the first snapshot.
func TestScheduler_RestartRecovery_TC1225_16(t *testing.T) {
	h := newHarness(t, 3, 3, privSet)
	h.pool.rows["old-1"] = &Reservation{AttemptID: "old-1", TargetKey: privSet.Key, Phase: PhaseStarted, RunnerID: 201, ScaleSetID: 11}
	h.pool.rows["old-2"] = &Reservation{AttemptID: "old-2", TargetKey: privSet.Key, Phase: PhaseStarted, RunnerID: 202, ScaleSetID: 11}
	h.pool.rows["old-3"] = &Reservation{AttemptID: "old-3", TargetKey: privSet.Key, Phase: PhaseReserved}
	h.pool.seq = 40
	h.s.Observe(privSet.Key, &scaleset.RunnerScaleSetMessage{MessageID: listenerInitial(),
		Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 3, TotalRunningJobs: 2, TotalBusyRunners: 2}})
	h.round()
	if h.count("Reserve ") != 0 {
		t.Fatal("a Reserve before the first snapshot")
	}
	h.cycle()
	if h.count("Release old-3") != 1 || h.count("Release ") != 1 || h.count("Reserve ") != 1 {
		t.Fatalf("calls %v, want one Release (old-3) and one Reserve", h.calls)
	}
	if h.occupied() > 3 || h.pool.maxLive > 3 {
		t.Fatalf("live %d / %d above the limit", h.occupied(), h.pool.maxLive)
	}
}

func listenerInitial() int { return -1 }

// TC-1225-29: a latched admission logs exactly one restart-wait line with
// reason scope_changed, however many rounds follow.
func TestScheduler_LatchedRestartLine_TC1225_29(t *testing.T) {
	h := newHarness(t, 2, 2, privSet)
	h.adm.err = errScopeChanged()
	h.assign(privSet.Key, 3)
	for i := 0; i < 5; i++ {
		h.cycle()
	}
	recs := h.events("coordinator.restart_required")
	if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
		t.Fatalf("records %v, want one WARN", recs)
	}
	if r, _ := logkittest.Attr(recs[0], "reason"); r != "scope_changed" {
		t.Fatalf("reason %q", r)
	}
	if rem, _ := logkittest.Attr(recs[0], "remedy"); rem != "restart the runner pool app" {
		t.Fatalf("remedy %q", rem)
	}
	if h.count("Reserve ") != 0 {
		t.Fatal("a latched admission reserved")
	}
}

// TC-1225-49, F-1225-29 (the Epic's ruling): only a usable Capacity read
// that names another pool latches pool_changed. A changed limit, eligible
// count or generation, a paused read (limit 0) or a read with no eligible
// board naming another pool, a failed or refused read, and a read with no
// PoolID never latch. Once latched: one WARN restart-wait line that says
// the pool changed and to restart the runner pool app, naming no
// repository or secret; every set advertises and publishes 0; nothing is
// reserved or started; a running worker's exit is still released; and a
// later read naming the first pool again leaves the latch set (it clears
// only on restart).
func TestScheduler_PoolChanged_TC1225_49(t *testing.T) {
	h := newHarness(t, 2, 2, privSet, pubSet)
	a, b := privSet.Key, pubSet.Key
	h.assign(a, 1)
	h.cycle()
	h.startWorkers()
	if !slices.Equal(h.watches, []string{"pool-1"}) {
		t.Fatalf("watcher started for %v, want pool-1 once", h.watches)
	}
	first := h.pool.capc
	for name, read := range map[string]func(p *fakePool){
		"limit changed":           func(p *fakePool) { p.capc.Limit = 3 },
		"eligible changed":        func(p *fakePool) { p.capc.Eligible = 1 },
		"generation changed":      func(p *fakePool) { p.capc.Generation = 4 },
		"paused, another pool":    func(p *fakePool) { p.capc.PoolID, p.capc.Limit = "pool-2", 0 },
		"no eligible, another":    func(p *fakePool) { p.capc.PoolID, p.capc.Eligible = "pool-2", 0 },
		"failed read":             func(p *fakePool) { p.capc.PoolID, p.capErr = "pool-2", errTransport },
		"refused read":            func(p *fakePool) { p.capc.PoolID, p.capErr = "pool-2", refuse("capacity", CodeUnavailable) },
		"partial read, no PoolID": func(p *fakePool) { p.capc.PoolID = "" },
	} {
		read(h.pool)
		h.cycle()
		h.pool.capc, h.pool.capErr = first, nil
		h.cycle()
		if n := len(h.events("coordinator.restart_required")); n != 0 {
			t.Fatalf("%s: %d restart-wait records, want no latch", name, n)
		}
	}
	h.assign(b, 1)
	h.cycle()
	if r := h.reserves(); len(r) != 2 || r[1] != b {
		t.Fatalf("reserves %v: after the non-latching reads B's job should still launch", r)
	}
	h.startWorkers()

	// A usable read naming another pool latches.
	h.pool.capc.PoolID = "pool-2"
	h.pool.capc.Generation = 1
	h.assign(a, 3)
	h.assign(b, 3)
	mark := len(h.calls)
	for i := 0; i < 3; i++ {
		h.cycle()
	}
	recs := h.events("coordinator.restart_required")
	if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
		t.Fatalf("%d restart-wait records, want 1 at WARN", len(recs))
	}
	if r, _ := logkittest.Attr(recs[0], "reason"); r != "pool_changed" {
		t.Fatalf("reason %q", r)
	}
	msg := recs[0].Message
	if !strings.Contains(msg, "the pool changed") || !strings.Contains(msg, "restart the runner pool app") {
		t.Fatalf("message %q, want it to say the pool changed and to restart the runner pool app", msg)
	}
	line := msg
	recs[0].Attrs(func(at slog.Attr) bool { line += " " + at.Value.String(); return true })
	for _, needle := range []string{"acme", "github.com", "repo", "token", "ghs_", "CID"} {
		if strings.Contains(line, needle) {
			t.Fatalf("the restart line %q names %q", line, needle)
		}
	}
	for _, k := range []string{a, b} {
		if h.adv(k) != 0 || h.lastPub(k) != 0 {
			t.Fatalf("%s advertises %d, published %d after pool_changed, want 0 and 0", k, h.adv(k), h.lastPub(k))
		}
	}
	// A running worker finishes, and its board is released.
	running := h.pool.ids(PhaseStarted)
	if len(running) != 2 {
		t.Fatalf("running %v, want two workers", running)
	}
	h.exit(running[0])
	h.cycle()
	if h.count("Release "+running[0]) != 1 {
		t.Fatalf("calls %v: the exited worker was not released while latched", h.callsSince(mark))
	}
	// The first pool again: the latch holds until restart.
	h.pool.capc = first
	for i := 0; i < 3; i++ {
		h.cycle()
	}
	for _, k := range []string{a, b} {
		if h.adv(k) != 0 || h.lastPub(k) != 0 {
			t.Fatalf("%s advertises %d after pool-1 again, want 0 until restart", k, h.adv(k))
		}
	}
	for _, c := range h.callsSince(mark) {
		if strings.HasPrefix(c, "Reserve") || strings.HasPrefix(c, "Start") {
			t.Fatalf("after the pool changed: %q", c)
		}
	}
	if n := len(h.events("coordinator.restart_required")); n != 1 || len(h.watches) != 1 {
		t.Fatalf("%d restart-wait records, %d watchers: want 1 and 1", n, len(h.watches))
	}
}

// TC-1225-26: Unavailable refuses every method with unsupported; a scheduler
// over it advertises 0 everywhere, starts no watcher and makes only
// Capacity calls.
func TestUnavailable_TC1225_26(t *testing.T) {
	u := Unavailable{}
	ctx := t.Context()
	_, e1 := u.Capacity(ctx)
	_, _, e2 := u.Reserve(ctx, ReserveRequest{})
	_, e3 := u.Start(ctx, StartRequest{})
	_, e4 := u.Release(ctx, "", "")
	_, e5 := u.Retire(ctx, "", "")
	_, e6 := u.Reservations(ctx, "", 0)
	for i, err := range []error{e1, e2, e3, e4, e5, e6} {
		rf, ok := err.(*Refusal)
		if !ok || rf.Code != CodeUnsupported || !strings.Contains(rf.Error(), "unsupported") {
			t.Errorf("method %d: %v, want an unsupported refusal", i, err)
		}
	}
	log, _ := logkittest.New()
	calls := 0
	s, err := NewScheduler(Deps{Pool: countingPool{Pool: u, n: &calls}, Admitter: &fakeAdmitter{calls: &[]string{}}, Sets: []poolscopeSet{privSet, pubSet},
		Clock: &fakeClock{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	started := false
	s.startWatch = func(context.Context, string) { started = true }
	for _, k := range []string{privSet.Key, pubSet.Key} {
		s.SetSession(k, true)
		s.Observe(k, &scaleset.RunnerScaleSetMessage{Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 5}})
	}
	for i := 0; i < 3; i++ {
		s.round(ctx)
	}
	if s.Advertised(privSet.Key) != 0 || s.Advertised(pubSet.Key) != 0 || started || calls != 3 {
		t.Fatalf("advertised %d/%d, watcher %v, %d calls (want only 3 Capacity)", s.Advertised(privSet.Key), s.Advertised(pubSet.Key), started, calls)
	}
}

type countingPool struct {
	Pool
	n *int
}

func (c countingPool) Capacity(ctx context.Context) (Capacity, error) {
	*c.n++
	return c.Pool.Capacity(ctx)
}

// watchPool answers Reservations from a script and records the arguments.
type watchPool struct {
	Unavailable
	replies []func() (Snapshot, error)
	args    chan string
}

func (w *watchPool) Reservations(ctx context.Context, poolID string, after uint64) (Snapshot, error) {
	w.args <- fmt.Sprintf("%s>%d", poolID, after)
	if len(w.replies) == 0 {
		<-ctx.Done()
		return Snapshot{}, ctx.Err()
	}
	r := w.replies[0]
	w.replies = w.replies[1:]
	return r()
}

// TC-1225-27: the watcher passes afterSeq equal to the last Seq, backs off
// on a transport error, and on unsupported stops and logs one restart-wait
// line with reason reservations_unsupported.
func TestScheduler_Watcher_TC1225_27(t *testing.T) {
	wp := &watchPool{args: make(chan string, 16), replies: []func() (Snapshot, error){
		func() (Snapshot, error) { return Snapshot{Seq: 5}, nil },
		func() (Snapshot, error) { return Snapshot{}, errTransport },
		func() (Snapshot, error) { return Snapshot{Seq: 9}, nil },
		func() (Snapshot, error) { return Snapshot{}, refuse("reservations", CodeUnsupported) },
	}}
	log, rec := logkittest.New()
	clock := &fakeClock{}
	s, err := NewScheduler(Deps{Pool: wp, Admitter: &fakeAdmitter{calls: &[]string{}}, Sets: []poolscopeSet{privSet}, Clock: clock,
		Backoff: DefaultBackoff(), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { s.watch(t.Context(), "pool-1"); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the watcher did not stop on unsupported")
	}
	close(wp.args)
	var args []string
	for a := range wp.args {
		args = append(args, a)
	}
	if want := []string{"pool-1>0", "pool-1>5", "pool-1>5", "pool-1>9"}; !slices.Equal(args, want) {
		t.Fatalf("Reservations args %v, want %v", args, want)
	}
	if w := clock.got(); !slices.Equal(w, []time.Duration{time.Second}) {
		t.Fatalf("waits %v, want one 1 s backoff", w)
	}
	if s.pending == nil || s.pending.Seq != 9 {
		t.Fatalf("pending snapshot %+v, want seq 9", s.pending)
	}
	var n int
	for _, r := range rec.Records() {
		if v, _ := logkittest.Attr(r, "reason"); v == "reservations_unsupported" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d restart-wait records, want 1", n)
	}
}

// TC-1225-27 and TC-1225-32, F-1225-27: each Reservations failure the
// watcher retries is logged at WARN once per change of cause, with its kind
// for a transport error and its code and correlation id for a refusal, and
// never its text; a read that succeeds resets it, so the same cause after a
// success is logged again.
func TestScheduler_WatcherFailureLogged_TC1225_27(t *testing.T) {
	ne := &netErr{}
	wp := &watchPool{args: make(chan string, 16), replies: []func() (Snapshot, error){
		func() (Snapshot, error) { return Snapshot{}, ne },
		func() (Snapshot, error) { return Snapshot{}, ne },
		func() (Snapshot, error) { return Snapshot{}, refuse("reservations", CodeUnavailable) },
		func() (Snapshot, error) { return Snapshot{}, refuse("reservations", CodeUnavailable) },
		func() (Snapshot, error) { return Snapshot{Seq: 4}, nil },
		func() (Snapshot, error) { return Snapshot{}, ne },
		func() (Snapshot, error) { return Snapshot{}, refuse("reservations", CodeUnsupported) },
	}}
	log, rec := logkittest.New()
	s, err := NewScheduler(Deps{Pool: wp, Admitter: &fakeAdmitter{calls: &[]string{}}, Sets: []poolscopeSet{privSet}, Clock: &fakeClock{},
		Backoff: DefaultBackoff(), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	s.watch(t.Context(), "pool-1")
	var got []string
	for _, r := range rec.Records() {
		if v, _ := logkittest.Attr(r, "event"); v != "demand.reservations_failed" {
			continue
		}
		if r.Level != slog.LevelWarn {
			t.Fatalf("level %v, want WARN", r.Level)
		}
		kind, _ := logkittest.Attr(r, "error_kind")
		code, _ := logkittest.Attr(r, "code")
		corr, _ := logkittest.Attr(r, "correlation_id")
		got = append(got, kind+"|"+code+"|"+corr)
	}
	if want := []string{"network||", "|unavailable|CID-unavailable", "network||"}; !slices.Equal(got, want) {
		t.Fatalf("reservations_failed records %v, want %v", got, want)
	}
	if strings.Contains(rec.Text(), ne.Error()) {
		t.Fatal("the error's text was logged")
	}
}

// netErr is a net.Error whose text names a repository, as scaleset's do.
type netErr struct{}

func (*netErr) Error() string   { return "dial tcp: lookup acme-secret-repo.example: no such host" }
func (*netErr) Timeout() bool   { return false }
func (*netErr) Temporary() bool { return false }

// Run takes a round on each kick and stops with ctx; the watcher starts on
// the first PoolID.
func TestScheduler_RunAndWatchStart(t *testing.T) {
	wp := &watchPool{args: make(chan string, 4)}
	log, _ := logkittest.New()
	s, err := NewScheduler(Deps{Pool: &capPool{watchPool: wp}, Admitter: &fakeAdmitter{calls: &[]string{}}, Sets: []poolscopeSet{privSet},
		Clock: &fakeClock{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	s.Kick()
	select {
	case a := <-wp.args:
		if a != "pool-1>0" {
			t.Fatalf("watcher args %q", a)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no watcher after the first round")
	}
	cancel()
	<-done
}

type capPool struct{ *watchPool }

func (capPool) Capacity(context.Context) (Capacity, error) {
	return Capacity{PoolID: "pool-1", Generation: 1, Limit: 1, Eligible: 1}, nil
}

// TC-1225-25: 1 s doubling to the 5 min cap, and back to 1 s after a reset.
func TestBackoff_TC1225_25(t *testing.T) {
	b := DefaultBackoff()
	var got []time.Duration
	for i := 0; i < 11; i++ {
		got = append(got, b.Next())
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300}
	for i := range want {
		want[i] *= time.Second
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sequence %v, want %v", got, want)
	}
	b.Reset()
	if d := b.Next(); d != time.Second {
		t.Fatalf("after a reset %v, want 1s", d)
	}
	var zero Backoff
	if d := zero.Next(); d != time.Second {
		t.Fatalf("the zero Backoff starts at %v, want 1s", d)
	}
	clock := &fakeClock{}
	if !b.Wait(t.Context(), clock) || clock.got()[0] != 2*time.Second {
		t.Fatalf("Wait took %v", clock.got())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if b.Wait(ctx, blockingClock{}) {
		t.Fatal("Wait reported a live ctx after cancel")
	}
	if SystemClock.After(SystemClock{}, time.Millisecond) == nil {
		t.Fatal("no channel")
	}
}

type blockingClock struct{}

func (blockingClock) After(time.Duration) <-chan time.Time { return nil }
