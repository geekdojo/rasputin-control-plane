package runnerpools

// TC-1229-31 (geekdojo/geekdojo-brain#1229), the functional test of the
// reservation ledger and the holds under concurrency.
//
// What it proves: on the real inventory, apps, setup and runnerpools stores
// sharing one temporary rasputin.db (the inventory and setup stores writing
// heartbeats and settings throughout, each on its own connection), with two
// pools that share their members, goroutines that at once reserve for both
// pools, begin and
// release starts, free boards (kept rows) and delete freed rows, take and
// release bmc, update and multi-board fleet holds (two fleet holds on one
// board among them), race Holds.BeginUpdate for two runs on one board, and
// call StopJobs and run the cleanup jobs, and lower a pool's limit, leave
// after every round:
//   - no node in two rows with node_clean = 0;
//   - each pool at or below the limit it admitted rows under, and a lowered
//     limit refusing the next Reserve once it is reached;
//   - no reserved row on a board held when its hold returned, and no row
//     created on a held board;
//   - at most one BeginUpdate per board answering true between releases;
//   - every commit its own seq, and List's seq never going back;
//   - no SQLITE_BUSY;
//   - every attempt the fake reports registered keeping its row;
//   - no Reserve, BeginStart, hold, BeginUpdate or StopJobs call over 1 s
//     (F-1229-39).
//
// It also runs the Part B paths: started runners released and settled kept
// (board freed, row counted), kept rows resubmitted by ResubmitKept and
// deleted on RegistrationRemoved, and StopJobs on the members, each through
// the cleanup job's real step over a fake Teardown; every attempt the fake
// reports registered keeps its row until its registration is removed.
//
// What it does not prove: the teardown itself (#1220's runnerstart, over a
// fake here). The updater store is not opened: updater imports runnerpools, so
// this package's test cannot import it. Nothing below the ledger's SQL (the
// agent, GitHub) is in it.
//
// Run it with the race detector, twenty times:
//
//	go test ./api/internal/runnerpools -run TestReservationsFunctional -race -count=20

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

const functionalRounds = 4

// callBound is the longest any one ledger or holds call may take (F-1229-39).
const callBound = time.Second

// recorder collects what the goroutines saw, for the round's checks.
type recorder struct {
	mu    sync.Mutex
	seqs  map[uint64]string
	slow  []string
	fails []string
}

func (c *recorder) timed(name string, fn func() error) error {
	start := time.Now()
	err := fn()
	if d := time.Since(start); d > callBound {
		c.mu.Lock()
		c.slow = append(c.slow, fmt.Sprintf("%s took %s", name, d))
		c.mu.Unlock()
	}
	if err != nil && (strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "database is locked")) {
		c.fail("%s: %v", name, err)
	}
	return err
}

// timedSeq is timed for a call that commits: its seq is recorded.
func (c *recorder) timedSeq(name string, fn func() (uint64, error)) (uint64, error) {
	var seq uint64
	err := c.timed(name, func() (err error) { seq, err = fn(); return err })
	if err == nil {
		c.commit(seq, name)
	}
	return seq, err
}

func (c *recorder) fail(f string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fails = append(c.fails, fmt.Sprintf(f, args...))
}

// commit records seq as committed by what; two commits never share one.
func (c *recorder) commit(seq uint64, what string) {
	if seq == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.seqs[seq]; ok {
		c.fails = append(c.fails, fmt.Sprintf("seq %d committed by both %s and %s", seq, prev, what))
	}
	c.seqs[seq] = what
}

// heldBoard is one board a hold held when it returned, with the rows on it
// then.
type heldBoard struct {
	node string
	rows map[string]bool
}

func TestReservationsFunctional_TC1229_31(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	members := append([]string{armNodeA, armNodeB}, rigBoards...)
	r.live(members...)
	a, b := r.install(poolTileT), r.install(poolTileT)
	rec := &recorder{seqs: map[uint64]string{}}
	settings, err := setup.OpenStore(ctx, r.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = settings.Close() })

	for round := range functionalRounds {
		const limit, lowered = 4, 2
		pa, pb := r.poolOf(a, limit, members...), r.poolOf(b, limit, members...)
		var wg sync.WaitGroup
		var heldMu sync.Mutex
		var held []heldBoard
		var holdJobs []string

		// Two reservers per pool: each reserves, then begins the start or
		// gives the reservation back.
		reserver := func(app string, poolID string, w int) {
			defer wg.Done()
			for i := range 6 {
				var reply proto.RunnerPoolReply
				err := rec.timed("Reserve", func() (err error) {
					reply, err = r.reserve(r.app(app), "group:1")
					return err
				})
				if err != nil {
					var ref *Refusal
					if !errors.As(err, &ref) {
						rec.fail("Reserve: %v", err)
					}
					continue
				}
				rec.commit(reply.Seq, "reserve "+reply.Reservation.AttemptID)
				attempt := reply.Reservation.AttemptID
				if rand.IntN(2) == 0 {
					var seq uint64
					err := rec.timed("BeginStart", func() (err error) {
						seq, err = r.led.BeginStart(ctx, poolID, attempt, fmt.Sprintf("job-%d-%d-%d", round, w, i))
						return err
					})
					switch {
					case err == nil:
						rec.commit(seq, "begin "+attempt)
					case errors.Is(err, ErrNoReservation), errors.Is(err, ErrAlreadyStarting), errors.Is(err, ErrPastStarting):
					default:
						rec.fail("BeginStart: %v", err)
					}
					continue
				}
				var seq uint64
				err = rec.timed("Release", func() (err error) {
					seq, err = r.cleanup.Release(ctx, poolID, attempt)
					return err
				})
				switch {
				case err == nil:
					rec.commit(seq, "release "+attempt)
				case errors.Is(err, ErrNoReservation), errors.Is(err, ErrAlreadyStarting):
				default:
					rec.fail("Release: %v", err)
				}
			}
		}
		for w := range 2 {
			wg.Add(2)
			go reserver(a.ID, pa.ID, w)
			go reserver(b.ID, pb.ID, w)
		}

		// The cleanup, through the real jobs' step over the fake Teardown:
		// a starting row is started (its runner registered), released, and
		// settled kept (GitHub busy), which frees its board; each kept row
		// is then resubmitted and its registration removed, deleting it.
		// Each attempt registered keeps its row until that removal.
		registered := map[string]bool{}
		var regMu sync.Mutex
		r.td.on("Release", tdCleanBusy)
		runJob := func(attempt string) {
			row, ok, err := r.store.cleanupRow(ctx, attempt)
			if err != nil || !ok || row.CleanupJobID == "" {
				return
			}
			if err := rec.timed("teardown", func() error { return r.cleanup.teardown(ctx, row.CleanupJobID, attempt) }); err != nil {
				rec.fail("teardown %s: %v", attempt, err)
			}
			r.jstat.set(row.CleanupJobID, jobs.StatusSucceeded)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 6 {
				starting, err := queryRows(ctx, r.store.db, rowsStarting)
				if err != nil {
					rec.fail("starting rows: %v", err)
				}
				for _, row := range starting {
					if err := r.led.FinishStart(ctx, row.AttemptID, &runnerstart.Result{RunnerID: 7, ScaleSetID: 1}, nil); err != nil {
						continue // released or finished by another goroutine
					}
					regMu.Lock()
					registered[row.AttemptID] = true
					regMu.Unlock()
					if _, err := rec.timedSeq("Release started", func() (uint64, error) { return r.cleanup.Release(ctx, row.PoolID, row.AttemptID) }); err != nil {
						rec.fail("release started %s: %v", row.AttemptID, err)
					}
					runJob(row.AttemptID)
					break
				}
				for _, p := range []string{pa.ID, pb.ID} {
					kept, err := r.store.keptRows(ctx, p)
					if err != nil {
						rec.fail("kept rows: %v", err)
					}
					if err := r.cleanup.ResubmitKept(ctx, p); err != nil {
						rec.fail("resubmit: %v", err)
					}
					for _, k := range kept {
						runJob(k.AttemptID)
						if _, ok, err := r.store.cleanupRow(ctx, k.AttemptID); err == nil && !ok {
							regMu.Lock()
							delete(registered, k.AttemptID)
							regMu.Unlock()
						}
					}
				}
				time.Sleep(time.Millisecond)
			}
		}()

		// StopJobs on the members, as Update now and a BMC host change do.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 6 {
				node := members[rand.IntN(len(members))]
				var out StopOutcome
				if err := rec.timed("StopJobs", func() (err error) {
					out, err = r.holds.StopJobs(ctx, node, fmt.Sprintf("stop-%d-%d", round, i))
					return err
				}); err != nil {
					rec.fail("StopJobs %s: %v", node, err)
				}
				if out.AttemptID != "" && !out.Pending && !out.Unconfirmable {
					runJob(out.AttemptID)
					if _, ok, err := r.store.cleanupRow(ctx, out.AttemptID); err == nil && !ok {
						regMu.Lock()
						delete(registered, out.AttemptID)
						regMu.Unlock()
					}
				}
			}
		}()

		// Holds of every kind, two fleet holds sharing a board among them.
		holdsTaken := []struct {
			kind  HoldKind
			nodes []string
		}{
			{HoldBMC, []string{rigBoards[0]}},
			{HoldUpdate, []string{rigBoards[1]}},
			{HoldFleet, []string{rigBoards[2], rigBoards[3], armNodeA}},
			{HoldFleet, []string{rigBoards[3], rigBoards[4]}},
		}
		for i, h := range holdsTaken {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(rand.IntN(3)) * time.Millisecond)
				job := fmt.Sprintf("hold-%d-%d", round, i)
				var use map[string]BoardUse
				err := rec.timed("hold", func() (err error) {
					use, err = r.holds.hold(ctx, h.kind, job, h.nodes)
					return err
				})
				if err != nil {
					rec.fail("hold %s: %v", h.kind, err)
					return
				}
				for _, n := range h.nodes {
					rows := map[string]bool{}
					all, err := queryRows(ctx, r.store.db, `SELECT `+resCols+` FROM runner_pool_reservations WHERE node_id = ?`, n)
					if err != nil {
						rec.fail("read %s: %v", n, err)
						continue
					}
					for _, row := range all {
						rows[row.AttemptID] = true
						if row.NodeClean {
							continue
						}
						if row.Phase == proto.RunnerPoolPhaseReserved {
							rec.fail("round %d: reserved row %s on %s after its %s hold returned", round, row.AttemptID, n, h.kind)
						}
						if u, ok := use[n]; !ok || u.AttemptID != row.AttemptID {
							rec.fail("round %d: row %s on %s is not the use the hold answered (%+v)", round, row.AttemptID, n, use[n])
						}
					}
					heldMu.Lock()
					held = append(held, heldBoard{node: n, rows: rows})
					heldMu.Unlock()
				}
				heldMu.Lock()
				holdJobs = append(holdJobs, job)
				heldMu.Unlock()
			}()
		}

		// Two runs race BeginUpdate on each of two boards; the winner's mark
		// is released, and the race runs again.
		for _, node := range []string{rigBoards[5], armNodeB} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range 5 {
					runs := []string{fmt.Sprintf("run-x-%d-%d", round, i), fmt.Sprintf("run-y-%d-%d", round, i)}
					won := make([]bool, len(runs))
					var race sync.WaitGroup
					for j, run := range runs {
						race.Add(1)
						go func() {
							defer race.Done()
							_ = rec.timed("BeginUpdate", func() error {
								won[j] = r.holds.BeginUpdate(node, run)
								return nil
							})
						}()
					}
					race.Wait()
					wins := 0
					for j, w := range won {
						if w {
							wins++
							r.holds.Release(runs[j], node)
						}
					}
					if wins != 1 {
						rec.fail("round %d: %d BeginUpdate calls on %s answered true, want exactly 1", round, wins, node)
					}
				}
			}()
		}

		// The other stores write to the same database throughout.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 10 {
				if err := rec.timed("setup write", func() error { return settings.SetBool(ctx, "tc1229.functional", i%2 == 0) }); err != nil {
					rec.fail("setup write: %v", err)
				}
				n, err := r.inv.Get(ctx, members[i%len(members)])
				if err != nil || n == nil {
					rec.fail("inventory read: %v", err)
					continue
				}
				n.LastSeen = time.Now().UTC()
				if err := rec.timed("inventory write", func() error { return r.inv.Update(ctx, n) }); err != nil {
					rec.fail("inventory write: %v", err)
				}
			}
		}()

		// A's limit is lowered mid-round.
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(2 * time.Millisecond)
			if _, err := r.store.SetMaxRunning(ctx, a.ID, lowered, time.Now()); err != nil {
				rec.fail("lower the limit: %v", err)
			}
		}()

		// A lister: List's seq never goes back.
		listCtx, stopList := context.WithCancel(ctx)
		listDone := make(chan struct{})
		go func() {
			defer close(listDone)
			var last uint64
			for listCtx.Err() == nil {
				seq, _, err := r.led.List(listCtx, pa.ID, last)
				if err != nil {
					if listCtx.Err() == nil {
						rec.fail("List: %v", err)
					}
					return
				}
				if seq < last {
					rec.fail("List seq went back from %d to %d", last, seq)
				}
				last = seq
			}
		}()

		wg.Wait()
		stopList()
		<-listDone

		// The round's checks.
		var dup int
		if err := r.store.db.QueryRow(`SELECT COUNT(*) FROM (SELECT node_id FROM runner_pool_reservations WHERE node_clean = 0
            GROUP BY node_id HAVING COUNT(*) > 1)`).Scan(&dup); err != nil || dup != 0 {
			t.Errorf("TC-1229-31 round %d: %d nodes in two unfreed rows (%v)", round, dup, err)
		}
		for _, p := range []struct {
			name string
			id   string
		}{{"a", pa.ID}, {"b", pb.ID}} {
			var n int
			if err := r.store.db.QueryRow(`SELECT COUNT(*) FROM runner_pool_reservations WHERE pool_id = ?`, p.id).Scan(&n); err != nil || n > limit {
				t.Errorf("TC-1229-31 round %d: pool %s has %d rows over its admitted limit %d (%v)", round, p.name, n, limit, err)
			}
		}
		for _, h := range held {
			all, err := queryRows(ctx, r.store.db, `SELECT `+resCols+` FROM runner_pool_reservations WHERE node_id = ?`, h.node)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range all {
				if !h.rows[row.AttemptID] {
					t.Errorf("TC-1229-31 round %d: row %s (%s) was created on %s while it was held", round, row.AttemptID, row.Phase, h.node)
				}
				if row.Phase == proto.RunnerPoolPhaseReserved && !row.NodeClean {
					t.Errorf("TC-1229-31 round %d: reserved row %s on held %s", round, row.AttemptID, h.node)
				}
			}
		}
		// Every attempt the fakes report registered still has its row.
		for attempt := range registered {
			if _, ok := r.get(attempt); !ok {
				t.Errorf("TC-1229-31 round %d: registered attempt %s has no row", round, attempt)
			}
		}
		// The lowered limit holds: once A is at it, the next Reserve refuses.
		if n := len(r.rowsOf(a)); n >= lowered {
			if _, err := r.reserve(a, "group:1"); codeOf(err) != proto.RunnerPoolAtLimit {
				t.Errorf("TC-1229-31 round %d: pool a at %d rows, lowered limit %d: Reserve = %v, want at_limit", round, n, lowered, err)
			}
		}

		// Clear the round: every hold and mark released, every row gone.
		for _, job := range holdJobs {
			r.holds.Release(job)
		}
		if got := r.holds.Held(); len(got) != 0 {
			t.Errorf("TC-1229-31 round %d: holds left after release: %v", round, got)
		}
		if _, err := r.store.db.Exec(`DELETE FROM runner_pool_reservations`); err != nil {
			t.Fatal(err)
		}
	}
	// The rounds did the work they are for: rows were reserved and started.
	var reserved, begun int
	for _, what := range rec.seqs {
		switch {
		case strings.HasPrefix(what, "reserve "):
			reserved++
		case strings.HasPrefix(what, "begin "):
			begun++
		}
	}
	if reserved < functionalRounds || begun == 0 {
		t.Errorf("TC-1229-31 only %d reservations and %d starts committed: the race did not run", reserved, begun)
	}
	if len(r.log.events("runnerpools.kept")) == 0 || len(r.log.events("runnerpools.cleaned")) == 0 {
		t.Errorf("TC-1229-31 no row was kept and then cleaned: the Part B paths did not run")
	}
	for _, f := range rec.fails {
		t.Errorf("TC-1229-31 %s", f)
	}
	for _, s := range rec.slow {
		t.Errorf("TC-1229-31 over %s: %s", callBound, s)
	}
}
