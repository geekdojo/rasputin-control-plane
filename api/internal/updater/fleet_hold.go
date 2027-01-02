package updater

// The fleet hold, wait and start point (geekdojo/geekdojo-brain#1229).
//
// A fleet run holds its targets at plan time, so no runner pool reserves them
// while it runs. A target running a pool's CI job is marked WaitsForJob and
// waits, holding no slot and no budget, until the job's board is freed. A
// waited board then passes one start point before its child is submitted:
//
//  1. another job's update of the board (its update hold, or another run's
//     start mark) keeps it waiting;
//  2. a board already at the run's version is recorded succeeded with no
//     child;
//  3. BeginUpdate, one compare-and-set, lets exactly one run start it.
//
// A board that was free at plan goes straight to its child, marking its start
// so a waited board elsewhere sees it; with no runner pool the path is the
// one main ran. Every wait takes Changed() before it reads a fact, so a change
// between the read and the wait is never lost, and none uses a timer: it ends
// on a change, on the run's wait deadline, or on the run's context. The one
// exception is a waiter whose read of its board failed: nothing in the
// ledger may change again, so it also re-reads on a capped backoff until a
// read succeeds (F-1229-56).
//
// Update now forces a waiting board: it stops the board's CI job through
// the pool's one stop path, and the board then passes the start point once
// its job's end is seen, or at once when that end cannot be confirmed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The re-read backoff of a waiter whose last read failed: it starts at
// unreadFirst and doubles to unreadMax.
const (
	unreadFirst = 2 * time.Second
	unreadMax   = time.Minute
)

// fleetWaitLimit bounds a fleet run's wait for CI jobs: one hour above the
// five days GitHub lets a self-hosted job run, so a job that GitHub ends is
// always seen ending first.
const fleetWaitLimit = 5*24*time.Hour + time.Hour

// PoolHolds is what the updater takes from the runner-pool holds (ARCH-ISP):
// *runnerpools.Holds.
type PoolHolds interface {
	HoldForUpdate(ctx context.Context, node, jobID string) (map[string]runnerpools.BoardUse, error)
	HoldForFleet(ctx context.Context, nodes []string, runID string) (map[string]runnerpools.BoardUse, error)
	Busy(ctx context.Context, nodes []string) (map[string]runnerpools.BoardUse, error)
	Changed() <-chan struct{}
	StopJobs(ctx context.Context, node, byJob string) (runnerpools.StopOutcome, error)
	Force(jobID, node string) bool
	Forced(jobID, node string) bool
	BeginUpdate(node, runID string) bool
	MarkStart(node, runID string) bool
	UpdateHolder(node, runID string) string
	Waiting(runID string) []string
	Release(jobID string, nodes ...string)
}

// The sentences a person reads about a waiting board.
const (
	msgWaitJob        = "Waiting for the CI job on %s to finish."
	msgWaitCanary     = "The canary %s is waiting for its CI job to finish; the rest of its group waits for it."
	msgWaitUnresolved = "The runner on %s could not be verified removed (reference %s), so the run cannot tell when the board is free. Update now updates it anyway."
	msgWaitNoAnswer   = "%s is not answering, so the run cannot tell when its CI job ends. Update now updates it anyway."
	msgWaitNoReport   = "The agent on %s cannot report when its CI job ends, so the run cannot tell when the board is free. Update now updates it anyway."
	msgWaitUnread     = "The control plane could not read whether a CI job is running on %s, so this board waits. Update now updates it anyway."
	msgWaitUpdate     = "Waiting for the update by job %s on %s to finish."
	msgUpdateNowNote  = "Update now stops the CI job on %s and updates the board. GitHub marks that job failed, which can take about 10 minutes."
	msgControlPlane   = "The control plane updates last, after the boards still waiting for CI jobs: %s."
	msgAlreadyCurrent = "Already at %s, updated by job %s; not updated or rebooted again."
	msgWaitExpired    = "The run's wait limit (5 days 1 hour, above GitHub's 5-day limit for a self-hosted job) was reached while this board was still waiting for its CI job; it is untouched."
	msgRunWaitExpired = "The run waited 5 days 1 hour for CI jobs and stopped: %d board(s) were still waiting (%s); %d node(s) untouched."
)

// waitSentence is what a person reads about a board that waits: use is its
// pool row (nil for none), unread that its use could not be read, online
// that it answers. confirmable is false when the run cannot tell when the
// board is free.
func waitSentence(node string, use *runnerpools.BoardUse, canary, unread, online bool) (string, bool) {
	switch {
	case unread:
		return fmt.Sprintf(msgWaitUnread, node), false
	case !online:
		return fmt.Sprintf(msgWaitNoAnswer, node), false
	case use != nil && use.RefusalCode == runnerpools.CodeCleanupUnresolved:
		return fmt.Sprintf(msgWaitUnresolved, node, use.CorrelationID), false
	case use != nil && use.RefusalCode == runnerpools.CodeAgentUnavailable:
		return fmt.Sprintf(msgWaitNoAnswer, node), false
	case use != nil && use.RefusalCode == runnerpools.CodeAgentUnsupported:
		return fmt.Sprintf(msgWaitNoReport, node), false
	case canary:
		return fmt.Sprintf(msgWaitCanary, node), true
	}
	return fmt.Sprintf(msgWaitJob, node), true
}

// markPlan returns buildPlanMarked's mark for a run: it holds the targets
// for runID (hold) or only reads their use (a preview), and marks each
// target in use as waiting for its job. A failed read marks every target
// that takes apps as waiting, unread.
func markPlan(ctx context.Context, holds PoolHolds, runID string, hold bool) func([]plannedTarget) {
	if holds == nil {
		return nil
	}
	return func(targets []plannedTarget) {
		ids := make([]string, len(targets))
		for i, t := range targets {
			ids[i] = t.NodeID
		}
		var use map[string]runnerpools.BoardUse
		var err error
		if hold {
			use, err = holds.HoldForFleet(ctx, ids, runID)
		} else {
			use, err = holds.Busy(ctx, ids)
		}
		for i := range targets {
			t := &targets[i]
			switch {
			case err != nil && proto.AcceptsApps(t.Tier):
				t.WaitsForJob, t.WaitUnread = true, true
			case err == nil:
				_, t.WaitsForJob = use[t.NodeID]
			}
		}
	}
}

// gateVerdict is what the start point decided for a board.
type gateVerdict int

const (
	gateStart   gateVerdict = iota // submit its child
	gateCurrent                    // already at the run's version; detail says by which job
	gateExpired                    // the run's wait limit passed
	gateStopped                    // the run, or its tier, stopped
)

// fleetGate is one run's start point and wait.
type fleetGate struct {
	holds   PoolHolds
	runID   string
	version string
	wait    context.Context // the run's wait: its deadline is fleetWaitLimit
	node    func(ctx context.Context, id string) (*proto.Node, error)
	latest  func(ctx context.Context, id string) (*NodeUpdate, error)
	log     *slog.Logger
	after   func(d time.Duration) <-chan time.Time

	mu      sync.Mutex
	expired []string // the boards still waiting when the limit passed, in order
}

// newFleetGate is the gate for one run, or nil when the updater has no holds:
// then nothing holds, waits or marks. The returned cancel ends the wait.
func newFleetGate(sc *jobs.StepCtx, cfg SystemUpdateConfig, drv childDriver, version string) (*fleetGate, context.CancelFunc) {
	if cfg.Holds == nil {
		return nil, func() {}
	}
	var wait context.Context
	var cancel context.CancelFunc
	if drv.waitCtx != nil {
		wait, cancel = drv.waitCtx(sc)
	} else {
		wait, cancel = context.WithDeadline(sc.Ctx, time.Now().Add(fleetWaitLimit))
	}
	after := drv.after
	if after == nil {
		after = time.After
	}
	return &fleetGate{holds: cfg.Holds, runID: sc.JobID, version: version, wait: wait,
		node: drv.node, latest: drv.latest, log: cfg.Log, after: after}, cancel
}

// release ends the run's hold on nodes and their start marks.
func (g *fleetGate) release(nodes ...string) {
	if g != nil && len(nodes) > 0 {
		g.holds.Release(g.runID, nodes...)
	}
}

// quick marks t started and answers true when it needs no start point: it
// was free at plan, and no other run that waited on it is starting it.
func (g *fleetGate) quick(t plannedTarget) bool {
	return !t.WaitsForJob && g.holds.MarkStart(t.NodeID, g.runID)
}

// admit waits until t may start and takes it through the start point. stop,
// when closed, ends the wait as the run or its tier stopping.
func (g *fleetGate) admit(t plannedTarget, stop <-chan struct{}) (gateVerdict, string) {
	var (
		waitedJob bool          // fleet_waiting was logged
		deferred  string        // the job fleet_start_deferred was logged for
		backoff   time.Duration // the next re-read after a failed read
	)
	for {
		// Changed() first: a change committed after any read below closes
		// this channel, so the wait at the bottom never misses it.
		ch := g.holds.Changed()
		use, err := g.holds.Busy(g.wait, []string{t.NodeID})
		u, busy := use[t.NodeID]
		// A forced board's wait ends once its end is seen (freed), or at
		// once when it cannot be: an unconfirmable row or a failed read.
		forced := g.holds.Forced(g.runID, t.NodeID)
		if forced && (err != nil || (busy && u.Unconfirmable())) {
			err, busy = nil, false
		}
		var reread <-chan time.Time // nil unless the read failed
		if err != nil {
			backoff = min(max(2*backoff, unreadFirst), unreadMax)
			reread = g.after(backoff)
		} else {
			backoff = 0
		}
		if err != nil || busy {
			if !waitedJob {
				waitedJob = true
				g.logInfo("updater.fleet_waiting", "fleet update board waits for its CI job",
					slog.String("node_id", t.NodeID), slog.String("attempt_id", u.AttemptID), slog.String("phase", u.Phase))
			}
		} else {
			if waitedJob {
				waitedJob = false
				g.logInfo("updater.fleet_released", "fleet update board freed by its CI job",
					slog.String("node_id", t.NodeID), slog.Bool("freed", !forced), slog.Bool("forced", forced))
			}
			if v, detail, done := g.startPoint(t, &deferred); done {
				return v, detail
			}
		}
		select {
		case <-ch:
		case <-reread:
		case <-stop:
			return gateStopped, ""
		case <-g.wait.Done():
			if errors.Is(g.wait.Err(), context.DeadlineExceeded) {
				g.mu.Lock()
				g.expired = append(g.expired, t.NodeID)
				g.mu.Unlock()
				return gateExpired, msgWaitExpired
			}
			return gateStopped, ""
		}
	}
}

// startPoint is Fleet step 5 for a freed board: done is false while another
// job's update of it is in progress, or another run won BeginUpdate.
func (g *fleetGate) startPoint(t plannedTarget, deferred *string) (gateVerdict, string, bool) {
	if other := g.holds.UpdateHolder(t.NodeID, g.runID); other != "" {
		if *deferred != other {
			*deferred = other
			g.logInfo("updater.fleet_start_deferred", "fleet update board waits for another update of it",
				slog.String("node_id", t.NodeID), slog.String("other_job_id", other))
		}
		return 0, "", false
	}
	if g.node != nil {
		n, err := g.node(g.wait, t.NodeID)
		if err == nil && n != nil && n.ImageVersionConfirmedAt != nil &&
			classifyVersion(g.version, n.ImageVersion, t.BundleSHA256) == versionMatches {
			by := ""
			if g.latest != nil {
				if u, err := g.latest(g.wait, t.NodeID); err == nil && u != nil {
					by = u.JobID
				}
			}
			g.logInfo("updater.fleet_already_current", "fleet update board is already at the run's version",
				slog.String("node_id", t.NodeID), slog.String("other_job_id", by), slog.String("version", g.version))
			return gateCurrent, fmt.Sprintf(msgAlreadyCurrent, g.version, by), true
		}
	}
	if g.holds.BeginUpdate(t.NodeID, g.runID) {
		return gateStart, "", true
	}
	return 0, "", false
}

// expiredBoards is the boards still waiting when the wait limit passed.
func (g *fleetGate) expiredBoards() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.expired...)
}

func (g *fleetGate) logInfo(event, msg string, attrs ...slog.Attr) {
	if g.log == nil {
		return
	}
	g.log.LogAttrs(g.wait, slog.LevelInfo, msg, append([]slog.Attr{
		slog.String("component", "updater"), slog.String("event", event), slog.String("job_id", g.runID)}, attrs...)...)
}

// logExpired records the run's expiry, once, at ERROR.
func logExpired(ctx context.Context, log *slog.Logger, runID string, nodes []string) {
	if log == nil || len(nodes) == 0 {
		return
	}
	log.LogAttrs(ctx, slog.LevelError, "fleet update run reached its wait limit for CI jobs",
		slog.String("component", "updater"), slog.String("event", "updater.fleet_wait_expired"),
		slog.String("job_id", runID), slog.String("nodes", strings.Join(nodes, ",")))
}

// runGated is a tier's fan-out with the gate: boards that need no start
// point are fed first, in planned order; each other board waits in its own
// goroutine, holding no slot, and is fed once admitted. decided takes every
// board the gate answered for without a child (already current, or expired).
// The feed closes only once every board is fed or decided, so the tiers
// behind wait for it.
func runGated(fanout []plannedTarget, k int, mayStart func() bool, g *fleetGate,
	run func(plannedTarget), decided func(plannedTarget, gateVerdict, string)) {
	feed := make(chan plannedTarget)
	stop := make(chan struct{})
	var once sync.Once
	stopped := func() { once.Do(func() { close(stop) }) }
	send := func(t plannedTarget) bool {
		select {
		case feed <- t:
			return true
		case <-stop:
			return false
		}
	}
	freeDone := make(chan struct{})
	// recheck asks the budget again after each board ends while boards
	// still wait, so a spent budget stops them too.
	recheck := make(chan struct{}, 1)
	var pending atomic.Int64
	var waiters sync.WaitGroup
	var waiting []plannedTarget
	var free []plannedTarget
	for _, t := range fanout {
		if g.quick(t) {
			free = append(free, t)
		} else {
			waiting = append(waiting, t)
		}
	}
	pending.Store(int64(len(waiting)))
	for _, t := range waiting {
		waiters.Add(1)
		go func(t plannedTarget) {
			defer waiters.Done()
			defer pending.Add(-1)
			v, detail := g.admit(t, stop)
			if v != gateStart {
				g.release(t.NodeID)
				if v != gateStopped {
					decided(t, v, detail)
				}
				return
			}
			select {
			case <-freeDone:
			case <-stop:
				g.release(t.NodeID)
				return
			}
			if !send(t) {
				g.release(t.NodeID)
			}
		}(t)
	}
	go func() {
		defer close(feed)
		for _, t := range free {
			if !send(t) {
				break
			}
		}
		close(freeDone)
		waiters.Wait()
	}()
	runBoundedFeed(feed, recheck, k, mayStart, func(t plannedTarget) {
		run(t)
		if pending.Load() > 0 {
			select {
			case recheck <- struct{}{}:
			default:
			}
		}
	}, stopped)
	stopped()
	waiters.Wait()
}

// FleetWaitingDeps is what the waiting view reads.
type FleetWaitingDeps struct {
	Jobs       *jobs.Store
	Nodes      nodeRoles
	Holds      PoolHolds
	SelfNodeID string
}

// FleetWaiting is the boards an open fleet run waits on, with what a person
// reads about each. A closed run, a run that waits on nothing, or an updater
// with no holds gives no boards.
func FleetWaiting(ctx context.Context, d FleetWaitingDeps, runID string) (proto.FleetWaiting, error) {
	out := proto.FleetWaiting{Boards: []proto.FleetWaitingBoard{}}
	if d.Holds == nil {
		return out, nil
	}
	job, err := d.Jobs.GetJob(ctx, runID)
	if err != nil {
		return out, fmt.Errorf("read run: %w", err)
	}
	if job == nil || job.Kind != "system.update" || (job.Status != jobs.StatusQueued && job.Status != jobs.StatusRunning) {
		return out, nil
	}
	steps, err := d.Jobs.ListSteps(ctx, runID)
	if err != nil {
		return out, fmt.Errorf("read run steps: %w", err)
	}
	var state systemPlanState
	for _, st := range steps {
		if st.Name == "plan" && len(st.Result) > 0 {
			if err := json.Unmarshal(st.Result, &state); err != nil {
				return out, fmt.Errorf("read plan result: %w", err)
			}
		}
	}
	planned := map[string]plannedTarget{}
	for _, t := range state.Targets {
		planned[t.NodeID] = t
	}
	var shown []string
	for _, id := range d.Holds.Waiting(runID) {
		t, ok := planned[id]
		other := d.Holds.UpdateHolder(id, runID)
		if !ok || (!t.WaitsForJob && other == "") {
			continue // free and queued for its slot, not waiting
		}
		b := proto.FleetWaitingBoard{NodeID: id, Canary: t.Canary, UpdateNowNote: fmt.Sprintf(msgUpdateNowNote, id)}
		if other != "" {
			b.Sentence, b.Confirmable = fmt.Sprintf(msgWaitUpdate, other, id), true
		} else {
			use, berr := d.Holds.Busy(ctx, []string{id})
			var u *runnerpools.BoardUse
			if bu, busy := use[id]; busy {
				u = &bu
			}
			if berr == nil && u == nil && !t.WaitUnread {
				continue // freed: it waits for nothing but its turn
			}
			n, nerr := d.Nodes.Get(ctx, id)
			online := nerr == nil && n != nil && computeStatus(n.LastSeen) == proto.StatusOnline
			b.Sentence, b.Confirmable = waitSentence(id, u, t.Canary, berr != nil || (t.WaitUnread && u == nil), online)
		}
		out.Boards = append(out.Boards, b)
		shown = append(shown, id)
	}
	if len(shown) > 0 && d.SelfNodeID != "" {
		if _, self := planned[d.SelfNodeID]; self {
			out.ControlPlaneNote = fmt.Sprintf(msgControlPlane, strings.Join(shown, ", "))
		}
	}
	return out, nil
}

// The refusals of Update now, each answered as a 409.
const (
	msgNotWaiting    = "%s is not waiting in this run."
	msgStillStarting = "The runner on %s is still starting; try Update now again in a moment."
)

// UpdateNowRefusal is Update now declining for a reason the person can act
// on; its message is theirs to read.
type UpdateNowRefusal struct{ Message string }

func (r *UpdateNowRefusal) Error() string { return r.Message }

// UpdateNow ends runID's wait on node for its CI job: it stops the job
// through the pool's one stop path, then forces the board, which passes the
// start point once the job's end is seen, or at once when that end cannot be
// confirmed. A node the run is not waiting on, or a runner still starting,
// is an *UpdateNowRefusal and changes nothing.
func UpdateNow(ctx context.Context, d FleetWaitingDeps, runID, node string) error {
	view, err := FleetWaiting(ctx, d, runID)
	if err != nil {
		return err
	}
	waiting := false
	for _, b := range view.Boards {
		waiting = waiting || b.NodeID == node
	}
	if !waiting {
		return &UpdateNowRefusal{Message: fmt.Sprintf(msgNotWaiting, node)}
	}
	out, err := d.Holds.StopJobs(ctx, node, runID)
	if err != nil {
		return fmt.Errorf("stop the CI job on %s: %w", node, err)
	}
	if out.Pending {
		return &UpdateNowRefusal{Message: fmt.Sprintf(msgStillStarting, node)}
	}
	if !d.Holds.Force(runID, node) {
		// The run released the board between the view and here.
		return &UpdateNowRefusal{Message: fmt.Sprintf(msgNotWaiting, node)}
	}
	return nil
}

// previewSentence is the preview's sentence for a target that would wait.
func previewSentence(ctx context.Context, holds PoolHolds, t plannedTarget) string {
	online := t.node == nil || computeStatus(t.node.LastSeen) == proto.StatusOnline
	if t.WaitUnread {
		s, _ := waitSentence(t.NodeID, nil, t.Canary, true, online)
		return s
	}
	use, err := holds.Busy(ctx, []string{t.NodeID})
	var u *runnerpools.BoardUse
	if bu, busy := use[t.NodeID]; busy {
		u = &bu
	}
	s, _ := waitSentence(t.NodeID, u, t.Canary, err != nil, online)
	return s
}

func tierIDs(ts []plannedTarget) []string {
	ids := make([]string, len(ts))
	for i, t := range ts {
		ids[i] = t.NodeID
	}
	return ids
}
