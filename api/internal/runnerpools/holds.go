package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// A hold is one running job's claim on boards: while it lasts, no pool may
// reserve or start on them (geekdojo/geekdojo-brain#1229). Holds live in
// memory, because every job that takes one ends (or is failed by
// jobs.Runner.Recover) in the same process: a restart starts with none.

// HoldKind is what a hold is for.
type HoldKind string

// The hold kinds, by name (ARCH-ID).
const (
	HoldBMC    HoldKind = "bmc"
	HoldUpdate HoldKind = "update"
	HoldFleet  HoldKind = "fleet"
)

// heldReason is the reason a kind gives in Held(), and the order a board
// held by several jobs takes its reason in.
var heldReason = []struct {
	kind   HoldKind
	reason string
}{
	{HoldFleet, reasonFleetHold},
	{HoldUpdate, reasonUpdateHold},
	{HoldBMC, reasonBMCHold},
}

// BoardUse is a board's one unfreed row that is past reserved: the pool job
// on it. Unconfirmable is a row whose cleanup left no way to tell when the
// board is free; JobRunning a row starting or started.
type BoardUse struct {
	PoolID        string
	AppID         string
	AttemptID     string
	Phase         string
	RefusalCode   string
	CorrelationID string
}

// JobRunning is whether one of the pool's CI jobs is on the board now.
func (u BoardUse) JobRunning() bool {
	return u.Phase == proto.RunnerPoolPhaseStarting || u.Phase == proto.RunnerPoolPhaseStarted
}

// Unconfirmable is whether the board's cleanup cannot say when it is free.
func (u BoardUse) Unconfirmable() bool {
	switch u.RefusalCode {
	case CodeCleanupUnresolved, CodeAgentUnavailable, CodeAgentUnsupported:
		return true
	}
	return false
}

// AppLister lists the apps (*apps.Store).
type AppLister interface {
	List(ctx context.Context) ([]*apps.App, error)
}

// JobStopper is the one stop path (*Cleanup).
type JobStopper interface {
	StopJobs(ctx context.Context, node, byJob string) (StopOutcome, error)
}

// HoldsDeps is everything Holds needs; every field is required. Apps, BMC
// and Grant serve ApplyRunning; Stop serves StopJobs.
type HoldsDeps struct {
	Store *Store
	Apps  AppLister
	BMC   BMCHost
	Grant GrantChecker
	Stop  JobStopper
	Log   *slog.Logger
}

// holdEntry is one job's hold. forced is the boards Update now ended the
// CI job wait of.
type holdEntry struct {
	kind   HoldKind
	nodes  map[string]bool
	forced map[string]bool
}

// Holds is every running job's hold, and the fleet start point: starting
// maps a board to the fleet runs marked as starting an update on it, each
// tagged with whether the run waited on the board. One mutex guards both; it
// is always innermost, held only to read, copy or change the maps, and
// released before any transaction begins and before Changed is signalled.
type Holds struct {
	d        HoldsDeps
	mu       sync.Mutex
	holds    map[string]*holdEntry
	starting map[string]map[string]bool
}

var _ HeldReader = (*Holds)(nil)

// NewHolds refuses a HoldsDeps with a nil field.
func NewHolds(d HoldsDeps) (*Holds, error) {
	switch {
	case d.Store == nil:
		return nil, errors.New("runnerpools: NewHolds: Store is nil")
	case d.Apps == nil:
		return nil, errors.New("runnerpools: NewHolds: Apps is nil")
	case d.BMC == nil:
		return nil, errors.New("runnerpools: NewHolds: BMC is nil")
	case d.Grant == nil:
		return nil, errors.New("runnerpools: NewHolds: Grant is nil")
	case d.Stop == nil:
		return nil, errors.New("runnerpools: NewHolds: Stop is nil")
	case d.Log == nil:
		return nil, errors.New("runnerpools: NewHolds: Log is nil")
	}
	return &Holds{d: d, holds: map[string]*holdEntry{}, starting: map[string]map[string]bool{}}, nil
}

// HoldForBMC holds node for the bmc.configure job jobID while node becomes
// the BMC host. It answers the board's pool job, if any; an error is a
// store read that failed, which the caller refuses on.
func (h *Holds) HoldForBMC(ctx context.Context, node, jobID string) (map[string]BoardUse, error) {
	return h.hold(ctx, HoldBMC, jobID, []string{node})
}

// HoldForUpdate holds node for the node.update job jobID. An error is a
// store read that failed; the hold is kept and the update goes ahead.
func (h *Holds) HoldForUpdate(ctx context.Context, node, jobID string) (map[string]BoardUse, error) {
	return h.hold(ctx, HoldUpdate, jobID, []string{node})
}

// HoldForFleet holds nodes for the system.update run runID and answers the
// boards a pool job is on. An error is a store read that failed: the caller
// treats every target as one whose use is unknown, never as free.
func (h *Holds) HoldForFleet(ctx context.Context, nodes []string, runID string) (map[string]BoardUse, error) {
	use, err := h.hold(ctx, HoldFleet, runID, nodes)
	if err == nil {
		h.d.Log.LogAttrs(ctx, slog.LevelInfo, "fleet update run holds its targets",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.fleet_hold"),
			slog.String("job_id", runID),
			slog.Any("targets", nodes),
			slog.Int("in_use", len(use)))
	}
	return use, err
}

// hold adds jobID's entry for nodes under the mutex, then, in one IMMEDIATE
// transaction, deletes every reserved row on those boards and reads their
// use. A transaction that began before the entry was added is seen by the
// delete; one that began after it reads the hold. A busy board's row is left
// as it is.
func (h *Holds) hold(ctx context.Context, kind HoldKind, jobID string, nodes []string) (map[string]BoardUse, error) {
	h.mu.Lock()
	e := h.holds[jobID]
	if e == nil {
		e = &holdEntry{kind: kind, nodes: map[string]bool{}}
		h.holds[jobID] = e
	}
	for _, n := range nodes {
		e.nodes[n] = true
	}
	h.mu.Unlock()
	use, freed, seq, err := h.d.Store.freeIdle(ctx, nodes)
	if err != nil {
		h.d.Log.LogAttrs(ctx, slog.LevelError, "runner pool use of held boards could not be read",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.hold_unread"),
			slog.String("kind", string(kind)),
			slog.String("job_id", jobID),
			slog.Int("nodes", len(nodes)),
			slog.String("err", err.Error()))
		return nil, err
	}
	for _, r := range freed {
		logChange(ctx, h.d.Log, "idle runner reservation freed for a hold", change{event: "runnerpools.hold_freed_idle", row: r, seq: seq},
			slog.String("kind", string(kind)), slog.String("job_id", jobID))
	}
	for _, n := range sortedKeys(use) {
		u := use[n]
		h.d.Log.LogAttrs(ctx, slog.LevelInfo, "held board has a runner pool job on it",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.hold_on_busy_board"),
			slog.String("node_id", n),
			slog.String("kind", string(kind)),
			slog.String("job_id", jobID),
			slog.String("pool_id", u.PoolID),
			slog.String("attempt_id", u.AttemptID),
			slog.String("phase", u.Phase))
	}
	return use, nil
}

// Release ends jobID's hold on nodes, or on every board when none is named,
// with jobID's start marks on them. Another job's hold on the same board is
// untouched. Changed is signalled.
func (h *Holds) Release(jobID string, nodes ...string) {
	h.mu.Lock()
	if e := h.holds[jobID]; e != nil {
		if len(nodes) == 0 {
			delete(h.holds, jobID)
		} else {
			for _, n := range nodes {
				delete(e.nodes, n)
				delete(e.forced, n)
			}
			if len(e.nodes) == 0 {
				delete(h.holds, jobID)
			}
		}
	}
	for n, runs := range h.starting {
		if len(nodes) > 0 && !slices.Contains(nodes, n) {
			continue
		}
		delete(runs, jobID)
		if len(runs) == 0 {
			delete(h.starting, n)
		}
	}
	h.mu.Unlock()
	h.d.Store.note.signal()
}

// StopJobs stops the pool job on node for the job byJob, through the one
// stop path: Update now's and the BMC host change's.
func (h *Holds) StopJobs(ctx context.Context, node, byJob string) (StopOutcome, error) {
	return h.d.Stop.StopJobs(ctx, node, byJob)
}

// Force marks node, which jobID holds, as one whose CI job wait Update now
// ended, and signals Changed. It answers false when jobID does not hold it.
func (h *Holds) Force(jobID, node string) bool {
	h.mu.Lock()
	e := h.holds[jobID]
	ok := e != nil && e.nodes[node]
	if ok {
		if e.forced == nil {
			e.forced = map[string]bool{}
		}
		e.forced[node] = true
	}
	h.mu.Unlock()
	if ok {
		h.d.Store.note.signal()
	}
	return ok
}

// Forced is whether Update now ended jobID's CI job wait on node.
func (h *Holds) Forced(jobID, node string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.holds[jobID]
	return e != nil && e.forced[node]
}

// Held is every held board with its reason: one per board, a fleet hold's
// first, then an update's, then a BMC change's.
func (h *Holds) Held() map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]string{}
	for _, hr := range heldReason {
		for _, e := range h.holds {
			if e.kind != hr.kind {
				continue
			}
			for n := range e.nodes {
				if out[n] == "" {
					out[n] = hr.reason
				}
			}
		}
	}
	return out
}

// Busy is the pool job on each of nodes that has one, read with no hold.
func (h *Holds) Busy(ctx context.Context, nodes []string) (map[string]BoardUse, error) {
	all, err := h.d.Store.boardUse(ctx, h.d.Store.db)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: read board use: %w", err)
	}
	out := map[string]BoardUse{}
	for _, n := range nodes {
		if u, ok := all[n]; ok {
			out[n] = u
		}
	}
	return out, nil
}

// Changed is closed at the next ledger row change, hold release or start
// mark removal. A waiter takes it before it reads its facts.
func (h *Holds) Changed() <-chan struct{} { return h.d.Store.note.changed() }

// BeginUpdate is the fleet start point for a board runID waited on: it marks
// runID as starting an update on node, and answers true, only when no other
// job holds node for an update and no other run is marked starting on it.
// It signals nothing.
func (h *Holds) BeginUpdate(node, runID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.otherLocked(node, runID) != "" {
		return false
	}
	h.markLocked(node, runID, true)
	return true
}

// MarkStart marks runID as starting an update on node, a board it did not
// wait on, so a run waiting on node sees it. It answers false, marking
// nothing, when another run that waited on node is marked starting there:
// the caller then takes node through the start point like a waited board.
func (h *Holds) MarkStart(node, runID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for run, waited := range h.starting[node] {
		if run != runID && waited {
			return false
		}
	}
	h.markLocked(node, runID, false)
	return true
}

func (h *Holds) markLocked(node, runID string, waited bool) {
	runs := h.starting[node]
	if runs == nil {
		runs = map[string]bool{}
		h.starting[node] = runs
	}
	runs[runID] = runs[runID] || waited
}

// UpdateHolder is the job whose update of node is in progress, other than
// runID's own: another job's update hold, else another run's start mark, or
// "" when there is none.
func (h *Holds) UpdateHolder(node, runID string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.otherLocked(node, runID)
}

func (h *Holds) otherLocked(node, runID string) string {
	for _, job := range sortedKeys(h.holds) {
		if e := h.holds[job]; job != runID && e.kind == HoldUpdate && e.nodes[node] {
			return job
		}
	}
	for _, run := range sortedKeys(h.starting[node]) {
		if run != runID {
			return run
		}
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ApplyRunning sets each node's Running for a caller whose capabilities are
// caps: nothing is read or set unless caps may read apps (apps.read). It
// lists the BMC host first, then the node's apps by name, the runner pool
// coordinators on it, and the pools it belongs to or runs a job for, each
// pool's entry marked while one of its CI jobs runs there. A node with
// nothing on it gets an empty, non-nil list. A failed read is an error, and
// then nothing is set.
func (h *Holds) ApplyRunning(ctx context.Context, caps authz.Set, nodes []*proto.Node) error {
	if !caps.HasOp(authz.OperationNamed("apps.read")) {
		return nil
	}
	all, err := h.d.Apps.List(ctx)
	if err != nil {
		return fmt.Errorf("runnerpools: list apps: %w", err)
	}
	bmc, err := h.d.BMC.Host(ctx)
	if err != nil {
		return fmt.Errorf("runnerpools: read the BMC host setting: %w", err)
	}
	pools, err := h.d.Store.Pools(ctx)
	if err != nil {
		return err
	}
	use, err := h.d.Store.boardUse(ctx, h.d.Store.db)
	if err != nil {
		return fmt.Errorf("runnerpools: read board use: %w", err)
	}
	byApp := map[string]*apps.App{}
	for _, a := range all {
		byApp[a.ID] = a
	}
	running := map[string][]proto.NodeWorkload{}
	if bmc != "" {
		running[bmc] = append(running[bmc], proto.NodeWorkload{Kind: proto.NodeWorkloadBMCHost})
	}
	slices.SortFunc(all, func(a, b *apps.App) int { return cmpNameID(a.Name, a.ID, b.Name, b.ID) })
	var coords []proto.NodeWorkload
	var coordNodes []string
	for _, a := range all {
		_, gerr := h.d.Grant.Check(ctx, a)
		var gr *GrantRefusal
		switch {
		case gerr == nil || (errors.As(gerr, &gr) && errors.Is(gr.Err, ErrRecordPending)):
			coords, coordNodes = append(coords, proto.NodeWorkload{Kind: proto.NodeWorkloadRunnerPoolCoordinator, AppID: a.ID, Name: a.Name}), append(coordNodes, a.TargetNode)
		case errors.As(gerr, &gr):
			running[a.TargetNode] = append(running[a.TargetNode], proto.NodeWorkload{Kind: proto.NodeWorkloadApp, AppID: a.ID, Name: a.Name})
		default:
			return fmt.Errorf("runnerpools: check app %s: %w", a.ID, gerr)
		}
	}
	for i, c := range coords {
		running[coordNodes[i]] = append(running[coordNodes[i]], c)
	}
	poolEntry := func(p PoolRef, node string) proto.NodeWorkload {
		w := proto.NodeWorkload{Kind: proto.NodeWorkloadRunnerPool, AppID: p.AppID}
		if a := byApp[p.AppID]; a != nil {
			w.Name = a.Name
		}
		u, ok := use[node]
		w.JobRunning = ok && u.PoolID == p.PoolID && u.JobRunning()
		return w
	}
	slices.SortFunc(pools, func(a, b PoolRef) int {
		return cmpNameID(nameOf(byApp[a.AppID]), a.PoolID, nameOf(byApp[b.AppID]), b.PoolID)
	})
	for _, p := range pools {
		for _, n := range p.Members {
			running[n] = append(running[n], poolEntry(p, n))
		}
		for n, u := range use {
			if u.PoolID == p.PoolID && u.JobRunning() && !slices.Contains(p.Members, n) {
				running[n] = append(running[n], poolEntry(p, n))
			}
		}
	}
	for _, n := range nodes {
		// A node the read covered with nothing on it is listed empty, not
		// left unset: [] on the wire, never "not listed" (proto.Node.Running).
		if n.Running = running[n.ID]; n.Running == nil {
			n.Running = []proto.NodeWorkload{}
		}
	}
	return nil
}

func nameOf(a *apps.App) string {
	if a == nil {
		return ""
	}
	return a.Name
}

func cmpNameID(an, aid, bn, bid string) int {
	switch {
	case an < bn:
		return -1
	case an > bn:
		return 1
	case aid < bid:
		return -1
	case aid > bid:
		return 1
	}
	return 0
}

// Waiting is the boards runID holds that it has not marked as starting an
// update on: the boards a fleet run is still waiting to start, in order.
func (h *Holds) Waiting(runID string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.holds[runID]
	if e == nil {
		return nil
	}
	var out []string
	for _, n := range sortedKeys(e.nodes) {
		if _, marked := h.starting[n][runID]; !marked {
			out = append(out, n)
		}
	}
	return out
}
