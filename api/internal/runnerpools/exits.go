package runnerpools

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Exits and recovery (geekdojo/geekdojo-brain#1229, #1220 hand-off items 1
// and 2): a worker's exit event marks its row, and Recover, run at api start
// and on every node registration, reads what the node owns and resubmits
// cleanup whose job has ended. Nothing runs on a timer.

// syncSet is a set safe for concurrent use.
type syncSet struct {
	mu sync.Mutex
	m  map[string]bool
}

// add adds k and answers whether it was new.
func (s *syncSet) add(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k] {
		return false
	}
	if s.m == nil {
		s.m = map[string]bool{}
	}
	s.m[k] = true
	return true
}

// OnExit records one worker exit event: a started row becomes exited, a
// releasing or retiring row keeps its phase with the facts, and a release
// that answered conflict is resubmitted (hand-off item 6). An event the
// ledger has no row for, or that does not decode, changes nothing.
func (c *Cleanup) OnExit(ctx context.Context, subject string, data []byte) {
	rep, err := c.d.Teardown.DecodeExited(subject, data)
	if err != nil {
		c.debug(ctx, "runnerpools.exit_unknown", "runner worker exit event not recorded", slog.String("err", err.Error()))
		return
	}
	r, known, err := c.d.Ledger.markExited(ctx, c.d.Log, exitFacts{NodeID: rep.NodeID, PoolID: rep.Scope.PoolID,
		AttemptID: rep.Scope.AttemptID, Exit: rep.Exit})
	switch {
	case err != nil:
		c.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner worker exit could not be recorded",
			slog.String("component", "runnerpools"), slog.String("event", "runnerpools.exit_unrecorded"),
			slog.String("node_id", rep.NodeID), slog.String("attempt_id", rep.Scope.AttemptID), slog.String("err", err.Error()))
		return
	case !known:
		c.debug(ctx, "runnerpools.exit_unknown", "runner worker exit for no reservation",
			slog.String("node_id", rep.NodeID), slog.String("attempt_id", rep.Scope.AttemptID))
		return
	}
	if r.Phase == proto.RunnerPoolPhaseReleasing && r.RefusalCode == CodeConflict {
		if err := c.resubmit(ctx, r); err != nil {
			c.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner release could not be resubmitted on its exit",
				slog.String("component", "runnerpools"), slog.String("event", "runnerpools.resubmit_failed"),
				slog.String("attempt_id", r.AttemptID), slog.String("err", err.Error()))
		}
	}
}

// Recover brings node's rows up to what the node reports: with no rows it
// asks the node nothing. A started row whose worker exited, or that the node
// no longer owns, becomes exited; then, whatever the node answered, every
// releasing or retiring row whose job has ended is resubmitted. A node no
// agent answered for is logged at DEBUG (the normal state at api start), an
// agent without the list verb is warned once per node, and any other list
// failure is returned.
func (c *Cleanup) Recover(ctx context.Context, node string) error {
	rows, err := c.d.Ledger.nodeRows(ctx, node)
	if err != nil || len(rows) == 0 {
		return err
	}
	owned, lerr := c.d.Teardown.List(ctx, node)
	if lerr == nil {
		byAttempt := map[string]proto.RunnerWorkerOwned{}
		for _, o := range owned {
			byAttempt[o.Scope.AttemptID] = o
		}
		for i, r := range rows {
			if r.Phase != proto.RunnerPoolPhaseStarted {
				continue
			}
			o, ok := byAttempt[r.AttemptID]
			if ok && o.State != proto.RunnerWorkerOwnedExited && o.State != proto.RunnerWorkerOwnedAbsent {
				continue
			}
			f := exitFacts{NodeID: node, PoolID: r.PoolID, AttemptID: r.AttemptID}
			if ok && o.Exit != nil {
				f.Exit = *o.Exit
			}
			if rows[i], _, err = c.d.Ledger.markExited(ctx, c.d.Log, f); err != nil {
				return err
			}
		}
	}
	var errs []error
	for _, r := range rows {
		if r.Phase == proto.RunnerPoolPhaseReleasing || r.Phase == proto.RunnerPoolPhaseRetiring {
			errs = append(errs, c.resubmit(ctx, r))
		}
	}
	var ref *runnerstart.Refusal
	switch {
	case lerr == nil:
	case errors.As(lerr, &ref) && ref.Code == runnerstart.CodeAgentUnavailable:
		c.debug(ctx, "runnerpools.recover_no_responder", "no agent answered the runner recovery", slog.String("node_id", node))
	case errors.As(lerr, &ref) && ref.Code == runnerstart.CodeUnsupported:
		if c.noListVerb.add(node) {
			c.d.Log.LogAttrs(ctx, slog.LevelWarn, "the node's agent cannot list its runner workers; update the node",
				slog.String("component", "runnerpools"), slog.String("event", "runnerpools.list_unsupported"),
				slog.String("node_id", node))
		}
	default:
		errs = append(errs, lerr)
	}
	return errors.Join(errs...)
}

// RecoverAll runs Recover for every node with a row: the api start's pass.
// Each failure is logged, as a registration's is.
func (c *Cleanup) RecoverAll(ctx context.Context) error {
	nodes, err := c.d.Ledger.liveNodes(ctx)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if err := c.Recover(ctx, n); err != nil {
			logRecoverFailed(ctx, c.d.Log, n, err)
		}
	}
	return nil
}

func (c *Cleanup) debug(ctx context.Context, event, msg string, attrs ...slog.Attr) {
	c.d.Log.LogAttrs(ctx, slog.LevelDebug, msg, append([]slog.Attr{slog.String("component", "runnerpools"), slog.String("event", event)}, attrs...)...)
}

func logRecoverFailed(ctx context.Context, log *slog.Logger, node string, err error) {
	log.LogAttrs(ctx, slog.LevelWarn, "runner recovery of a node failed",
		slog.String("component", "runnerpools"), slog.String("event", "runnerpools.recover_failed"),
		slog.String("node_id", node), slog.String("err", err.Error()))
}

// RecovererDeps is everything a Recoverer needs; every field is required.
// Ctx is the api's lifetime, the one each recovery runs under.
type RecovererDeps struct {
	Recover func(ctx context.Context, node string) error
	Ctx     context.Context
	Log     *slog.Logger
}

// Recoverer runs Recover for each registering node, single-flight per node:
// a registration during a run makes exactly one more run, and none is lost.
// Before Start it does nothing; the start pass that follows covers it.
type Recoverer struct {
	d       RecovererDeps
	mu      sync.Mutex
	started bool
	dirty   map[string]bool // a node's entry exists while its recovery runs
}

// NewRecoverer refuses a RecovererDeps with a nil field.
func NewRecoverer(d RecovererDeps) (*Recoverer, error) {
	switch {
	case d.Recover == nil:
		return nil, errors.New("runnerpools: NewRecoverer: Recover is nil")
	case d.Ctx == nil:
		return nil, errors.New("runnerpools: NewRecoverer: Ctx is nil")
	case d.Log == nil:
		return nil, errors.New("runnerpools: NewRecoverer: Log is nil")
	}
	return &Recoverer{d: d, dirty: map[string]bool{}}, nil
}

// Start lets registrations run recoveries.
func (r *Recoverer) Start() {
	r.mu.Lock()
	r.started = true
	r.mu.Unlock()
}

// OnRegistered is the inventory's registration hook: it returns at once,
// and n's recovery runs in its own goroutine.
func (r *Recoverer) OnRegistered(_ context.Context, n *proto.Node) {
	if n == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		return
	}
	if _, running := r.dirty[n.ID]; running {
		r.dirty[n.ID] = true
		return
	}
	r.dirty[n.ID] = false
	go r.run(n.ID)
}

func (r *Recoverer) run(node string) {
	for {
		if err := r.d.Recover(r.d.Ctx, node); err != nil {
			logRecoverFailed(r.d.Ctx, r.d.Log, node, err)
		}
		r.mu.Lock()
		if !r.dirty[node] {
			delete(r.dirty, node)
			r.mu.Unlock()
			return
		}
		r.dirty[node] = false
		r.mu.Unlock()
	}
}
