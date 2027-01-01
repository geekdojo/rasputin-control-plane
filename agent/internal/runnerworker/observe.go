package runnerworker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Exits (geekdojo/geekdojo-brain#1220). A started worker's exit is a fact
// Docker reports: `docker wait` returns when the worker ends, and the agent
// then reads the exit code, the OOM flag and jobgate's refusal line, saves
// them on the owned entry and publishes RunnerWorkerExited. A publish that
// does not reach the bus loses nothing: the facts are saved, and the list
// verb reports them. Nothing here polls or sleeps.

// workerLogTail is how many of the worker's last log lines are read for
// jobgate's line: the runner prints two lines after it (F-1224-36).
const workerLogTail = 64

// Run reconciles the node's owned attempts with Docker once, at agent start,
// and stores ctx for every exit watch from then on. It returns when the
// reconcile is done; the watches run on. For each started entry: a running
// worker is watched; one that exited while the agent was down, and has no
// saved facts, has them read, saved and published once; an absent one gets
// neither a watch nor invented facts. The reconcile's Docker calls run
// under mu, so they are bounded by proto.RunnerWorkerRemoveWork, as a remove
// is: a wedged daemon then stalls the agent's start for that long, not for
// ever (F-1220-22). The watches run on ctx itself.
func (s *Service) Run(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runCtx = ctx
	work, cancel := context.WithTimeout(ctx, proto.RunnerWorkerRemoveWork)
	defer cancel()
	rec, err := s.o.Store.Load()
	if err != nil {
		s.o.Log.Error("rasputin-agent: runnerworker: the reservation record could not be read to reconcile the node's workers",
			"node_id", s.o.NodeID, "event", "runnerworker.reconcile_failed", "reason", "load", "detail", err.Error())
		return
	}
	if !slices.ContainsFunc(rec.Owned, func(o OwnedAttempt) bool { return o.Started && !o.Quarantined }) {
		return // nothing started to reconcile, so no call to Docker
	}
	cs, err := s.o.Runtime.Containers(work)
	if err != nil {
		s.o.Log.Error("rasputin-agent: runnerworker: the node's containers could not be listed to reconcile its workers",
			"node_id", s.o.NodeID, "event", "runnerworker.reconcile_failed", "reason", "containers", "detail", err.Error())
		return
	}
	for _, o := range rec.Owned {
		if !o.Started || o.Quarantined {
			continue
		}
		w, ok := s.findWorker(cs, o.Scope)
		if !ok {
			continue
		}
		obs, err := s.o.Runtime.Inspect(work, w.ID)
		if err != nil {
			s.o.Log.Warn("rasputin-agent: runnerworker: an owned worker could not be inspected; list and remove recover it",
				append(s.ownedAttrs(o), "event", "runnerworker.reconcile_failed", "reason", "inspect", "container_id", w.ID, "detail", err.Error())...)
			continue
		}
		switch {
		case obs.State.Running:
			s.watch(o.Scope, o.CorrelationID, w.ID)
		case o.Exit == nil && obs.State.Status != "created":
			s.recordExit(work, o.Scope, w.ID, s.readFacts(work, o, w.ID, obs.State))
		}
	}
}

// watch waits for the worker id to exit, in its own goroutine on Run's
// context. It never blocks: the caller holds mu. Before Run there is no
// context to watch on, and the exit is recovered by Run and by list.
func (s *Service) watch(scope proto.RunnerWorkerScope, correlationID, id string) {
	if s.runCtx == nil {
		s.o.Log.Warn("rasputin-agent: runnerworker: a worker's exit is not watched: the service is not running",
			"node_id", s.o.NodeID, "pool_id", scope.PoolID, "generation", scope.Generation, "attempt_id", scope.AttemptID,
			"correlation_id", correlationID, "event", "runnerworker.unwatched", "container_id", id)
		return
	}
	if s.watching[id] {
		return
	}
	s.watching[id] = true
	go s.waitExit(s.runCtx, scope, id)
}

// waitExit is one watch: docker wait, without mu, then the facts under mu,
// for the entry that still owns this very container. An entry a remove
// already dropped is left alone (F-1220-14). docker wait is unbounded: a
// worker runs as long as its job. The Docker calls after it run under mu, so
// they are bounded by proto.RunnerWorkerRemoveWork (F-1220-22).
func (s *Service) waitExit(ctx context.Context, scope proto.RunnerWorkerScope, id string) {
	code, werr := s.o.Runtime.Wait(ctx, id)
	s.mu.Lock()
	defer s.mu.Unlock()
	work, cancel := context.WithTimeout(ctx, proto.RunnerWorkerRemoveWork)
	defer cancel()
	delete(s.watching, id)
	rec, err := s.o.Store.Load()
	if err != nil {
		s.o.Log.Error("rasputin-agent: runnerworker: a worker exited and the reservation record could not be read; list and remove recover it",
			"node_id", s.o.NodeID, "attempt_id", scope.AttemptID, "event", "runnerworker.exit_unrecorded", "container_id", id, "detail", err.Error())
		return
	}
	i := rec.owned(scope)
	if i < 0 || rec.Owned[i].ContainerID != id {
		s.o.Log.Debug("rasputin-agent: runnerworker: a worker exited after its removal",
			"node_id", s.o.NodeID, "attempt_id", scope.AttemptID, "event", "runnerworker.exit_after_remove", "container_id", id)
		return
	}
	o := rec.Owned[i]
	switch {
	case werr == nil:
		st := docker.WorkerState{Status: "exited", ExitCode: code}
		if obs, err := s.o.Runtime.Inspect(work, id); err == nil && !obs.State.Running {
			st = obs.State
		}
		s.recordExit(work, scope, id, s.readFacts(work, o, id, st))
	case errors.Is(werr, docker.ErrNoSuchContainer):
		// Gone without an exit to read; a remove, or list, settles it.
	case ctx.Err() != nil:
		// The agent is stopping; Run reconciles at the next start.
	default:
		obs, err := s.o.Runtime.Inspect(work, id)
		if err == nil && !obs.State.Running && obs.State.Status != "created" {
			s.recordExit(work, scope, id, s.readFacts(work, o, id, obs.State))
			return
		}
		s.o.Log.Warn("rasputin-agent: runnerworker: a worker's exit could not be awaited; list and remove recover it",
			append(s.ownedAttrs(o), "event", "runnerworker.wait_failed", "container_id", id, "detail", werr.Error())...)
	}
}

// readFacts reads a stopped worker's facts: the state's exit code and OOM
// flag, and jobgate's refusal from the worker's last log lines. A log that
// cannot be read leaves the refusal out, and is logged at WARN.
func (s *Service) readFacts(ctx context.Context, o OwnedAttempt, id string, st docker.WorkerState) proto.RunnerWorkerExit {
	exit := proto.RunnerWorkerExit{ExitCode: st.ExitCode, OOMKilled: st.OOMKilled}
	logs, err := s.o.Runtime.Logs(ctx, id, workerLogTail)
	if err != nil {
		s.o.Log.Warn("rasputin-agent: runnerworker: a worker's log could not be read; its facts carry no refusal reason",
			append(s.ownedAttrs(o), "event", "runnerworker.logs_failed", "container_id", id, "detail", err.Error())...)
		return exit
	}
	defer clear(logs)
	if r, ok := proto.LastJobRefusal(logs); ok {
		exit.RefusalReason, exit.RefusalEvent = r.Reason, r.Event
	}
	return exit
}

// recordExit saves exit on scope's entry and publishes it, under mu. A save
// that fails is logged and nothing is published: list and remove read the
// facts again. A publish that fails is logged at WARN; the facts stay saved.
func (s *Service) recordExit(ctx context.Context, scope proto.RunnerWorkerScope, id string, exit proto.RunnerWorkerExit) {
	rec, err := s.o.Store.Load()
	if err != nil {
		s.o.Log.Error("rasputin-agent: runnerworker: a worker's exit could not be recorded",
			"node_id", s.o.NodeID, "attempt_id", scope.AttemptID, "event", "runnerworker.exit_unrecorded", "container_id", id, "detail", err.Error())
		return
	}
	i := rec.owned(scope)
	if i < 0 {
		return
	}
	o := rec.Owned[i]
	o.Exit = &exit
	rec = replaceOwned(rec, i, o)
	attrs := append(s.ownedAttrs(o), "container_id", id, "exit_code", exit.ExitCode, "oom_killed", exit.OOMKilled,
		"refusal_reason", string(exit.RefusalReason))
	if err := s.o.Store.Save(rec); err != nil {
		s.o.Log.Error("rasputin-agent: runnerworker: a worker's exit could not be recorded",
			append(attrs, "event", "runnerworker.exit_unrecorded", "detail", err.Error())...)
		return
	}
	s.o.Log.Info("rasputin-agent: runnerworker: a worker exited", append(attrs, "event", "runnerworker.exited")...)
	body, err := json.Marshal(proto.RunnerWorkerExited{Version: proto.RunnerWorkerOpVersion, NodeID: s.o.NodeID,
		Scope: scope, CorrelationID: o.CorrelationID, Exit: exit})
	if err == nil {
		err = s.o.Publisher.Publish(proto.RunnerWorkerExitedSubject(s.o.NodeID), body)
	}
	if err != nil {
		s.o.Log.Log(ctx, slog.LevelWarn, "rasputin-agent: runnerworker: a worker's exit was not published; the list verb reports it",
			append(attrs, "event", "runnerworker.exit_unpublished", "detail", err.Error())...)
	}
}

// ownedAttrs are the fields every record about an owned attempt carries.
func (s *Service) ownedAttrs(o OwnedAttempt) []any {
	return []any{"node_id", s.o.NodeID, "pool_id", o.Scope.PoolID, "generation", o.Scope.Generation,
		"attempt_id", o.Scope.AttemptID, "correlation_id", o.CorrelationID}
}

// findWorker is scope's worker: the container named workerName(scope) that
// carries the worker label and exactly the scope's labels. A look-alike
// under another name is never it.
func (s *Service) findWorker(cs []docker.WorkerContainer, scope proto.RunnerWorkerScope) (docker.WorkerContainer, bool) {
	name := workerName(scope)
	for _, c := range cs {
		if c.Name == name && c.Labels[proto.RunnerWorkerLabel] == proto.RunnerWorkerLabelValue && s.scopeLabels(c.Labels, scope) {
			return c, true
		}
	}
	return docker.WorkerContainer{}, false
}

// scopeLabels reports whether labels carry exactly scope's scope labels.
func (s *Service) scopeLabels(labels map[string]string, scope proto.RunnerWorkerScope) bool {
	for k, v := range proto.RunnerWorkerScopeLabels(s.o.NodeID, scope) {
		if labels[k] != v {
			return false
		}
	}
	return true
}
