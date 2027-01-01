package runnerworker

import (
	"context"
	"fmt"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Remove answers one runner.worker.remove (geekdojo/geekdojo-brain#1220),
// under the admission lock. It removes only what it can prove is the
// attempt's: the container named workerName(scope) that carries the worker
// label and exactly the scope's labels, then the worker's network through
// the policy's Release. It reads a stopped worker's facts first and saves
// them, and answers OK only once no container carrying the scope's labels is
// left and the owned entry is dropped. A running worker is stopped only when
// the command asks. A scope with no entry and nothing on the node is
// already removed; one with no entry but a container carrying its labels is
// of unknown ownership and is left alone. A removal that fails after
// anything was touched quarantines the entry; a later remove retries it.
func (s *Service) Remove(ctx context.Context, cmd proto.RunnerWorkerRemoveCmd) proto.RunnerWorkerRemoveAck {
	s.mu.Lock()
	defer s.mu.Unlock()
	attrs := []any{"node_id", s.o.NodeID, "pool_id", cmd.Scope.PoolID, "generation", cmd.Scope.Generation,
		"attempt_id", cmd.Scope.AttemptID, "correlation_id", cmd.CorrelationID, "verb", proto.RunnerWorkerRemoveVerb}
	res, r := s.remove(ctx, cmd)
	if r != nil {
		if res.unresolved {
			// The removal failed part way: ERROR, with the detail in the log
			// only (TC-1220-06).
			s.o.Log.Error("rasputin-agent: runnerworker: a worker's removal could not be verified; the board stays out of the pool",
				append(attrs, "event", "runnerworker.cleanup_unresolved", "reason", string(r.Code), "quarantined", res.quarantined, "detail", r.Detail)...)
		} else {
			s.logRefusal(ctx, attrs, r)
		}
		ack := proto.RunnerWorkerRemoveAck{Refusal: r.Code, Message: r.message(), CorrelationID: cmd.CorrelationID}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	if res.already {
		s.o.Log.Info("rasputin-agent: runnerworker: nothing of the attempt is on this node",
			append(attrs, "event", "runnerworker.already_removed", "reason", "already_removed")...)
		return proto.RunnerWorkerRemoveAck{OK: true, CorrelationID: cmd.CorrelationID}
	}
	exitAttrs := []any{"container_id", res.containerID, "exit_code", nil, "oom_killed", nil, "refusal_reason", ""}
	if res.exit != nil {
		exitAttrs = []any{"container_id", res.containerID, "exit_code", res.exit.ExitCode, "oom_killed", res.exit.OOMKilled,
			"refusal_reason", string(res.exit.RefusalReason)}
	}
	s.o.Log.Info("rasputin-agent: runnerworker: a worker is removed",
		append(append(attrs, "event", "runnerworker.removed", "reason", "removed"), exitAttrs...)...)
	return proto.RunnerWorkerRemoveAck{OK: true, CorrelationID: cmd.CorrelationID, Exit: res.exit}
}

// removal is what a remove did: whether nothing was there, the facts it
// answers with, the worker it removed, and, on a refusal, whether the
// removal failed part way and whether the entry was saved quarantined.
type removal struct {
	already     bool
	exit        *proto.RunnerWorkerExit
	containerID string
	unresolved  bool
	quarantined bool
}

func (s *Service) remove(ctx context.Context, cmd proto.RunnerWorkerRemoveCmd) (removal, *Refusal) {
	var res removal
	// (a) The command.
	if r := s.checkTarget(cmd.Version, cmd.Validate, cmd.NodeID); r != nil {
		return res, r
	}
	// (b) The owned entry.
	rec, err := s.o.Store.Load()
	if err != nil {
		return res, refuse(proto.RunnerWorkerGenerationRecordUnreadable, "%s", err.Error())
	}
	cs, r := s.containers(ctx)
	if r != nil {
		return res, r
	}
	i := rec.owned(cmd.Scope)
	if i < 0 {
		if left := s.scoped(cs, cmd.Scope); len(left) > 0 {
			r := refuse(proto.RunnerWorkerCleanupUnresolved, "no owned entry, and %d container(s) carry the scope's labels: ownership unknown", len(left))
			r.Conflicts = left
			return res, r
		}
		res.already = true
		return res, nil
	}
	entry := rec.Owned[i]
	res.exit = entry.Exit
	ref := WorkerRef{Scope: cmd.Scope, Name: workerName(cmd.Scope), Labels: workerLabels(s.o.NodeID, cmd.Scope)}

	// (c) The worker's facts, and (d) its removal. An absent worker keeps
	// the facts already saved.
	if w, ok := s.findWorker(cs, cmd.Scope); ok {
		res.containerID = w.ID
		obs, err := s.o.Runtime.Inspect(ctx, w.ID)
		if err != nil {
			r := refuse(proto.RunnerWorkerRuntimeError, "inspect: %s", err.Error())
			r.ContainerID = w.ID
			return res, r
		}
		if obs.State.Running && !cmd.StopRunning {
			r := refuse(proto.RunnerWorkerRunning, "the worker is running and the command does not ask to stop it")
			r.ContainerID = w.ID
			return res, r
		}
		exit := s.readFacts(ctx, entry, w.ID, obs.State)
		res.exit = &exit
		entry.Exit = &exit
		rec = replaceOwned(rec, i, entry)
		if err := s.o.Store.Save(rec); err != nil {
			return res, refuse(proto.RunnerWorkerRuntimeError, "save the worker's facts: %s", err.Error()).said(saveFailed)
		}
		if err := s.o.Runtime.Remove(ctx, w.ID); err != nil {
			return s.unresolved(res, rec, i, "remove %s: %s", w.ID, err.Error())
		}
	}
	// (e) The network.
	if err := s.o.Network.Release(ctx, ref); err != nil {
		return s.unresolved(res, rec, i, "release the network: %s", err.Error())
	}
	// (f) Nothing of the scope is left.
	after, err := s.o.Runtime.Containers(ctx)
	if err != nil {
		return s.unresolved(res, rec, i, "list containers: %s", err.Error())
	}
	if left := s.scoped(after, cmd.Scope); len(left) > 0 {
		return s.unresolved(res, rec, i, "%d container(s) still carry the scope's labels: %v", len(left), left)
	}
	// (g) Verified: the entry goes.
	if err := s.o.Store.Save(rec.without(cmd.Scope)); err != nil {
		return s.unresolved(res, rec, i, "save the removal: %s", err.Error())
	}
	return res, nil
}

// unresolved quarantines entry i, where the save works, and refuses.
func (s *Service) unresolved(res removal, rec Reservation, i int, format string, args ...any) (removal, *Refusal) {
	res.unresolved = true
	e := rec.Owned[i]
	e.Quarantined = true
	detail := fmt.Sprintf(format, args...)
	if err := s.o.Store.Save(replaceOwned(rec, i, e)); err != nil {
		detail += "; the quarantine could not be saved: " + err.Error()
	} else {
		res.quarantined = true
	}
	return res, refuse(proto.RunnerWorkerCleanupUnresolved, "%s", detail)
}

// replaceOwned is rec with entry i replaced by e, on a copy of Owned.
func replaceOwned(rec Reservation, i int, e OwnedAttempt) Reservation {
	rec.Owned = slices.Clone(rec.Owned)
	rec.Owned[i] = e
	return rec
}

// scoped is the ids of every container carrying exactly scope's labels: the
// worker, a look-alike, or its network's proxy.
func (s *Service) scoped(cs []docker.WorkerContainer, scope proto.RunnerWorkerScope) []string {
	var ids []string
	for _, c := range cs {
		if s.scopeLabels(c.Labels, scope) {
			ids = append(ids, c.ID)
		}
	}
	return ids
}
