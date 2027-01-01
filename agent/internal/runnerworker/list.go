package runnerworker

import (
	"context"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// List answers one runner.worker.list (geekdojo/geekdojo-brain#1220): every
// attempt the node owns, with its state, whether it was started and its
// saved facts. It reads only: it never saves, removes or releases. A
// quarantined entry reads as quarantined whatever Docker reports; an entry
// with no container reads as absent once started, and as created before
// (saved before Create, or Create never ran).
func (s *Service) List(ctx context.Context, cmd proto.RunnerWorkerListCmd) proto.RunnerWorkerListAck {
	s.mu.Lock()
	defer s.mu.Unlock()
	owned, r := s.list(ctx, cmd)
	if r != nil {
		s.logRefusal(ctx, []any{"node_id", s.o.NodeID, "correlation_id", cmd.CorrelationID, "verb", proto.RunnerWorkerListVerb}, r)
		ack := proto.RunnerWorkerListAck{Refusal: r.Code, Message: r.message()}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	return proto.RunnerWorkerListAck{OK: true, Owned: owned}
}

func (s *Service) list(ctx context.Context, cmd proto.RunnerWorkerListCmd) ([]proto.RunnerWorkerOwned, *Refusal) {
	if r := s.checkTarget(cmd.Version, cmd.Validate, cmd.NodeID); r != nil {
		return nil, r
	}
	rec, err := s.o.Store.Load()
	if err != nil {
		return nil, refuse(proto.RunnerWorkerGenerationRecordUnreadable, "%s", err.Error())
	}
	cs, r := s.containers(ctx)
	if r != nil {
		return nil, r
	}
	out := make([]proto.RunnerWorkerOwned, 0, len(rec.Owned))
	for _, o := range rec.Owned {
		st := proto.RunnerWorkerOwnedCreated
		if o.Started {
			st = proto.RunnerWorkerOwnedAbsent
		}
		if w, ok := s.findWorker(cs, o.Scope); ok {
			obs, err := s.o.Runtime.Inspect(ctx, w.ID)
			if err != nil {
				r := refuse(proto.RunnerWorkerRuntimeError, "inspect: %s", err.Error())
				r.ContainerID = w.ID
				return nil, r
			}
			switch {
			case obs.State.Running:
				st = proto.RunnerWorkerOwnedRunning
			case obs.State.Status == "created":
				st = proto.RunnerWorkerOwnedCreated
			default:
				st = proto.RunnerWorkerOwnedExited
			}
		}
		if o.Quarantined {
			st = proto.RunnerWorkerOwnedQuarantined
		}
		out = append(out, proto.RunnerWorkerOwned{Scope: o.Scope, CorrelationID: o.CorrelationID, Started: o.Started, State: st, Exit: o.Exit})
	}
	return out, nil
}
