package runnerworker

import (
	"context"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Start answers one start (geekdojo/geekdojo-brain#1219). Under the
// admission lock, in this order: the command's scope; the fence, which must
// hold the admission's reservation, not yet started; Recheck's checks of the
// worker; the network policy's Verify; the record of the start; and then the
// one write of the registration on the worker's stdin. A refusal at any step
// stops before the write. The registration is never logged, never kept, and
// never in the ack. A started worker's exit is watched from then on
// (observe.go).
func (s *Service) Start(ctx context.Context, cmd proto.RunnerWorkerStartCmd) proto.RunnerWorkerStartAck {
	s.mu.Lock()
	defer s.mu.Unlock()
	attrs := append(s.logAttrs(cmd.Admission), "verb", proto.RunnerWorkerStartVerb)
	id, r := s.start(ctx, cmd)
	if r != nil {
		s.logRefusal(ctx, attrs, r)
		ack := proto.RunnerWorkerStartAck{Refusal: r.Code, Message: r.message()}
		switch r.Code {
		case proto.RunnerWorkerUnsupportedVersion:
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		case proto.RunnerWorkerStaleGeneration:
			ack.CurrentGeneration = r.Current
		}
		return ack
	}
	s.o.Log.Info("rasputin-agent: runnerworker: a worker is started",
		append(attrs, "event", "runnerworker.started", "reason", "started", "container_id", id)...)
	return proto.RunnerWorkerStartAck{OK: true}
}

func (s *Service) start(ctx context.Context, cmd proto.RunnerWorkerStartCmd) (string, *Refusal) {
	a := cmd.Admission
	if r := s.checkCommand(cmd.Version, cmd.Validate, a.NodeID, a.Image); r != nil {
		return "", r
	}
	rec, err := s.o.Store.Load()
	if err != nil {
		return "", refuse(proto.RunnerWorkerGenerationRecordUnreadable, "%s", err.Error())
	}
	if !rec.holds(a.Scope) {
		return "", s.stale(rec, "the persisted reservation is generation %d", rec.Generation)
	}
	if rec.Started {
		return "", refuse(proto.RunnerWorkerAlreadyStarted, "generation %d was started", rec.Generation)
	}
	w, r := s.recheck(ctx, a)
	if r != nil {
		return "", r
	}
	if err := s.o.Network.Verify(ctx, workerRef(s.o.NodeID, a)); err != nil {
		r := refuse(proto.RunnerWorkerNetworkPolicyUnavailable, "verify: %s", err.Error())
		r.ContainerID = w.ID
		return "", r
	}
	// Recorded before the write, so a crash between the two can never let a
	// second start write a second registration: the attempt is spent. The
	// owned entry records the start and the worker's id in the same save
	// (F-1220-18), so its exit is matched to it; a worker admitted by an
	// agent that kept no entry gets one here.
	rec.Started = true
	i := rec.owned(a.Scope)
	if i < 0 {
		rec.Owned = append(rec.Owned, OwnedAttempt{Scope: a.Scope, CorrelationID: a.CorrelationID})
		i = len(rec.Owned) - 1
	}
	rec.Owned = slices.Clone(rec.Owned)
	rec.Owned[i].Started, rec.Owned[i].ContainerID = true, w.ID
	if err := s.o.Store.Save(rec); err != nil {
		return "", refuse(proto.RunnerWorkerRuntimeError, "save the start: %s", err.Error()).said(saveFailed)
	}
	line := []byte(cmd.EncodedJITConfig.Reveal())
	defer clear(line)
	if err := s.o.Runtime.StartWithStdin(ctx, w.ID, line, proto.RunnerWorkerShimReadyLine); err != nil {
		r := refuse(proto.RunnerWorkerStartFailed, "%s", err.Error())
		r.ContainerID = w.ID
		return "", r
	}
	s.watch(a.Scope, a.CorrelationID, w.ID)
	return w.ID, nil
}
