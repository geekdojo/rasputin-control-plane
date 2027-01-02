package runnerstart

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// admitBound bounds one admission request: the agent's own bound on an
// admission, and room for the bus.
const admitBound = proto.RunnerWorkerAdmitWork + 30*time.Second

// Admit asks nodeID's agent to admit cmd, the reservation record's
// admission: the node creates the worker and answers an ack
// (geekdojo/geekdojo-brain#1230). The ack is returned as the agent sent it.
// A refused or undecodable ack is a CodeNodeRefused, and no answer is a
// CodeAgentUnavailable, with inventory's reading of the silence; both are
// spent, and each is logged once at WARN.
func (s *Service) Admit(ctx context.Context, nodeID string, cmd proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, error) {
	ctx, cancel := context.WithTimeout(ctx, admitBound)
	defer cancel()
	ack, ref := s.admit(ctx, nodeID, cmd)
	if ref == nil {
		return ack, nil
	}
	reason := string(ref.Code)
	if ack.Refusal != "" {
		reason = string(ack.Refusal)
	}
	s.d.Log.LogAttrs(ctx, slog.LevelWarn, "the node refused or did not answer a runner worker admission",
		slog.String("component", "runnerstart"),
		slog.String("event", "runnerstart.admit_refused"),
		slog.String("node_id", nodeID),
		slog.String("attempt_id", cmd.Scope.AttemptID),
		slog.String("correlation_id", cmd.CorrelationID),
		slog.String("reason", reason))
	return ack, ref
}

func (s *Service) admit(ctx context.Context, nodeID string, cmd proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, *Refusal) {
	body, err := json.Marshal(cmd)
	if err != nil {
		return proto.RunnerWorkerAdmitAck{}, refusal(CodeEncodeFailed, true, errors.New("the admission could not be encoded"))
	}
	data, err := s.request(ctx, proto.RunnerWorkerAdmitSubject(nodeID), body)
	if err != nil {
		ref := refusal(CodeAgentUnavailable, true, err)
		var sn *silentNode
		if errors.As(err, &sn) {
			ref.Message = sn.nr.String() + spentSentence
		}
		return proto.RunnerWorkerAdmitAck{}, ref
	}
	var ack proto.RunnerWorkerAdmitAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return proto.RunnerWorkerAdmitAck{}, refusal(CodeNodeRefused, true, errors.New("the node's answer is not an admission ack"))
	}
	if !ack.OK {
		return ack, refusal(CodeNodeRefused, true, fmt.Errorf("the node refused: %s", ack.Refusal))
	}
	return ack, nil
}

// Preload asks nodeID's agent to preload cmd's image and the proxy image. It
// returns the agent's ack unchanged, or the transport error (a *silentNode
// when no agent answered).
func (s *Service) Preload(ctx context.Context, nodeID string, cmd proto.RunnerWorkerPreloadCmd) (proto.RunnerWorkerPreloadAck, error) {
	body, err := json.Marshal(cmd)
	if err != nil {
		return proto.RunnerWorkerPreloadAck{}, fmt.Errorf("runnerstart: encode the preload: %w", err)
	}
	data, err := s.request(ctx, proto.RunnerWorkerPreloadSubject(nodeID), body)
	if err != nil {
		return proto.RunnerWorkerPreloadAck{}, err
	}
	var ack proto.RunnerWorkerPreloadAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return proto.RunnerWorkerPreloadAck{}, errors.New("runnerstart: the node's answer is not a preload ack")
	}
	return ack, nil
}
