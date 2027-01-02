package runnerworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// Verbs is the business surface the endpoint calls; *Service satisfies it.
type Verbs interface {
	Admit(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd) proto.RunnerWorkerAdmitAck
	Preload(ctx context.Context, cmd proto.RunnerWorkerPreloadCmd) proto.RunnerWorkerPreloadAck
	Start(ctx context.Context, cmd proto.RunnerWorkerStartCmd) proto.RunnerWorkerStartAck
	Remove(ctx context.Context, cmd proto.RunnerWorkerRemoveCmd) proto.RunnerWorkerRemoveAck
	List(ctx context.Context, cmd proto.RunnerWorkerListCmd) proto.RunnerWorkerListAck
}

// RegisterHandlers subscribes nodeID's runner.worker.admit, preload, start,
// remove and list verbs on nc. main calls it only on a node whose worker
// network policy is wired. A failed subscription unsubscribes every earlier
// one, so none outlives a failed registration.
func RegisterHandlers(nc *nats.Conn, nodeID string, svc Verbs, log *slog.Logger) ([]*nats.Subscription, error) {
	verbs := []struct {
		subject string
		bound   time.Duration
		handle  func(ctx context.Context, data []byte) any
	}{
		{proto.RunnerWorkerAdmitSubject(nodeID), proto.RunnerWorkerAdmitWork,
			func(ctx context.Context, d []byte) any { return handleAdmit(ctx, nodeID, svc, log, d) }},
		{proto.RunnerWorkerPreloadSubject(nodeID), proto.AppDeployWorkFor(0),
			func(ctx context.Context, d []byte) any { return handlePreload(ctx, nodeID, svc, log, d) }},
		{proto.RunnerWorkerStartSubject(nodeID), proto.RunnerWorkerStartWork,
			func(ctx context.Context, d []byte) any { return handleStart(ctx, nodeID, svc, log, d) }},
		{proto.RunnerWorkerRemoveSubject(nodeID), proto.RunnerWorkerRemoveWork,
			func(ctx context.Context, d []byte) any { return handleRemove(ctx, nodeID, svc, log, d) }},
		{proto.RunnerWorkerListSubject(nodeID), proto.RunnerWorkerRemoveWork,
			func(ctx context.Context, d []byte) any { return handleList(ctx, nodeID, svc, log, d) }},
	}
	subs := make([]*nats.Subscription, 0, len(verbs))
	for _, v := range verbs {
		sub, err := nc.Subscribe(v.subject, func(m *nats.Msg) {
			ctx, cancel := context.WithTimeout(context.Background(), v.bound)
			defer cancel()
			bus.Respond(m, v.handle(ctx, m.Data))
		})
		if err != nil {
			for _, earlier := range subs {
				_ = earlier.Unsubscribe() // a subscription that is already gone has nothing to undo
			}
			return nil, fmt.Errorf("subscribe %s: %w", v.subject, err)
		}
		subs = append(subs, sub)
	}
	return subs, nil
}

func handleRemove(ctx context.Context, nodeID string, svc Verbs, log *slog.Logger, data []byte) proto.RunnerWorkerRemoveAck {
	var cmd proto.RunnerWorkerRemoveCmd
	if corr, r := decode(data, &cmd); r != nil {
		logDecodeRefusal(ctx, log, nodeID, corr, proto.RunnerWorkerRemoveVerb, r)
		ack := proto.RunnerWorkerRemoveAck{Refusal: r.Code, Message: r.message(), CorrelationID: corr}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	return svc.Remove(ctx, cmd)
}

func handleList(ctx context.Context, nodeID string, svc Verbs, log *slog.Logger, data []byte) proto.RunnerWorkerListAck {
	var cmd proto.RunnerWorkerListCmd
	if corr, r := decode(data, &cmd); r != nil {
		logDecodeRefusal(ctx, log, nodeID, corr, proto.RunnerWorkerListVerb, r)
		ack := proto.RunnerWorkerListAck{Refusal: r.Code, Message: r.message()}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	return svc.List(ctx, cmd)
}

// startDecodeDetail is the one log detail of a start body that did not
// decode: the decoder's own message can quote the body, which carries the
// registration.
const startDecodeDetail = "the start command did not decode"

func handleStart(ctx context.Context, nodeID string, svc Verbs, log *slog.Logger, data []byte) proto.RunnerWorkerStartAck {
	var cmd proto.RunnerWorkerStartCmd
	if _, r := decode(data, &cmd); r != nil {
		r.Detail = startDecodeDetail
		// The correlation id is the admission's, nested; a body that did not
		// decode is not read for it.
		logDecodeRefusal(ctx, log, nodeID, "", proto.RunnerWorkerStartVerb, r)
		ack := proto.RunnerWorkerStartAck{Refusal: r.Code, Message: r.message()}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	return svc.Start(ctx, cmd)
}

func handleAdmit(ctx context.Context, nodeID string, svc Verbs, log *slog.Logger, data []byte) proto.RunnerWorkerAdmitAck {
	var cmd proto.RunnerWorkerAdmitCmd
	if corr, r := decode(data, &cmd); r != nil {
		logDecodeRefusal(ctx, log, nodeID, corr, proto.RunnerWorkerAdmitVerb, r)
		ack := proto.RunnerWorkerAdmitAck{Refusal: r.Code, Message: r.message()}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	return svc.Admit(ctx, cmd)
}

func handlePreload(ctx context.Context, nodeID string, svc Verbs, log *slog.Logger, data []byte) proto.RunnerWorkerPreloadAck {
	var cmd proto.RunnerWorkerPreloadCmd
	if corr, r := decode(data, &cmd); r != nil {
		logDecodeRefusal(ctx, log, nodeID, corr, proto.RunnerWorkerPreloadVerb, r)
		ack := proto.RunnerWorkerPreloadAck{Refusal: r.Code, Message: r.message()}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	return svc.Preload(ctx, cmd)
}

// logDecodeRefusal logs a command that did not decode, with the node and,
// when the body carried one, its correlation id.
func logDecodeRefusal(ctx context.Context, log *slog.Logger, nodeID, correlationID, verb string, r *Refusal) {
	log.Log(ctx, slog.LevelWarn, "rasputin-agent: runnerworker: a command did not decode",
		"node_id", nodeID, "correlation_id", correlationID,
		"event", "runnerworker.refused", "verb", verb, "reason", string(r.Code), "detail", r.Detail)
}

// decode reads the version first and leniently, so a command of another
// version is told which one this agent speaks whatever else it carries; then
// it decodes strictly: an unknown field or trailing data is malformed. It
// also returns the body's correlation id, best effort, for the log of a
// command that did not decode: empty when the body is not an object or the
// id is not a string.
func decode(data []byte, into any) (string, *Refusal) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", refuse(proto.RunnerWorkerMalformed, "not a JSON object: %s", err.Error())
	}
	var corr string
	if raw, ok := probe["correlationId"]; ok {
		_ = json.Unmarshal(raw, &corr) // best effort: a non-string leaves it empty
	}
	raw, ok := probe["version"]
	if !ok {
		return corr, refuse(proto.RunnerWorkerUnsupportedVersion, "no version")
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return corr, refuse(proto.RunnerWorkerMalformed, "version: %s", err.Error())
	}
	switch n := v.(type) {
	case nil:
		return corr, refuse(proto.RunnerWorkerUnsupportedVersion, "version is null")
	case float64:
		if n != proto.RunnerWorkerOpVersion {
			return corr, refuse(proto.RunnerWorkerUnsupportedVersion, "version %v", n)
		}
	default:
		return corr, refuse(proto.RunnerWorkerMalformed, "version is not a number")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return corr, refuse(proto.RunnerWorkerMalformed, "%s", err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return corr, refuse(proto.RunnerWorkerMalformed, "trailing data after the command")
	}
	return corr, nil
}
