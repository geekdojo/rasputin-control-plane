package runnerworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// Verbs is the business surface the endpoint calls; *Service satisfies it.
type Verbs interface {
	Admit(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd) proto.RunnerWorkerAdmitAck
	Preload(ctx context.Context, cmd proto.RunnerWorkerPreloadCmd) proto.RunnerWorkerPreloadAck
}

// RegisterHandlers subscribes nodeID's runner.worker.admit and
// runner.worker.preload verbs on nc. main calls it only on a node whose
// worker network policy is wired.
func RegisterHandlers(nc *nats.Conn, nodeID string, svc Verbs, log *slog.Logger) ([]*nats.Subscription, error) {
	admit := proto.RunnerWorkerAdmitSubject(nodeID)
	a, err := nc.Subscribe(admit, func(m *nats.Msg) {
		ctx, cancel := context.WithTimeout(context.Background(), proto.RunnerWorkerAdmitWork)
		defer cancel()
		bus.Respond(m, handleAdmit(ctx, nodeID, svc, log, m.Data))
	})
	if err != nil {
		return nil, fmt.Errorf("subscribe %s: %w", admit, err)
	}
	preload := proto.RunnerWorkerPreloadSubject(nodeID)
	p, err := nc.Subscribe(preload, func(m *nats.Msg) {
		ctx, cancel := context.WithTimeout(context.Background(), proto.AppDeployWorkFor(0))
		defer cancel()
		bus.Respond(m, handlePreload(ctx, nodeID, svc, log, m.Data))
	})
	if err != nil {
		_ = a.Unsubscribe() // the first subscription must not outlive a failed registration
		return nil, fmt.Errorf("subscribe %s: %w", preload, err)
	}
	return []*nats.Subscription{a, p}, nil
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
