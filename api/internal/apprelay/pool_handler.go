package apprelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// PoolOps is the runner pool's business service the pool handler calls
// (*runnerpools.Service).
type PoolOps interface {
	Capacity(ctx context.Context, c runnerpools.Caller) (proto.RunnerPoolReply, error)
	Reserve(ctx context.Context, c runnerpools.Caller, poolID string, generation uint64, targetKey string) (proto.RunnerPoolReply, error)
	Start(ctx context.Context, c runnerpools.Caller, poolID string, generation uint64, attemptID string) (proto.RunnerPoolReply, error)
	Release(ctx context.Context, c runnerpools.Caller, poolID, attemptID string) (proto.RunnerPoolReply, error)
	Retire(ctx context.Context, c runnerpools.Caller, poolID, attemptID string) (proto.RunnerPoolReply, error)
	Reservations(ctx context.Context, c runnerpools.Caller, poolID string, afterSeq uint64) (proto.RunnerPoolReply, error)
}

// PoolHandlerDeps is everything a PoolHandler needs. IDs returns a fresh
// correlation id.
type PoolHandlerDeps struct {
	Service PoolOps
	Log     *slog.Logger
	IDs     func() string
}

// poolMaxInFlight bounds the pool calls being answered at once; a call past
// it is answered unavailable at once.
const poolMaxInFlight = 64

// poolCallBound bounds one call, below the agent's 15 s bound on the whole
// relay call, and above the ledger's 10 s hold on Reservations (F-1228-17).
const poolCallBound = 12 * time.Second

// The pool handler's own sentences.
const (
	msgPoolBusy        = "The control plane is busy; try again."
	msgPoolUnavailable = "The control plane could not complete the call; try again later."
)

// PoolHandler is the bus endpoint for a coordinator's runner pool calls
// (geekdojo/geekdojo-brain#1228). Each call is answered in its own goroutine,
// so one held call (a Reservations hold) never delays another.
type PoolHandler struct {
	d     PoolHandlerDeps
	sem   chan struct{}
	wg    sync.WaitGroup
	bound time.Duration
}

// NewPoolHandler refuses a PoolHandlerDeps with a nil field.
func NewPoolHandler(d PoolHandlerDeps) (*PoolHandler, error) {
	switch {
	case d.Service == nil:
		return nil, errors.New("apprelay: NewPoolHandler: PoolHandlerDeps.Service is nil")
	case d.Log == nil:
		return nil, errors.New("apprelay: NewPoolHandler: PoolHandlerDeps.Log is nil")
	case d.IDs == nil:
		return nil, errors.New("apprelay: NewPoolHandler: PoolHandlerDeps.IDs is nil")
	}
	return &PoolHandler{d: d, sem: make(chan struct{}, poolMaxInFlight), bound: poolCallBound}, nil
}

// Subscribe subscribes the handler to every node's pool calls on nc, and
// answers on nc. main calls it before agents are admitted to the bus.
func (h *PoolHandler) Subscribe(nc *nats.Conn) (*nats.Subscription, error) {
	sub, err := nc.Subscribe(proto.RunnerPoolCallFilter, func(m *nats.Msg) {
		h.Dispatch(nc, m.Subject, m.Reply, m.Data)
	})
	if err != nil {
		return nil, fmt.Errorf("apprelay: subscribe %s: %w", proto.RunnerPoolCallFilter, err)
	}
	return sub, nil
}

// Close waits until every call in flight has been answered. The caller
// unsubscribes first, so no new call arrives.
func (h *PoolHandler) Close() { h.wg.Wait() }

// Dispatch answers one call in its own goroutine, or at once with
// unavailable when poolMaxInFlight calls are already in flight.
func (h *PoolHandler) Dispatch(pub Publisher, subject, reply string, data []byte) {
	select {
	case h.sem <- struct{}{}:
	default:
		ctx := context.Background()
		node, ok := proto.RunnerPoolCallNode(subject)
		if !ok || !validReply(node, reply) {
			h.dropped(ctx, subject, reply)
			return
		}
		cid := h.d.IDs()
		h.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner pool call refused: too many calls in flight",
			slog.String("component", "apprelay"),
			slog.String("event", "apprelay.pool_busy"),
			slog.String("node", node),
			slog.String("correlation_id", cid))
		h.publish(ctx, pub, reply, proto.RunnerPoolReply{Code: proto.RunnerPoolUnavailable, Message: msgPoolBusy, CorrelationID: cid})
		return
	}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer func() { <-h.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), h.bound)
		defer cancel()
		h.Handle(ctx, pub, subject, reply, data)
	}()
}

// Handle answers one call. The node is the one the subject names, which the
// broker lets only that node publish; the app is the one its agent stamped.
// A reply subject outside that node's own reply prefix is refused and
// nothing is published.
func (h *PoolHandler) Handle(ctx context.Context, pub Publisher, subject, reply string, data []byte) {
	node, ok := proto.RunnerPoolCallNode(subject)
	if !ok || !validReply(node, reply) {
		h.dropped(ctx, subject, reply)
		return
	}
	cid := h.d.IDs()
	var call proto.RunnerPoolCall
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&call); err != nil || dec.More() {
		h.answer(ctx, pub, reply, node, call, cid, nil, &runnerpools.Refusal{Code: proto.RunnerPoolInvalid,
			Message: "The call is not valid: the body is not a pool call.", Reason: "the body is not a pool call"})
		return
	}
	if call.Version != proto.RunnerPoolOpVersion {
		h.answer(ctx, pub, reply, node, call, cid, nil, &runnerpools.Refusal{Code: proto.RunnerPoolUnsupportedVersion,
			Message: fmt.Sprintf("This control plane answers pool calls of version %d only.", proto.RunnerPoolOpVersion),
			Reason:  fmt.Sprintf("version %d", call.Version)})
		return
	}
	c := runnerpools.Caller{Node: node, AppID: call.AppID}
	var r proto.RunnerPoolReply
	var err error
	switch call.Op {
	case proto.RunnerPoolCapacityOp:
		r, err = h.d.Service.Capacity(ctx, c)
	case proto.RunnerPoolReserveOp:
		r, err = h.d.Service.Reserve(ctx, c, call.PoolID, call.Generation, call.TargetKey)
	case proto.RunnerPoolStartOp:
		r, err = h.d.Service.Start(ctx, c, call.PoolID, call.Generation, call.AttemptID)
	case proto.RunnerPoolReleaseOp:
		r, err = h.d.Service.Release(ctx, c, call.PoolID, call.AttemptID)
	case proto.RunnerPoolRetireOp:
		r, err = h.d.Service.Retire(ctx, c, call.PoolID, call.AttemptID)
	case proto.RunnerPoolReservationsOp:
		r, err = h.d.Service.Reservations(ctx, c, call.PoolID, call.AfterSeq)
	default:
		err = &runnerpools.Refusal{Code: proto.RunnerPoolInvalid, Message: "The call is not valid: the operation is not a pool operation.", Reason: "unknown op"}
	}
	var ref *runnerpools.Refusal
	switch {
	case errors.As(err, &ref):
		h.answer(ctx, pub, reply, node, call, cid, nil, ref)
	case err != nil:
		h.answer(ctx, pub, reply, node, call, cid, err, nil)
	default:
		r.CorrelationID = cid
		if r.Code == proto.RunnerPoolAccepted {
			h.d.Log.LogAttrs(ctx, slog.LevelInfo, "runner start accepted",
				append(poolAttrs(node, call, cid, "apprelay.pool_start_accepted"), slog.String("job_id", r.JobID))...)
		}
		h.publish(ctx, pub, reply, r)
	}
}

// answer replies with a refusal or a failure, logged at its level: a
// forged, stale or invalid call and a ledger policy code at WARN; paused and
// unbound at DEBUG; the rest at INFO; a failure of the store, the ledger or
// the job runner at ERROR, answered unavailable with a fixed sentence.
func (h *PoolHandler) answer(ctx context.Context, pub Publisher, reply, node string, call proto.RunnerPoolCall, cid string, failure error, ref *runnerpools.Refusal) {
	if ref == nil {
		h.d.Log.LogAttrs(ctx, slog.LevelError, "runner pool call failed",
			append(poolAttrs(node, call, cid, "apprelay.pool_failed"), slog.String("err", failure.Error()))...)
		h.publish(ctx, pub, reply, proto.RunnerPoolReply{Code: proto.RunnerPoolUnavailable, Message: msgPoolUnavailable, CorrelationID: cid})
		return
	}
	level := slog.LevelInfo
	switch ref.Code {
	case proto.RunnerPoolForbidden, proto.RunnerPoolStaleGrantCode, proto.RunnerPoolStaleGeneration, proto.RunnerPoolInvalid,
		proto.RunnerPoolUnsupportedVersion, proto.RunnerPoolAtLimit, proto.RunnerPoolNoEligibleNode, proto.RunnerPoolOtherScope:
		level = slog.LevelWarn
	case proto.RunnerPoolPaused, proto.RunnerPoolUnbound:
		level = slog.LevelDebug
	}
	h.d.Log.LogAttrs(ctx, level, "runner pool call refused",
		append(poolAttrs(node, call, cid, "apprelay.pool_refused"), slog.String("code", ref.Code), slog.String("reason", ref.Reason))...)
	r := proto.RunnerPoolReply{Code: ref.Code, Message: ref.Message, CorrelationID: cid}
	if ref.Code == proto.RunnerPoolStaleGeneration {
		r.CurrentGeneration = ref.CurrentGeneration
	}
	if ref.Code == proto.RunnerPoolUnsupportedVersion {
		r.SupportedVersions = []int{proto.RunnerPoolOpVersion}
	}
	h.publish(ctx, pub, reply, r)
}

func (h *PoolHandler) dropped(ctx context.Context, subject, reply string) {
	h.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner pool call dropped: its reply subject is not the calling node's",
		slog.String("component", "apprelay"),
		slog.String("event", "apprelay.reply_refused"),
		slog.String("subject", subject),
		slog.String("reply", reply))
}

// poolAttrs are the fields every pool call record carries.
func poolAttrs(node string, call proto.RunnerPoolCall, cid, event string) []slog.Attr {
	return []slog.Attr{
		slog.String("component", "apprelay"),
		slog.String("event", event),
		slog.String("node", node),
		slog.String("app_id", call.AppID),
		slog.String("pool_id", call.PoolID),
		slog.String("op", call.Op),
		slog.String("attempt_id", call.AttemptID),
		slog.String("correlation_id", cid),
	}
}

func (h *PoolHandler) publish(ctx context.Context, pub Publisher, subject string, r proto.RunnerPoolReply) {
	b, err := json.Marshal(r)
	if err == nil {
		err = pub.Publish(subject, b)
	}
	if err != nil {
		h.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner pool reply not sent",
			slog.String("component", "apprelay"),
			slog.String("event", "apprelay.reply_failed"),
			slog.String("correlation_id", r.CorrelationID),
			slog.String("err", err.Error()))
	}
}
