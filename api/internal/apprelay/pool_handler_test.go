package apprelay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
)

// fakePool is PoolOps answering from answer, counting its calls.
type fakePool struct {
	calls  atomic.Int32
	answer func(ctx context.Context, op string, c runnerpools.Caller) (proto.RunnerPoolReply, error)
	seen   sync.Map // op -> Caller
}

func (f *fakePool) do(ctx context.Context, op string, c runnerpools.Caller) (proto.RunnerPoolReply, error) {
	f.calls.Add(1)
	f.seen.Store(op, c)
	if f.answer == nil {
		return proto.RunnerPoolReply{Code: proto.RunnerPoolOK}, nil
	}
	return f.answer(ctx, op, c)
}

func (f *fakePool) Capacity(ctx context.Context, c runnerpools.Caller) (proto.RunnerPoolReply, error) {
	return f.do(ctx, proto.RunnerPoolCapacityOp, c)
}
func (f *fakePool) Reserve(ctx context.Context, c runnerpools.Caller, _ string, _ uint64, _ string) (proto.RunnerPoolReply, error) {
	return f.do(ctx, proto.RunnerPoolReserveOp, c)
}
func (f *fakePool) Start(ctx context.Context, c runnerpools.Caller, _ string, _ uint64, _ string) (proto.RunnerPoolReply, error) {
	return f.do(ctx, proto.RunnerPoolStartOp, c)
}
func (f *fakePool) Release(ctx context.Context, c runnerpools.Caller, _, _ string) (proto.RunnerPoolReply, error) {
	return f.do(ctx, proto.RunnerPoolReleaseOp, c)
}
func (f *fakePool) Retire(ctx context.Context, c runnerpools.Caller, _, _ string) (proto.RunnerPoolReply, error) {
	return f.do(ctx, proto.RunnerPoolRetireOp, c)
}
func (f *fakePool) Reservations(ctx context.Context, c runnerpools.Caller, _ string, _ uint64) (proto.RunnerPoolReply, error) {
	return f.do(ctx, proto.RunnerPoolReservationsOp, c)
}

func newPoolHandler(t *testing.T, svc PoolOps) (*PoolHandler, *logkittest.Recorder) {
	t.Helper()
	log, rec := logkittest.New()
	n := atomic.Int64{}
	h, err := NewPoolHandler(PoolHandlerDeps{Service: svc, Log: log, IDs: func() string { return fmt.Sprintf("cid-%d", n.Add(1)) }})
	if err != nil {
		t.Fatal(err)
	}
	return h, rec
}

const poolNode = "nodea"

func poolReply() string { return proto.AppSecretReplyPrefix(poolNode) + "tok1" }

func poolCall(t *testing.T, c proto.RunnerPoolCall) []byte {
	t.Helper()
	if c.Version == 0 {
		c.Version = proto.RunnerPoolOpVersion
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (c *capture) poolReply(t *testing.T) proto.RunnerPoolReply {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.data) != 1 {
		t.Fatalf("published %d replies, want 1", len(c.data))
	}
	var r proto.RunnerPoolReply
	if err := json.Unmarshal(c.data[0], &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func eventsOf(rec *logkittest.Recorder, ev string) []slog.Record {
	var out []slog.Record
	for _, r := range rec.Records() {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "event" && a.Value.String() == ev {
				out = append(out, r)
			}
			return true
		})
	}
	return out
}

func attrMap(r slog.Record) map[string]string {
	m := map[string]string{}
	r.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value.String(); return true })
	return m
}

// TC-1228-09: the bus endpoint's parsing. Version 2 is unsupported_version
// with supportedVersions [1]; an unknown field or a non-JSON body is invalid;
// a reply subject outside the node's prefix, or holding a wildcard, is
// dropped with a WARN naming the subject, and nothing is published.
func TestPoolHandler_TC1228_09_Parsing(t *testing.T) {
	ctx := context.Background()
	svc := &fakePool{}
	subject := proto.RunnerPoolCallSubject(poolNode)
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"version 2":     {poolCall(t, proto.RunnerPoolCall{Version: 2, AppID: "a", Op: proto.RunnerPoolCapacityOp}), proto.RunnerPoolUnsupportedVersion},
		"unknown field": {[]byte(`{"version":1,"appId":"a","op":"pool.capacity","nodeId":"other"}`), proto.RunnerPoolInvalid},
		"not JSON":      {[]byte(`not json`), proto.RunnerPoolInvalid},
		"trailing data": {[]byte(`{"version":1,"appId":"a","op":"pool.capacity"}{}`), proto.RunnerPoolInvalid},
		"unknown op":    {poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: "pool.steal"}), proto.RunnerPoolInvalid},
	} {
		h, _ := newPoolHandler(t, svc)
		pub := &capture{}
		h.Handle(ctx, pub, subject, poolReply(), c.data)
		r := pub.poolReply(t)
		if r.Code != c.want || r.CorrelationID == "" || r.Message == "" {
			t.Errorf("TC-1228-09 %s: %+v, want %s with a sentence and a correlation ID", name, r, c.want)
		}
		if c.want == proto.RunnerPoolUnsupportedVersion && (len(r.SupportedVersions) != 1 || r.SupportedVersions[0] != 1) {
			t.Errorf("TC-1228-09 supportedVersions = %v, want [1]", r.SupportedVersions)
		}
	}
	if n := svc.calls.Load(); n != 0 {
		t.Errorf("TC-1228-09 the service was called %d times", n)
	}
	for name, reply := range map[string]string{
		"another node's prefix": proto.AppSecretReplyPrefix("nodeb") + "tok",
		"a wildcard":            proto.AppSecretReplyPrefix(poolNode) + "*",
		"no token":              proto.AppSecretReplyPrefix(poolNode),
		"the secret subject":    proto.AppSecretCallSubject(poolNode),
	} {
		h, rec := newPoolHandler(t, svc)
		pub := &capture{}
		h.Handle(ctx, pub, subject, reply, poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolCapacityOp}))
		if len(pub.data) != 0 {
			t.Errorf("TC-1228-09 %s: published %d replies", name, len(pub.data))
		}
		if w := eventsOf(rec, "apprelay.reply_refused"); len(w) != 1 || w[0].Level != slog.LevelWarn || attrMap(w[0])["subject"] != subject {
			t.Errorf("TC-1228-09 %s: %d reply_refused records", name, len(w))
		}
	}
	// A subject that is not a pool call's is dropped too.
	h, _ := newPoolHandler(t, svc)
	pub := &capture{}
	h.Handle(ctx, pub, proto.AppSecretCallSubject(poolNode), poolReply(), poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolCapacityOp}))
	if len(pub.data) != 0 || svc.calls.Load() != 0 {
		t.Error("TC-1228-09 a secret subject reached the pool handler")
	}
}

// TC-1228-04 and TC-1228-28 (the handler's logging): a refusal is answered
// with its code, sentence and correlation ID and logged at its level with
// every field; a service failure is unavailable with a fixed sentence, at
// ERROR with the internal error; an accepted start is logged at INFO. The
// node is the subject's and the app the stamped one.
func TestPoolHandler_TC1228_04_28_CodesAndLevels(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		err   error
		reply proto.RunnerPoolReply
		code  string
		level slog.Level
		event string
	}{
		{"forbidden", &runnerpools.Refusal{Code: proto.RunnerPoolForbidden, Message: "m.", Reason: "r"}, proto.RunnerPoolReply{}, proto.RunnerPoolForbidden, slog.LevelWarn, "apprelay.pool_refused"},
		{"stale_grant", &runnerpools.Refusal{Code: proto.RunnerPoolStaleGrantCode, Message: "m.", Reason: "r"}, proto.RunnerPoolReply{}, proto.RunnerPoolStaleGrantCode, slog.LevelWarn, "apprelay.pool_refused"},
		{"stale_generation", &runnerpools.Refusal{Code: proto.RunnerPoolStaleGeneration, Message: "m.", Reason: "r", CurrentGeneration: 4}, proto.RunnerPoolReply{}, proto.RunnerPoolStaleGeneration, slog.LevelWarn, "apprelay.pool_refused"},
		{"invalid", &runnerpools.Refusal{Code: proto.RunnerPoolInvalid, Message: "m.", Reason: "r"}, proto.RunnerPoolReply{}, proto.RunnerPoolInvalid, slog.LevelWarn, "apprelay.pool_refused"},
		{"at_limit", &runnerpools.Refusal{Code: proto.RunnerPoolAtLimit, Message: "m.", Reason: "r"}, proto.RunnerPoolReply{}, proto.RunnerPoolAtLimit, slog.LevelWarn, "apprelay.pool_refused"},
		{"paused", &runnerpools.Refusal{Code: proto.RunnerPoolPaused, Message: "m.", Reason: "r"}, proto.RunnerPoolReply{}, proto.RunnerPoolPaused, slog.LevelDebug, "apprelay.pool_refused"},
		{"unbound", &runnerpools.Refusal{Code: proto.RunnerPoolUnbound, Message: "m.", Reason: "r"}, proto.RunnerPoolReply{}, proto.RunnerPoolUnbound, slog.LevelDebug, "apprelay.pool_refused"},
		{"unsupported", &runnerpools.Refusal{Code: proto.RunnerPoolUnsupported, Message: runnerpools.MsgUnsupported, Reason: "r"}, proto.RunnerPoolReply{}, proto.RunnerPoolUnsupported, slog.LevelInfo, "apprelay.pool_refused"},
		{"store failure", errors.New("database is locked"), proto.RunnerPoolReply{}, proto.RunnerPoolUnavailable, slog.LevelError, "apprelay.pool_failed"},
		{"accepted", nil, proto.RunnerPoolReply{Code: proto.RunnerPoolAccepted, JobID: "j1", Seq: 3}, proto.RunnerPoolAccepted, slog.LevelInfo, "apprelay.pool_start_accepted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			svc := &fakePool{answer: func(context.Context, string, runnerpools.Caller) (proto.RunnerPoolReply, error) {
				return c.reply, c.err
			}}
			h, rec := newPoolHandler(t, svc)
			pub := &capture{}
			h.Handle(ctx, pub, proto.RunnerPoolCallSubject(poolNode), poolReply(),
				poolCall(t, proto.RunnerPoolCall{AppID: "APP1", Op: proto.RunnerPoolStartOp, PoolID: "P1", AttemptID: "AT1", Generation: 3}))
			r := pub.poolReply(t)
			if r.Code != c.code || r.CorrelationID == "" {
				t.Errorf("reply %+v, want %s with a correlation ID", r, c.code)
			}
			if c.code == proto.RunnerPoolUnavailable && (r.Message != msgPoolUnavailable || strings.Contains(r.Message, "locked")) {
				t.Errorf("unavailable sentence %q", r.Message)
			}
			if (c.code == proto.RunnerPoolStaleGeneration) != (r.CurrentGeneration == 4) {
				t.Errorf("currentGeneration %d", r.CurrentGeneration)
			}
			recs := eventsOf(rec, c.event)
			if len(recs) != 1 || recs[0].Level != c.level {
				t.Fatalf("%d %s records (level %v), want one at %s", len(recs), c.event, recs, c.level)
			}
			a := attrMap(recs[0])
			for k, v := range map[string]string{"component": "apprelay", "node": poolNode, "app_id": "APP1", "pool_id": "P1",
				"op": proto.RunnerPoolStartOp, "attempt_id": "AT1", "correlation_id": r.CorrelationID} {
				if a[k] != v {
					t.Errorf("field %s = %q, want %q", k, a[k], v)
				}
			}
			if c.event == "apprelay.pool_failed" && a["err"] != "database is locked" {
				t.Errorf("err = %q", a["err"])
			}
			if c.event == "apprelay.pool_refused" && a["reason"] == "" {
				t.Error("no reason")
			}
			if got, _ := svc.seen.Load(proto.RunnerPoolStartOp); got != (runnerpools.Caller{Node: poolNode, AppID: "APP1"}) {
				t.Errorf("the service saw %+v", got)
			}
		})
	}
}

// TC-1228-23: one held call never delays another; the 65th in flight is
// unavailable at once with WARN pool_busy; a call past the bound answers
// unavailable; a Reservations hold at the contract's maximum, scaled, ends
// ok with no ERROR; Close waits for in-flight calls.
func TestPoolHandler_TC1228_23_Concurrency(t *testing.T) {
	t.Run("(a) a held call does not delay another", func(t *testing.T) {
		release := make(chan struct{})
		svc := &fakePool{answer: func(_ context.Context, op string, _ runnerpools.Caller) (proto.RunnerPoolReply, error) {
			if op == proto.RunnerPoolReservationsOp {
				<-release
			}
			return proto.RunnerPoolReply{Code: proto.RunnerPoolOK}, nil
		}}
		h, _ := newPoolHandler(t, svc)
		held, quick := &capture{}, &capture{}
		h.Dispatch(held, proto.RunnerPoolCallSubject(poolNode), poolReply(), poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolReservationsOp}))
		start := time.Now()
		h.Dispatch(quick, proto.RunnerPoolCallSubject("nodeb"), proto.AppSecretReplyPrefix("nodeb")+"t", poolCall(t, proto.RunnerPoolCall{AppID: "b", Op: proto.RunnerPoolCapacityOp}))
		waitFor(t, func() bool { quick.mu.Lock(); defer quick.mu.Unlock(); return len(quick.data) == 1 })
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("TC-1228-23 (a) the second call took %s behind the held one", d)
		}
		held.mu.Lock()
		n := len(held.data)
		held.mu.Unlock()
		if n != 0 {
			t.Error("TC-1228-23 (a) the held call answered before it was released")
		}
		close(release)
		h.Close()
	})
	t.Run("(b) the 65th answers busy and (e) Close waits", func(t *testing.T) {
		release := make(chan struct{})
		svc := &fakePool{answer: func(context.Context, string, runnerpools.Caller) (proto.RunnerPoolReply, error) {
			<-release
			return proto.RunnerPoolReply{Code: proto.RunnerPoolOK}, nil
		}}
		h, rec := newPoolHandler(t, svc)
		pubs := make([]*capture, poolMaxInFlight)
		for i := range pubs {
			pubs[i] = &capture{}
			h.Dispatch(pubs[i], proto.RunnerPoolCallSubject(poolNode), poolReply(), poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolCapacityOp}))
		}
		waitFor(t, func() bool { return svc.calls.Load() == poolMaxInFlight })
		busy := &capture{}
		h.Dispatch(busy, proto.RunnerPoolCallSubject(poolNode), poolReply(), poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolCapacityOp}))
		if r := busy.poolReply(t); r.Code != proto.RunnerPoolUnavailable || r.Message != "The control plane is busy; try again." {
			t.Errorf("TC-1228-23 (b) the 65th: %+v", r)
		}
		if w := eventsOf(rec, "apprelay.pool_busy"); len(w) != 1 || w[0].Level != slog.LevelWarn {
			t.Errorf("TC-1228-23 (b) %d pool_busy records", len(w))
		}
		closed := make(chan struct{})
		go func() { h.Close(); close(closed) }()
		select {
		case <-closed:
			t.Fatal("TC-1228-23 (e) Close returned with calls in flight")
		case <-time.After(50 * time.Millisecond):
		}
		close(release)
		<-closed
		for i, p := range pubs {
			if len(p.data) != 1 {
				t.Errorf("TC-1228-23 (e) call %d was not answered before Close returned", i)
			}
		}
	})
	t.Run("(c) past the bound and (d) a hold at the maximum", func(t *testing.T) {
		// Scaled: the bound is 120 ms, the hold 100 ms, the same 10:12 ratio.
		const bound, hold = 120 * time.Millisecond, 100 * time.Millisecond
		svc := &fakePool{answer: func(ctx context.Context, op string, _ runnerpools.Caller) (proto.RunnerPoolReply, error) {
			if op == proto.RunnerPoolReservationsOp {
				select {
				case <-time.After(hold):
					return proto.RunnerPoolReply{Code: proto.RunnerPoolOK}, nil
				case <-ctx.Done():
					return proto.RunnerPoolReply{}, ctx.Err()
				}
			}
			<-ctx.Done()
			return proto.RunnerPoolReply{}, fmt.Errorf("the store: %w", ctx.Err())
		}}
		h, rec := newPoolHandler(t, svc)
		h.bound = bound
		slow, held := &capture{}, &capture{}
		start := time.Now()
		h.Dispatch(slow, proto.RunnerPoolCallSubject(poolNode), poolReply(), poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolCapacityOp}))
		h.Dispatch(held, proto.RunnerPoolCallSubject(poolNode), poolReply(), poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolReservationsOp}))
		h.Close()
		if r := slow.poolReply(t); r.Code != proto.RunnerPoolUnavailable {
			t.Errorf("TC-1228-23 (c) past the bound: %+v", r)
		}
		if d := time.Since(start); d > 15*bound {
			t.Errorf("TC-1228-23 (c) answered after %s", d)
		}
		if r := held.poolReply(t); r.Code != proto.RunnerPoolOK {
			t.Errorf("TC-1228-23 (d) the hold: %+v, want ok", r)
		}
		errs := 0
		for _, r := range rec.AtLevel(slog.LevelError) {
			if attrMap(r)["op"] == proto.RunnerPoolReservationsOp {
				errs++
			}
		}
		if errs != 0 {
			t.Errorf("TC-1228-23 (d) the hold logged %d ERRORs", errs)
		}
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("the condition never held within 5 s")
		}
		time.Sleep(time.Millisecond)
	}
}

// TC-1228-24: on one bus with both handlers subscribed a pool call never reaches the secret handler nor a
// secret call the pool handler.
func TestPoolHandler_TC1228_24_SecretRelayUnchanged(t *testing.T) {
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	secretCalls := &countingCaller{}
	sh, err := NewHandler(HandlerDeps{Service: secretCalls, Log: slog.New(slog.DiscardHandler), IDs: func() string { return "c" }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sh.Subscribe(nc); err != nil {
		t.Fatal(err)
	}
	pool := &fakePool{}
	ph, _ := newPoolHandler(t, pool)
	psub, err := ph.Subscribe(nc)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(subject string, body []byte) {
		t.Helper()
		reply := proto.AppSecretReplyPrefix(poolNode) + "r" + fmt.Sprint(time.Now().UnixNano())
		sub, err := nc.SubscribeSync(reply)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sub.Unsubscribe() }()
		if err := nc.PublishRequest(subject, reply, body); err != nil {
			t.Fatal(err)
		}
		if _, err := sub.NextMsg(5 * time.Second); err != nil {
			t.Fatalf("no reply on %s: %v", subject, err)
		}
	}
	ask(proto.RunnerPoolCallSubject(poolNode), poolCall(t, proto.RunnerPoolCall{AppID: "a", Op: proto.RunnerPoolCapacityOp}))
	if secretCalls.n.Load() != 0 || pool.calls.Load() != 1 {
		t.Errorf("TC-1228-24 a pool call: secret handler %d, pool %d; want 0, 1", secretCalls.n.Load(), pool.calls.Load())
	}
	sc, _ := json.Marshal(proto.AppSecretCall{AppID: "01J9ZK3Q0M8X7Y6W5V4T3S2R1A", Op: proto.AppSecretRead, Name: "db-password"})
	ask(proto.AppSecretCallSubject(poolNode), sc)
	if secretCalls.n.Load() != 1 || pool.calls.Load() != 1 {
		t.Errorf("TC-1228-24 a secret call: secret handler %d, pool %d; want 1, 1", secretCalls.n.Load(), pool.calls.Load())
	}
	_ = psub.Unsubscribe()
	ph.Close()
}

// NewPoolHandler refuses a nil dependency.
func TestPoolHandler_NewRefusesNil(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	ids := func() string { return "c" }
	for name, d := range map[string]PoolHandlerDeps{
		"service": {Log: log, IDs: ids}, "log": {Service: &fakePool{}, IDs: ids}, "ids": {Service: &fakePool{}, Log: log},
	} {
		if _, err := NewPoolHandler(d); err == nil {
			t.Errorf("NewPoolHandler with no %s: no error", name)
		}
	}
}

// countingCaller is the secret handler's service, counting its calls.
type countingCaller struct{ n atomic.Int32 }

func (c *countingCaller) Do(context.Context, Call) (secret.Value, error) {
	c.n.Add(1)
	return secret.Value{}, nil
}
