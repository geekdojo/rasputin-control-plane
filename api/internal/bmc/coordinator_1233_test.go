package bmc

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

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// coordHolds is the real holds with BMCHostRefusals answered by the test:
// the runner-pool rule itself is proven in
// api/internal/runnerpools/bmc_coordinator_1233_test.go.
type coordHolds struct {
	PoolHolds
	refusals map[string]string
	err      error
}

func (c coordHolds) BMCHostRefusals(context.Context, []string) (map[string]string, error) {
	return c.refusals, c.err
}

// recLog keeps each record's level and event.
type recLog struct {
	mu   sync.Mutex
	recs []string
}

func (l *recLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *recLog) Handle(_ context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "event" {
			l.mu.Lock()
			l.recs = append(l.recs, r.Level.String()+" "+a.Value.String())
			l.mu.Unlock()
		}
		return true
	})
	return nil
}
func (l *recLog) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *recLog) WithGroup(string) slog.Handler      { return l }

// TestF1233_BMCCoord_ValidateRefuses: bmc.configure, however it was
// submitted, refuses a new host running a runner pool's coordinator with the
// rule's sentence (WARN), and refuses when that could not be read (ERROR);
// nothing is pushed either way. A host with no coordinator is pushed.
func TestF1233_BMCCoord_ValidateRefuses(t *testing.T) {
	const sentence = "Node host-1 runs the runner pool coordinator runners, so it cannot be the BMC host. Remove the coordinator's app, or choose another node."
	for _, c := range []struct {
		name     string
		refusals map[string]string
		err      error
		want     string // the job's error; "" is succeeded
		event    string
	}{
		{name: "a coordinator on the new host", refusals: map[string]string{"host-1": sentence}, want: sentence, event: "WARN bmc.coordinator_host_refused"},
		{name: "the check failed", err: errors.New("database is locked"),
			want: fmt.Sprintf(MsgCoordinatorUnread, "host-1"), event: "ERROR bmc.coordinator_unread"},
		{name: "a coordinator elsewhere", refusals: map[string]string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			inv := newInvStore(t)
			insertNode(t, f, inv, "host-1")
			insertNode(t, f, inv, "node-1")
			st, _ := setupStoreAt(t)
			pr := realHolds(t, f.nc)
			var pushes atomic.Int32
			sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
				pushes.Add(1)
				var cmd proto.BMCConfigureCmd
				_ = json.Unmarshal(m.Data, &cmd)
				ack, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash})
				_ = m.Respond(ack)
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sub.Unsubscribe() })
			logs := &recLog{}
			holds := coordHolds{PoolHolds: pr.h, refusals: c.refusals, err: c.err}
			pr.runner.Register(ConfigureWorkflow(f.svc, inv, st, NewSessionManager(f.svc), nil, holds, slog.New(logs)))
			j, err := pr.runner.Submit(f.ctx, "bmc.configure", ConfigureSpec{Kind: "mock", HostNodeID: "host-1",
				Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}, "test")
			if err != nil {
				t.Fatal(err)
			}
			pr.runner.Wait()
			done, _ := pr.jst.GetJob(f.ctx, j.ID)
			if c.want == "" {
				if done.Status != jobs.StatusSucceeded || pushes.Load() != 1 {
					t.Fatalf("job %s %q, %d pushes; want succeeded, one push", done.Status, done.Error, pushes.Load())
				}
				return
			}
			if done.Status != jobs.StatusFailed || !strings.Contains(done.Error, c.want) || pushes.Load() != 0 {
				t.Fatalf("job %s %q, %d pushes; want failed with %q, no push", done.Status, done.Error, pushes.Load(), c.want)
			}
			if strings.Contains(done.Error, "database is locked") {
				t.Errorf("the job error carries the cause: %q", done.Error)
			}
			logs.mu.Lock()
			defer logs.mu.Unlock()
			if len(logs.recs) != 1 || logs.recs[0] != c.event {
				t.Errorf("log records %q, want one %q", logs.recs, c.event)
			}
			if len(pr.h.Held()) != 0 {
				t.Errorf("held after the refused job: %v", pr.h.Held())
			}
		})
	}
}

// laterCoordHolds answers no coordinator on the first ask and refusal from
// the second on: a coordinator installed on the new host while stop_ci_job
// waited.
type laterCoordHolds struct {
	PoolHolds
	asks    *atomic.Int32
	refusal map[string]string
}

func (c laterCoordHolds) BMCHostRefusals(context.Context, []string) (map[string]string, error) {
	if c.asks.Add(1) == 1 {
		return map[string]string{}, nil
	}
	return c.refusal, nil
}

// TestF1233_BMCCoord_PushRechecks (F-1233-64): a coordinator installed on
// the new host after validate passed is refused before the push, with the
// rule's sentence at WARN: nothing is sent to the host's agent, the BMC host
// setting is unchanged, and the hold ends with the job.
func TestF1233_BMCCoord_PushRechecks(t *testing.T) {
	const sentence = "Node host-1 runs the runner pool coordinator runners, so it cannot be the BMC host. Remove the coordinator's app, or choose another node."
	f := newFixture(t)
	inv := newInvStore(t)
	insertNode(t, f, inv, "host-1")
	insertNode(t, f, inv, "node-1")
	st, _ := setupStoreAt(t)
	pr := realHolds(t, f.nc)
	var pushes atomic.Int32
	sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
		pushes.Add(1)
		ack, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: "h"})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	logs := &recLog{}
	asks := &atomic.Int32{}
	holds := laterCoordHolds{PoolHolds: pr.h, asks: asks, refusal: map[string]string{"host-1": sentence}}
	pr.runner.Register(ConfigureWorkflow(f.svc, inv, st, NewSessionManager(f.svc), nil, holds, slog.New(logs)))
	j, err := pr.runner.Submit(f.ctx, "bmc.configure", ConfigureSpec{Kind: "mock", HostNodeID: "host-1",
		Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	pr.runner.Wait()
	done, _ := pr.jst.GetJob(f.ctx, j.ID)
	if done.Status != jobs.StatusFailed || !strings.Contains(done.Error, sentence) || pushes.Load() != 0 || asks.Load() != 2 {
		t.Fatalf("job %s %q, %d pushes, %d asks; want failed with the sentence, no push, two asks", done.Status, done.Error, pushes.Load(), asks.Load())
	}
	if host, _ := st.Get(f.ctx, setup.KeyBMCHostNode); host != "" {
		t.Errorf("the BMC host became %q", host)
	}
	logs.mu.Lock()
	defer logs.mu.Unlock()
	if len(logs.recs) != 1 || logs.recs[0] != "WARN bmc.coordinator_host_refused" {
		t.Errorf("log records %q, want one WARN bmc.coordinator_host_refused", logs.recs)
	}
	if len(pr.h.Held()) != 0 {
		t.Errorf("held after the refused job: %v", pr.h.Held())
	}
}
