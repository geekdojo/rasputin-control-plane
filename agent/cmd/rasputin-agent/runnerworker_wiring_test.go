package main

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnerworker"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// realPolicy stands for #1218's policy: anything but Unavailable.
type realPolicy struct{ runnerworker.Unavailable }

type nopPuller struct{}

func (nopPuller) Pull(context.Context, string, string) (string, error) { return "", nil }

// TC-1217-24: off for customers in this release; on only for compute, the
// docker backend and a real policy.
func TestRunnerWorkerEnabled(t *testing.T) {
	rows := []struct {
		name    string
		role    proto.NodeRole
		backend string
		policy  runnerworker.NetworkPolicy
		want    bool
	}{
		{"compute, docker, Unavailable", proto.RoleCompute, "docker", runnerworker.Unavailable{}, false},
		{"compute, mock, a real policy", proto.RoleCompute, "mock", realPolicy{}, false},
		{"controlplane, docker, a real policy", proto.RoleControlPlane, "docker", realPolicy{}, false},
		{"compute, docker, no policy", proto.RoleCompute, "docker", nil, false},
		{"compute, docker, a real policy", proto.RoleCompute, "docker", realPolicy{}, true},
	}
	for _, r := range rows {
		if got := runnerWorkerEnabled(r.role, r.backend, r.policy); got != r.want {
			t.Errorf("%s: %v, want %v", r.name, got, r.want)
		}
	}
}

func TestWireRunnerWorker(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	var subs []func(*nats.Conn) error
	subscribe := func(fn func(*nats.Conn) error) { subs = append(subs, fn) }
	if wireRunnerWorker(context.Background(), proto.RoleCompute, "docker", runnerworker.Unavailable{}, nopPuller{}, t.TempDir(), "n1", subscribe, log) || len(subs) != 0 {
		t.Fatalf("the Unavailable policy subscribed %d handlers", len(subs))
	}
	if !wireRunnerWorker(context.Background(), proto.RoleCompute, "docker", realPolicy{}, nopPuller{}, t.TempDir(), "n1", subscribe, log) || len(subs) != 1 {
		t.Fatalf("a real policy subscribed %d handlers", len(subs))
	}
	nc := testBus(t)
	if err := subs[0](nc); err != nil {
		t.Fatal(err)
	}
	nc.Close()
	if err := subs[0](nc); err == nil {
		t.Fatal("subscribing on a closed connection succeeded")
	}
	// No puller: the service cannot be built, and the node stays off.
	if wireRunnerWorker(context.Background(), proto.RoleCompute, "docker", realPolicy{}, nil, t.TempDir(), "n1", subscribe, log) {
		t.Fatal("wired with no puller")
	}
}

// TC-1217-24: the registration carries the capability only when the flag is
// set; TC-1219-22 shows the wiring sets it only when runnernet is built.
func TestPublishRegistered_RunnerWorkerCapability(t *testing.T) {
	nc := testBus(t)
	off := registeredEvtFacts(t, nc, "cp-test", nil, nil, registrationFacts{})
	if slices.Contains(off.Capabilities, proto.CapabilityRunnerWorker) {
		t.Errorf("capability advertised while off: %v", off.Capabilities)
	}
	on := registeredEvtFacts(t, nc, "cp-test", nil, nil, registrationFacts{RunnerWorker: true})
	if !slices.Contains(on.Capabilities, proto.CapabilityRunnerWorker) {
		t.Errorf("capability missing while on: %v", on.Capabilities)
	}
}

// TC-1230-24: the wiring builds without a free-memory reader; the state
// directory is the agent's.
func TestRunnerWorkerStateDir(t *testing.T) {
	if runnerWorkerStateDir("/s") != "/s/runner-worker" {
		t.Error(runnerWorkerStateDir("/s"))
	}
}

// orderService records Run and the verbs' subscription, in order.
type orderService struct {
	runnerworker.Verbs
	calls *[]string
}

func (o orderService) Run(context.Context) { *o.calls = append(*o.calls, "Run") }

// TC-1220-22: the wiring. NewService refuses a nil Publisher; Run comes
// before subscribe; the publisher uses the connection stored last; a publish
// before any connection sends nothing and returns the error the service logs.
func TestRunnerWorkerWiring(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	opts := runnerWorkerOptions(realPolicy{}, nopPuller{}, t.TempDir(), "n1", nil, log)
	if _, err := runnerworker.NewService(opts); err == nil {
		t.Fatal("NewService accepted a nil Publisher")
	}

	var calls []string
	var subs []func(*nats.Conn) error
	pub := &connPublisher{}
	startRunnerWorker(context.Background(), orderService{calls: &calls}, pub, "n1", func(fn func(*nats.Conn) error) {
		calls = append(calls, "subscribe")
		subs = append(subs, fn)
	}, log)
	if !slices.Equal(calls, []string{"Run", "subscribe"}) {
		t.Fatalf("calls %v", calls)
	}
	if err := pub.Publish("evt.x", []byte("early")); !errors.Is(err, errNoBusConnection) {
		t.Fatalf("a publish before any connection: %v", err)
	}

	first, second := testBus(t), testBus(t)
	got := map[*nats.Conn]chan string{first: make(chan string, 2), second: make(chan string, 2)}
	for c, ch := range got {
		ch := ch
		if _, err := c.Subscribe("evt.x", func(m *nats.Msg) { ch <- string(m.Data) }); err != nil {
			t.Fatal(err)
		}
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range []*nats.Conn{first, second} {
		if err := subs[0](c); err != nil {
			t.Fatal(err)
		}
		if err := pub.Publish("evt.x", []byte{'0' + byte(i)}); err != nil {
			t.Fatal(err)
		}
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []struct {
		c    *nats.Conn
		name string
		msg  string
	}{{first, "first", "0"}, {second, "second", "1"}} {
		select {
		case m := <-got[want.c]:
			if m != want.msg {
				t.Errorf("the %s connection got %q", want.name, m)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("after 5s: the %s connection never received its publish %q", want.name, want.msg)
		}
	}
	select {
	case m := <-got[first]:
		t.Errorf("the first connection got %q after the swap", m)
	default:
	}
}
