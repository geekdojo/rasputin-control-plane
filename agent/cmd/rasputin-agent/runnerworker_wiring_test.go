package main

import (
	"context"
	"log/slog"
	"slices"
	"testing"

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
	if _, off := runnerWorkerPolicy().(runnerworker.Unavailable); !off {
		t.Fatal("this release must ship the Unavailable policy")
	}
}

func TestWireRunnerWorker(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	var subs []func(*nats.Conn) error
	subscribe := func(fn func(*nats.Conn) error) { subs = append(subs, fn) }
	if wireRunnerWorker(proto.RoleCompute, "docker", runnerWorkerPolicy(), nopPuller{}, t.TempDir(), "n1", subscribe, log) || len(subs) != 0 {
		t.Fatalf("the shipped wiring subscribed %d handlers", len(subs))
	}
	if !wireRunnerWorker(proto.RoleCompute, "docker", realPolicy{}, nopPuller{}, t.TempDir(), "n1", subscribe, log) || len(subs) != 1 {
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
	if wireRunnerWorker(proto.RoleCompute, "docker", realPolicy{}, nil, t.TempDir(), "n1", subscribe, log) {
		t.Fatal("wired with no puller")
	}
}

// TC-1217-24: the registration carries the capability only when the flag is
// set; the shipped wiring never sets it.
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

func TestMemAvailable(t *testing.T) {
	v, err := memAvailable()
	if err != nil || v == 0 {
		t.Fatalf("memAvailable = %d, %v", v, err)
	}
	if runnerWorkerStateDir("/s") != "/s/runner-worker" {
		t.Error(runnerWorkerStateDir("/s"))
	}
}
