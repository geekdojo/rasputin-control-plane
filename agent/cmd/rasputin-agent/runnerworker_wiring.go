package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"sync/atomic"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnernet"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnerworker"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
	"github.com/shirou/gopsutil/v4/mem"
)

// runnerWorkerEnabled is whether this node answers the runner-worker verbs:
// only a compute node on the real Docker backend, with a worker network
// policy wired (runnerWorkerPolicy, in runnernet_wiring.go, answers
// Unavailable when it cannot build one).
func runnerWorkerEnabled(role proto.NodeRole, backendChoice string, policy runnerworker.NetworkPolicy) bool {
	if role != proto.RoleCompute || backendChoice != "docker" || policy == nil {
		return false
	}
	_, off := policy.(runnerworker.Unavailable)
	return !off
}

// memAvailable is the host's available memory, the reading a worker's
// memory budget is checked against.
func memAvailable() (uint64, error) {
	v, err := mem.VirtualMemory()
	if err != nil {
		return 0, err
	}
	return v.Available, nil
}

// runnerWorkerStateDir holds the reservation fence, under the agent's
// persistent state directory so it survives a reboot.
func runnerWorkerStateDir(stateDir string) string { return filepath.Join(stateDir, "runner-worker") }

// errNoBusConnection is a publish before the agent's first bus connection.
var errNoBusConnection = errors.New("no bus connection yet")

// connPublisher publishes on the bus connection the subscribe callback
// stored last, so an exit event goes out on the live connection after a
// reconnect. With none stored it publishes nothing and says so; the service
// logs it, and the list verb still reports the exit.
type connPublisher struct{ conn atomic.Pointer[nats.Conn] }

func (p *connPublisher) Publish(subject string, data []byte) error {
	c := p.conn.Load()
	if c == nil {
		return errNoBusConnection
	}
	return c.Publish(subject, data)
}

// wireRunnerWorker builds the runner-worker service and subscribes its verbs
// when runnerWorkerEnabled says so, and reports whether it did; the
// registration advertises proto.CapabilityRunnerWorker only then. puller is
// the docker backend the preload pulls through. The service's Run, the
// start-of-agent reconcile of the attempts it owns, comes before the verbs
// are subscribed, and its exit watches live as long as ctx.
func wireRunnerWorker(ctx context.Context, role proto.NodeRole, backendChoice string, policy runnerworker.NetworkPolicy, puller runnerworker.Puller,
	stateDir, nodeID string, subscribe func(func(*nats.Conn) error), logger *slog.Logger) bool {
	if !runnerWorkerEnabled(role, backendChoice, policy) {
		logger.Info("rasputin-agent: runner worker off: no worker network policy on this node", "event", "runnerworker.off", "node_id", nodeID)
		return false
	}
	pub := &connPublisher{}
	svc, err := runnerworker.NewService(runnerWorkerOptions(policy, puller, stateDir, nodeID, pub, logger))
	if err != nil {
		logger.Error("rasputin-agent: runner worker off: the service could not be built", "event", "runnerworker.off", "node_id", nodeID, "err", err.Error())
		return false
	}
	startRunnerWorker(ctx, svc, pub, nodeID, subscribe, logger)
	return true
}

// runnerWorkerOptions is the service's collaborators on this node.
func runnerWorkerOptions(policy runnerworker.NetworkPolicy, puller runnerworker.Puller, stateDir, nodeID string, pub runnerworker.Publisher,
	logger *slog.Logger) runnerworker.Options {
	return runnerworker.Options{
		NodeID: nodeID, Arch: runtime.GOARCH, Repository: proto.RunnerWorkerRepository,
		Runtime: docker.NewWorkerRuntime(), Puller: puller,
		Store:   runnerworker.NewFileGenerationStore(runnerWorkerStateDir(stateDir)),
		Network: policy, MemAvailable: memAvailable, DiskFree: diskFree, Log: logger,
		NetworkMemoryBytes: runnernet.ProxyMemoryBytes, Publisher: pub,
	}
}

// runnerWorkerService is what startRunnerWorker needs of the service.
type runnerWorkerService interface {
	runnerworker.Verbs
	Run(ctx context.Context)
}

// startRunnerWorker reconciles the owned attempts (Run) and then subscribes
// the verbs; each (re)connection is stored for the publisher first.
func startRunnerWorker(ctx context.Context, svc runnerWorkerService, pub *connPublisher, nodeID string, subscribe func(func(*nats.Conn) error),
	logger *slog.Logger) {
	svc.Run(ctx)
	subscribe(func(c *nats.Conn) error {
		pub.conn.Store(c)
		if _, err := runnerworker.RegisterHandlers(c, nodeID, svc, logger); err != nil {
			return fmt.Errorf("register runner worker handlers: %w", err)
		}
		return nil
	})
}
