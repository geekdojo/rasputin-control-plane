package main

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnerworker"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
	"github.com/shirou/gopsutil/v4/mem"
)

// runnerWorkerPolicy is the worker network policy this release wires: none,
// so no worker can be created and no runner image pulled.
// geekdojo/geekdojo-brain#1218 swaps its policy in here.
func runnerWorkerPolicy() runnerworker.NetworkPolicy { return runnerworker.Unavailable{} }

// runnerWorkerEnabled is whether this node answers the runner-worker verbs:
// only a compute node on the real Docker backend, with a worker network
// policy wired.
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

// wireRunnerWorker builds the runner-worker service and subscribes its verbs
// when runnerWorkerEnabled says so, and reports whether it did; the
// registration advertises proto.CapabilityRunnerWorker only then. puller is
// the docker backend the preload pulls through.
func wireRunnerWorker(role proto.NodeRole, backendChoice string, policy runnerworker.NetworkPolicy, puller runnerworker.Puller,
	stateDir, nodeID string, subscribe func(func(*nats.Conn) error), logger *slog.Logger) bool {
	if !runnerWorkerEnabled(role, backendChoice, policy) {
		logger.Info("rasputin-agent: runner worker off: no worker network policy on this node", "event", "runnerworker.off", "node_id", nodeID)
		return false
	}
	svc, err := runnerworker.NewService(runnerworker.Options{
		NodeID: nodeID, Arch: runtime.GOARCH, Repository: proto.RunnerWorkerRepository,
		Runtime: docker.NewWorkerRuntime(), Puller: puller,
		Store:   runnerworker.NewFileGenerationStore(runnerWorkerStateDir(stateDir)),
		Network: policy, MemAvailable: memAvailable, DiskFree: diskFree, Log: logger,
	})
	if err != nil {
		logger.Error("rasputin-agent: runner worker off: the service could not be built", "event", "runnerworker.off", "node_id", nodeID, "err", err.Error())
		return false
	}
	subscribe(func(c *nats.Conn) error {
		if _, err := runnerworker.RegisterHandlers(c, nodeID, svc, logger); err != nil {
			return fmt.Errorf("register runner worker handlers: %w", err)
		}
		return nil
	})
	return true
}
