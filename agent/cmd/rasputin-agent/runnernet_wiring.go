package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/host"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/roster"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnernet"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnerworker"
	"github.com/geekdojo/rasputin-control-plane/netlinkwatch"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// defaultProxyImage is the worker network's egress proxy: the Squid image
// spike geekdojo/geekdojo-brain#1213 measured, by its index digest. Row I15
// of .github/image-sources.tsv; runnernet.New checks it with
// tileschema.ValidateImagePin before any unit uses it.
const defaultProxyImage = "ubuntu/squid:7.2-26.04_stable@sha256:804e006966ccaf619cc08a95f1a87a4baad89bf653c0b4737311d3d33e25b6e3"

// runnerNetRunDir holds each unit's directory. /run is a tmpfs, so a unit's
// files never reach a disk.
const runnerNetRunDir = "/run"

// maxUnitIDLen is the longest unit ID runnernet's names take.
const maxUnitIDLen = 10

// unitNetwork is the part of *runnernet.Service the adapter uses.
type unitNetwork interface {
	Prepare(ctx context.Context, id runnernet.UnitID, spec *runnernet.Spec, labels map[string]string) (runnernet.Attachment, error)
	Attachment(id runnernet.UnitID) (runnernet.Attachment, error)
	Verify(ctx context.Context, id runnernet.UnitID) error
	Teardown(ctx context.Context, id runnernet.UnitID) error
}

// workerNetwork is runnerworker's NetworkPolicy over runnernet: one unit per
// worker generation.
type workerNetwork struct {
	net    unitNetwork
	nodeID string
}

// unitID is the worker's unit: its generation in base 36.
func unitID(gen uint64) (runnernet.UnitID, error) {
	id := strconv.FormatUint(gen, 36)
	if len(id) > maxUnitIDLen {
		return "", fmt.Errorf("runner worker generation %d needs a unit ID of %d characters; at most %d fit", gen, len(id), maxUnitIDLen)
	}
	return runnernet.UnitID(id), nil
}

func attachment(a runnernet.Attachment) runnerworker.NetworkAttachment {
	return runnerworker.NetworkAttachment{Networks: a.Networks, Env: a.Env}
}

// Prepare builds the worker's unit, with the worker's scope labels on the
// proxy.
func (w *workerNetwork) Prepare(ctx context.Context, ref runnerworker.WorkerRef) (runnerworker.NetworkAttachment, error) {
	id, err := unitID(ref.Scope.Generation)
	if err != nil {
		return runnerworker.NetworkAttachment{}, err
	}
	r := ref.Reach
	spec := runnernet.Spec{
		Home: r.Home, Mesh: r.Mesh, Console: r.Console,
		HomeEntries: r.HomeEntries, MeshEntries: r.MeshEntries, EgressEntries: r.EgressEntries,
		EgressMode: r.EgressMode,
	}
	a, err := w.net.Prepare(ctx, id, &spec, proto.RunnerWorkerScopeLabels(w.nodeID, ref.Scope))
	if err != nil {
		return runnerworker.NetworkAttachment{}, err
	}
	return attachment(a), nil
}

// Lookup is what Prepare returned for the worker's unit.
func (w *workerNetwork) Lookup(_ context.Context, ref runnerworker.WorkerRef) (runnerworker.NetworkAttachment, error) {
	id, err := unitID(ref.Scope.Generation)
	if err != nil {
		return runnerworker.NetworkAttachment{}, err
	}
	a, err := w.net.Attachment(id)
	if err != nil {
		return runnerworker.NetworkAttachment{}, err
	}
	return attachment(a), nil
}

// Verify confirms the worker's unit is installed as prepared.
func (w *workerNetwork) Verify(ctx context.Context, ref runnerworker.WorkerRef) error {
	id, err := unitID(ref.Scope.Generation)
	if err != nil {
		return err
	}
	return w.net.Verify(ctx, id)
}

// Release tears the worker's unit down.
func (w *workerNetwork) Release(ctx context.Context, ref runnerworker.WorkerRef) error {
	id, err := unitID(ref.Scope.Generation)
	if err != nil {
		return err
	}
	return w.net.Teardown(ctx, id)
}

// workerKiller is the part of the worker runtime OnBroken uses.
type workerKiller interface {
	Containers(ctx context.Context) ([]docker.WorkerContainer, error)
	Kill(ctx context.Context, id string) error
}

// haltBound bounds OnBroken's list and kills.
const haltBound = 30 * time.Second

// haltWorkers is OnBroken: a unit that can no longer be confirmed takes its
// generation's worker down at once. Every outcome is an ERROR record.
func haltWorkers(rt workerKiller, nodeID string, logger *slog.Logger) func(runnernet.UnitID, error) {
	return func(id runnernet.UnitID, cause error) {
		gen, perr := strconv.ParseUint(string(id), 36, 64)
		if perr != nil {
			logger.Error("rasputin-agent: runner worker network broken for a unit that names no generation", "event", "runnerworker.halted",
				"node_id", nodeID, "unit", string(id), "err", cause.Error())
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), haltBound)
		defer cancel()
		cs, err := rt.Containers(ctx)
		if err != nil {
			logger.Error("rasputin-agent: runner worker network broken; its worker could not be listed to halt", "event", "runnerworker.halted",
				"node_id", nodeID, "unit", string(id), "generation", gen, "err", cause.Error(), "list_err", err.Error())
			return
		}
		want := strconv.FormatUint(gen, 10)
		var killed []string
		for _, c := range cs {
			if c.Labels[proto.RunnerWorkerLabel] == "" || c.Labels[proto.RunnerWorkerGenerationLabel] != want {
				continue
			}
			if kerr := rt.Kill(ctx, c.ID); kerr != nil {
				logger.Error("rasputin-agent: runner worker network broken; its worker could not be killed", "event", "runnerworker.halted",
					"node_id", nodeID, "unit", string(id), "generation", gen, "container", c.ID, "err", cause.Error(), "kill_err", kerr.Error())
				continue
			}
			killed = append(killed, c.ID)
		}
		logger.Error("rasputin-agent: runner worker network broken; its worker is halted", "event", "runnerworker.halted",
			"node_id", nodeID, "unit", string(id), "generation", gen, "killed", killed, "err", cause.Error())
	}
}

// rosterPath is the roster file runnernet follows: the one the
// roster.install handler writes (main.go's roster.Options.FilePath).
func rosterPath(stateDir string) string {
	return filepath.Join(stateDir, filepath.Base(proto.RosterFilePath))
}

// netlinkSignal fires on an address change, as hostAddrs follows them.
func netlinkSignal(logger *slog.Logger) runnernet.Signal {
	return func(ctx context.Context) (<-chan struct{}, error) {
		return netlinkwatch.Subscribe(ctx, netlinkwatch.Config{
			Groups: netlinkwatch.GroupIPv4IfAddr | roster.GroupIPv6IfAddr,
			OnStop: func(err error) {
				logger.Error("rasputin-agent: runner worker network: address subscription ended; units are not re-rendered on address changes",
					"event", "runnerworker.watch_ended", "err", err.Error())
			},
		})
	}
}

// runnerNetDeps are runnerWorkerPolicy's collaborators, so a test can fail
// New or replace the commands.
type runnerNetDeps struct {
	proxyImage string
	run        runnernet.CmdRunner
	logs       runnernet.LogStreamer
	lanPrefix  func() string
	runDir     string
	rt         workerKiller
	readFile   func(string) ([]byte, error)
	// signals are what Run follows: the roster file and the node's
	// addresses.
	signals func(stateDir string, logger *slog.Logger) []runnernet.Signal
}

func defaultRunnerNetDeps() runnerNetDeps {
	return runnerNetDeps{proxyImage: defaultProxyImage, run: runnernet.ExecRun, logs: runnernet.ExecLogs,
		lanPrefix: host.PrimaryLanCIDR, runDir: runnerNetRunDir, rt: docker.NewWorkerRuntime(),
		readFile: os.ReadFile, signals: runnerNetSignals}
}

// runnerNetSignals are the roster file and the node's address changes.
func runnerNetSignals(stateDir string, logger *slog.Logger) []runnernet.Signal {
	return []runnernet.Signal{runnernet.WatchFile(rosterPath(stateDir)), netlinkSignal(logger)}
}

// runnerWorkerPolicy is the worker network policy: runnernet on a compute
// node on the real Docker backend, and Unavailable everywhere else or when
// runnernet cannot be built. With Unavailable the node subscribes no
// runner-worker verb and does not advertise proto.CapabilityRunnerWorker.
// Run follows the roster and the node's addresses until ctx ends.
func runnerWorkerPolicy(ctx context.Context, role proto.NodeRole, backendChoice, stateDir, nodeID string, logger *slog.Logger) runnerworker.NetworkPolicy {
	return buildRunnerWorkerPolicy(ctx, role, backendChoice, stateDir, nodeID, defaultRunnerNetDeps(), logger)
}

func buildRunnerWorkerPolicy(ctx context.Context, role proto.NodeRole, backendChoice, stateDir, nodeID string, d runnerNetDeps, logger *slog.Logger) runnerworker.NetworkPolicy {
	if role != proto.RoleCompute || backendChoice != "docker" {
		return runnerworker.Unavailable{}
	}
	ipt, err := runnernet.NewIPTables(d.run)
	if err == nil {
		var eng *runnernet.DockerEngine
		if eng, err = runnernet.NewDockerEngine(d.run, d.logs); err == nil {
			var svc *runnernet.Service
			svc, err = runnernet.New(runnernet.Options{
				NodeID: nodeID, RosterPath: rosterPath(stateDir), ReadFile: d.readFile, LANPrefix: d.lanPrefix,
				RunDir: d.runDir, ProxyImage: d.proxyImage, Netfilter: ipt, Engine: eng, Logger: logger, Now: time.Now,
				UpBound: runnernet.DefaultUpBound, ReadyBound: runnernet.DefaultReadyBound,
				OnBroken: haltWorkers(d.rt, nodeID, logger),
			})
			if err == nil {
				go func() {
					if rerr := svc.Run(ctx, d.signals(stateDir, logger)...); rerr != nil {
						logger.Error("rasputin-agent: runner worker network stopped following the roster; no worker can start", "event", "runnerworker.watch_ended", "err", rerr.Error())
					}
				}()
				return &workerNetwork{net: svc, nodeID: nodeID}
			}
		}
	}
	logger.Error("rasputin-agent: runner worker off: the worker network could not be built", "event", "runnerworker.off", "node_id", nodeID, "err", err.Error())
	return runnerworker.Unavailable{}
}
