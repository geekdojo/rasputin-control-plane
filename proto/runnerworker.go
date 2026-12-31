package proto

// The runner-pool worker's node verbs (geekdojo/geekdojo-brain#1217): the
// api asks a compute node's agent to preload the pinned runner image, and to
// admit one worker for a reservation. Admission ends with a created, never
// started, container whose limits the agent has read back from Docker and
// checked. Neither verb carries a command, an entry point, an environment, a
// mount, a device, a port, a network, a user, a privilege or a host
// namespace: the agent builds every one of those itself, from constants.
//
// The generation in a RunnerWorkerScope is node-scoped: one counter per node,
// across every pool, issued by the service's reservation ledger, and it never
// goes backwards (not across an api restore, not across a pool reinstall).
// The agent persists the highest generation it has seen and refuses anything
// older as RunnerWorkerStaleGeneration, reporting its own value in
// RunnerWorkerAdmitAck.CurrentGeneration so the service can jump past it.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// RunnerWorkerOpVersion is the one version of both runner-worker verbs this
// agent speaks. A command carrying any other version is refused as
// RunnerWorkerUnsupportedVersion, with this value in SupportedVersions.
const RunnerWorkerOpVersion = 1

// CapabilityRunnerWorker is advertised in NodeRegisteredEvt.Capabilities by an
// agent that answers both runner-worker verbs. No agent of the release that
// adds the verbs advertises it: the capability waits for the worker network
// policy (geekdojo/geekdojo-brain#1218).
const CapabilityRunnerWorker = "runner-worker.v1"

// RunnerWorkerRepository is the one image repository a worker may run: what
// `ci-images.sh --publish ghcr.io/geekdojo` publishes the runner image as.
// The command names a digest in it; the agent never accepts another
// repository and never accepts a tag.
const RunnerWorkerRepository = "ghcr.io/geekdojo/rasputin-runner-pool-runner"

// The two verbs, as NodeCmdSubject's dotted verb. No floor is recorded for
// either in verbMinAgentVersion: the first release that subscribes them
// (geekdojo/geekdojo-brain#1218) records it.
const (
	RunnerWorkerPreloadVerb = "runner.worker.preload"
	RunnerWorkerAdmitVerb   = "runner.worker.admit"
)

// RunnerWorkerPreloadSubject is the cmd subject for preloading the runner
// image on nodeID.
func RunnerWorkerPreloadSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, RunnerWorkerPreloadVerb)
}

// RunnerWorkerAdmitSubject is the cmd subject for admitting one worker on
// nodeID.
func RunnerWorkerAdmitSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, RunnerWorkerAdmitVerb)
}

// RunnerWorkerAdmitWork bounds one admission on the agent. It is set far
// outside normal (an admission is a handful of local Docker calls and no
// pull), so its only job is to mark a hung admission dead rather than leave it
// in progress for ever (ARCH-FACTS, clarified 2026-11-14). Preload is bounded
// by AppDeployWorkFor(0), the same as docker.pull.
const RunnerWorkerAdmitWork = 10 * time.Minute

// The labels a worker container carries. RunnerWorkerLabel marks it as a
// worker; the scope labels say which reservation it belongs to.
const (
	RunnerWorkerLabel           = "io.rasputin.runner.worker"
	RunnerWorkerLabelValue      = "v1"
	RunnerWorkerPoolLabel       = "io.rasputin.runner.pool"
	RunnerWorkerGenerationLabel = "io.rasputin.runner.generation"
	RunnerWorkerAttemptLabel    = "io.rasputin.runner.attempt"
	RunnerWorkerNodeLabel       = "io.rasputin.runner.node"
)

// RunnerWorkerScopeLabels is the one place the scope labels are built. The
// worker carries them, and so must every container started for that worker
// (its egress proxy, geekdojo/geekdojo-brain#1218): a container that carries
// a worker's scope labels is that worker's own, and never counts against it
// in the agent's exclusivity check.
func RunnerWorkerScopeLabels(nodeID string, s RunnerWorkerScope) map[string]string {
	return map[string]string{
		RunnerWorkerPoolLabel:       s.PoolID,
		RunnerWorkerGenerationLabel: strconv.FormatUint(s.Generation, 10),
		RunnerWorkerAttemptLabel:    s.AttemptID,
		RunnerWorkerNodeLabel:       nodeID,
	}
}

// PlatformComposeProjects are the compose projects that may run beside a
// worker: the platform's own, named here one by one. Every other project,
// every unlabelled container and every other worker blocks an admission.
// AppProjectName("obs-collector") is the observability collector; its app id
// is the literal at api/internal/obs/collector_jobs.go:44, which this list
// must follow.
var PlatformComposeProjects = []string{AppProjectName("obs-collector")}

// RunnerWorkerScope names one reservation: the pool, the node-scoped
// generation and the attempt. Both ids are ULIDs.
type RunnerWorkerScope struct {
	PoolID     string `json:"poolId"`
	Generation uint64 `json:"generation"`
	AttemptID  string `json:"attemptId"`
}

// RunnerWorkerImage names the worker image as a repository, an architecture
// and a digest. The reference the agent uses is Repository@Digest.
type RunnerWorkerImage struct {
	Repository string `json:"repository"`
	Arch       string `json:"arch"`
	Digest     string `json:"digest"`
}

// Ref is the digest-pinned reference: repository@digest.
func (i RunnerWorkerImage) Ref() string { return i.Repository + "@" + i.Digest }

// RunnerWorkerScratch sizes the worker's five tmpfs mounts, in bytes. Their
// pages count against the worker's memory limit (measured in the #1213
// spike), so their sum may not exceed RunnerWorkerBudget.MemoryBytes.
type RunnerWorkerScratch struct {
	HomeBytes uint64 `json:"homeBytes"`
	WorkBytes uint64 `json:"workBytes"`
	TmpBytes  uint64 `json:"tmpBytes"`
	DiagBytes uint64 `json:"diagBytes"`
	CredBytes uint64 `json:"credBytes"`
}

// RunnerWorkerBudget is the worker's local limits: CPU in thousandths of a
// CPU, memory (and swap, which equals it) in bytes, a pids limit, the free
// space Docker's root must keep, and the scratch sizes.
type RunnerWorkerBudget struct {
	CPUMillis        uint64              `json:"cpuMillis"`
	MemoryBytes      uint64              `json:"memoryBytes"`
	Pids             uint64              `json:"pids"`
	MinFreeDiskBytes uint64              `json:"minFreeDiskBytes"`
	Scratch          RunnerWorkerScratch `json:"scratch"`
}

// RunnerWorkerPreloadCmd is the request body on RunnerWorkerPreloadSubject.
// MinFreeDiskBytes is the free space Docker's root must have before the pull
// starts; zero is refused, so a sender that leaves it out cannot fill the
// node's persistent partition.
type RunnerWorkerPreloadCmd struct {
	Version          int               `json:"version"`
	NodeID           string            `json:"nodeId"`
	CorrelationID    string            `json:"correlationId"`
	Image            RunnerWorkerImage `json:"image"`
	MinFreeDiskBytes uint64            `json:"minFreeDiskBytes"`
}

// RunnerWorkerPreloadAck is the reply to a RunnerWorkerPreloadCmd.
type RunnerWorkerPreloadAck struct {
	OK                bool                `json:"ok"`
	Refusal           RunnerWorkerRefusal `json:"refusal,omitempty"`
	Message           string              `json:"message,omitempty"`
	SupportedVersions []int               `json:"supportedVersions,omitempty"`
}

// RunnerWorkerAdmitCmd is the request body on RunnerWorkerAdmitSubject.
type RunnerWorkerAdmitCmd struct {
	Version       int                `json:"version"`
	NodeID        string             `json:"nodeId"`
	CorrelationID string             `json:"correlationId"`
	Scope         RunnerWorkerScope  `json:"scope"`
	Image         RunnerWorkerImage  `json:"image"`
	Budget        RunnerWorkerBudget `json:"budget"`
}

// RunnerWorkerAdmitAck is the reply to a RunnerWorkerAdmitCmd. Replayed is
// set when the command repeated one already admitted, and ContainerID is then
// the worker that admission created. CurrentGeneration is set on
// RunnerWorkerStaleGeneration.
type RunnerWorkerAdmitAck struct {
	OK                bool                `json:"ok"`
	Replayed          bool                `json:"replayed,omitempty"`
	ContainerID       string              `json:"containerId,omitempty"`
	Refusal           RunnerWorkerRefusal `json:"refusal,omitempty"`
	Message           string              `json:"message,omitempty"`
	SupportedVersions []int               `json:"supportedVersions,omitempty"`
	CurrentGeneration uint64              `json:"currentGeneration,omitempty"`
}

// RunnerWorkerRefusal is why the agent refused a runner-worker command. Each
// value is an assigned, permanent ID (ARCH-ID): never renumbered, reused or
// derived from its position here.
type RunnerWorkerRefusal string

// The refusals.
const (
	RunnerWorkerMalformed                  RunnerWorkerRefusal = "runner_worker.malformed"
	RunnerWorkerUnsupportedVersion         RunnerWorkerRefusal = "runner_worker.unsupported_version"
	RunnerWorkerWrongNode                  RunnerWorkerRefusal = "runner_worker.wrong_node"
	RunnerWorkerImageNotAllowed            RunnerWorkerRefusal = "runner_worker.image_not_allowed"
	RunnerWorkerArchMismatch               RunnerWorkerRefusal = "runner_worker.arch_mismatch"
	RunnerWorkerStaleGeneration            RunnerWorkerRefusal = "runner_worker.stale_generation"
	RunnerWorkerGenerationRecordUnreadable RunnerWorkerRefusal = "runner_worker.generation_record_unreadable"
	RunnerWorkerIsolationUnavailable       RunnerWorkerRefusal = "runner_worker.isolation_unavailable"
	RunnerWorkerConflict                   RunnerWorkerRefusal = "runner_worker.conflict"
	RunnerWorkerInsufficientCapacity       RunnerWorkerRefusal = "runner_worker.insufficient_capacity"
	RunnerWorkerInsufficientDisk           RunnerWorkerRefusal = "runner_worker.insufficient_disk"
	RunnerWorkerImageNotPresent            RunnerWorkerRefusal = "runner_worker.image_not_present"
	RunnerWorkerNetworkPolicyUnavailable   RunnerWorkerRefusal = "runner_worker.network_policy_unavailable"
	RunnerWorkerLimitNotEnforced           RunnerWorkerRefusal = "runner_worker.limit_not_enforced"
	RunnerWorkerRuntimeError               RunnerWorkerRefusal = "runner_worker.runtime_error"
)

// Shape limits Validate applies.
const (
	// RunnerWorkerMaxPids is the highest pids limit a command may ask for.
	RunnerWorkerMaxPids = 4096
	// RunnerWorkerMinScratchBytes is the smallest tmpfs a command may ask for.
	RunnerWorkerMinScratchBytes = 1 << 20
	// runnerWorkerMaxCorrelationID is the longest correlation id accepted.
	runnerWorkerMaxCorrelationID = 128
)

// Validate checks the admit command's shape. It names the field that failed,
// never its value. Every failure is RunnerWorkerMalformed; Validate does not
// check the version, which the agent reads first.
func (c RunnerWorkerAdmitCmd) Validate() error {
	if err := validateCorrelationID(c.CorrelationID); err != nil {
		return err
	}
	if !ValidAppID(c.Scope.PoolID) {
		return errors.New("runnerworker: scope.poolId is not a ULID")
	}
	if !ValidAppID(c.Scope.AttemptID) {
		return errors.New("runnerworker: scope.attemptId is not a ULID")
	}
	if c.Scope.Generation == 0 {
		return errors.New("runnerworker: scope.generation is zero")
	}
	if err := c.Image.validate(); err != nil {
		return err
	}
	return c.Budget.validate()
}

// Validate checks the preload command's shape, as RunnerWorkerAdmitCmd's
// does. A zero or absent MinFreeDiskBytes is refused.
func (c RunnerWorkerPreloadCmd) Validate() error {
	if err := validateCorrelationID(c.CorrelationID); err != nil {
		return err
	}
	if err := c.Image.validate(); err != nil {
		return err
	}
	if c.MinFreeDiskBytes == 0 {
		return errors.New("runnerworker: minFreeDiskBytes is zero")
	}
	return nil
}

func (i RunnerWorkerImage) validate() error {
	repo := i.Repository
	if repo == "" || strings.ContainsAny(repo, "@ \t\n") {
		return errors.New("runnerworker: image.repository is not a repository")
	}
	if last := repo[strings.LastIndex(repo, "/")+1:]; strings.Contains(last, ":") {
		return errors.New("runnerworker: image.repository carries a tag")
	}
	if err := tileschema.ValidateImagePin(i.Ref()); err != nil {
		return fmt.Errorf("runnerworker: image.digest: %w", err)
	}
	if i.Arch != "amd64" && i.Arch != "arm64" {
		return errors.New("runnerworker: image.arch is not amd64 or arm64")
	}
	return nil
}

func (b RunnerWorkerBudget) validate() error {
	fields := []struct {
		name string
		v    uint64
	}{
		{"cpuMillis", b.CPUMillis}, {"memoryBytes", b.MemoryBytes}, {"pids", b.Pids},
		{"minFreeDiskBytes", b.MinFreeDiskBytes},
		{"scratch.homeBytes", b.Scratch.HomeBytes}, {"scratch.workBytes", b.Scratch.WorkBytes},
		{"scratch.tmpBytes", b.Scratch.TmpBytes}, {"scratch.diagBytes", b.Scratch.DiagBytes},
		{"scratch.credBytes", b.Scratch.CredBytes},
	}
	for _, f := range fields {
		if f.v == 0 {
			return fmt.Errorf("runnerworker: budget.%s is zero", f.name)
		}
	}
	if b.Pids > RunnerWorkerMaxPids {
		return fmt.Errorf("runnerworker: budget.pids is above %d", RunnerWorkerMaxPids)
	}
	var sum uint64
	for _, f := range fields[4:] {
		if f.v < RunnerWorkerMinScratchBytes {
			return fmt.Errorf("runnerworker: budget.%s is under 1 MiB", f.name)
		}
		// Each size is at most memoryBytes once the sum check below has
		// passed for the ones before it, so the sum cannot wrap: stop as soon
		// as it passes memoryBytes.
		sum += f.v
		if sum > b.MemoryBytes || sum < f.v {
			return errors.New("runnerworker: budget.scratch adds up to more than budget.memoryBytes")
		}
	}
	return nil
}

func validateCorrelationID(id string) error {
	if id == "" || len(id) > runnerWorkerMaxCorrelationID {
		return errors.New("runnerworker: correlationId is not 1 to 128 characters")
	}
	for _, r := range id {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if !ok {
			return errors.New("runnerworker: correlationId holds a character outside [A-Za-z0-9._-]")
		}
	}
	return nil
}
