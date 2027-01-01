package proto

// The runner-pool worker's node verbs (geekdojo/geekdojo-brain#1217,
// #1219): the api asks a compute node's agent to preload the pinned runner
// image, to admit one worker for a reservation, and to start it. Admission
// ends with a created, never started, container whose limits the agent has
// read back from Docker and checked. Start writes the runner's single-use
// registration on the worker's stdin, and nowhere else. No verb carries a
// command, an entry point, an environment, a mount, a device, a port, a
// network, a user, a privilege or a host namespace: the agent builds every
// one of those itself, from constants and the reach the owner chose.
//
// The generation in a RunnerWorkerScope is node-scoped: one counter per node,
// across every pool, issued by the service's reservation ledger, and it never
// goes backwards (not across an api restore, not across a pool reinstall).
// The agent persists the highest generation it has seen and refuses anything
// older as RunnerWorkerStaleGeneration, reporting its own value in
// RunnerWorkerAdmitAck.CurrentGeneration so the service can jump past it.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
// agent that answers the three runner-worker verbs: a compute node on the
// Docker backend whose worker network service was built
// (geekdojo/geekdojo-brain#1219).
const CapabilityRunnerWorker = "runner-worker.v1"

// RunnerWorkerRepository is the one image repository a worker may run: what
// `ci-images.sh --publish ghcr.io/geekdojo` publishes the runner image as.
// The command names a digest in it; the agent never accepts another
// repository and never accepts a tag.
const RunnerWorkerRepository = "ghcr.io/geekdojo/rasputin-runner-pool-runner"

// The three verbs, as NodeCmdSubject's dotted verb. Their floor in
// verbMinAgentVersion is the first release that subscribes them
// (geekdojo/geekdojo-brain#1219): the release that added preload and admit
// never subscribed them.
const (
	RunnerWorkerPreloadVerb = "runner.worker.preload"
	RunnerWorkerAdmitVerb   = "runner.worker.admit"
	RunnerWorkerStartVerb   = "runner.worker.start"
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

// RunnerWorkerStartSubject is the cmd subject for starting an admitted
// worker on nodeID.
func RunnerWorkerStartSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, RunnerWorkerStartVerb)
}

// RunnerWorkerAdmitWork bounds one admission on the agent. It is set far
// outside normal (an admission is a handful of local Docker calls and no
// pull), so its only job is to mark a hung admission dead rather than leave it
// in progress for ever (ARCH-FACTS, clarified 2026-11-14). Preload is bounded
// by AppDeployWorkFor(0), the same as docker.pull.
const RunnerWorkerAdmitWork = 10 * time.Minute

// RunnerWorkerStartWork bounds one start on the agent: the checks, the
// docker start and the wait for RunnerWorkerShimReadyLine. A start is a few
// local calls and a shell decode, so the bound only marks a hung start dead
// (ARCH-FACTS, clarified 2026-11-14).
const RunnerWorkerStartWork = 2 * time.Minute

// RunnerWorkerShimReadyLine is the line the runner image's PID 1 (rrp-shim)
// prints on stdout once it has read the registration from stdin and written
// its files: the fact the agent's start waits on. The image prints this exact
// text; it holds nothing from the registration.
const RunnerWorkerShimReadyLine = "rasputin-runner-pool: rrp-shim: registration received"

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
	Reach         RunnerWorkerReach  `json:"reach"`
}

// RunnerWorkerReach is what the pool's owner lets a worker reach beyond its
// egress mode: the three switches, their entries and the internet mode. It is
// the wire form of the agent's worker network policy (runnernet.Spec), which
// parses it in full; Validate checks only its shape.
type RunnerWorkerReach struct {
	Home          bool     `json:"home"`
	Mesh          bool     `json:"mesh"`
	Console       bool     `json:"console"`
	HomeEntries   []string `json:"homeEntries"`
	MeshEntries   []string `json:"meshEntries"`
	EgressEntries []string `json:"egressEntries"`
	EgressMode    string   `json:"egressMode"`
}

// Shape limits on a reach.
const (
	// RunnerWorkerMaxReachEntries is the most entries one reach list holds.
	RunnerWorkerMaxReachEntries = 64
	// RunnerWorkerMaxReachEntryLen is the longest one entry may be.
	RunnerWorkerMaxReachEntryLen = 64
)

func (r RunnerWorkerReach) validate() error {
	if r.EgressMode == "" {
		return errors.New("runnerworker: reach.egressMode is empty")
	}
	for _, l := range []struct {
		name    string
		entries []string
	}{{"homeEntries", r.HomeEntries}, {"meshEntries", r.MeshEntries}, {"egressEntries", r.EgressEntries}} {
		if len(l.entries) > RunnerWorkerMaxReachEntries {
			return fmt.Errorf("runnerworker: reach.%s holds more than %d entries", l.name, RunnerWorkerMaxReachEntries)
		}
		for i, e := range l.entries {
			if len(e) > RunnerWorkerMaxReachEntryLen {
				return fmt.Errorf("runnerworker: reach.%s entry %d is longer than %d characters", l.name, i+1, RunnerWorkerMaxReachEntryLen)
			}
		}
	}
	if len(r.EgressMode) > RunnerWorkerMaxReachEntryLen {
		return fmt.Errorf("runnerworker: reach.egressMode is longer than %d characters", RunnerWorkerMaxReachEntryLen)
	}
	return nil
}

// RunnerJIT is a runner's single-use registration, GitHub's encoded JIT
// configuration: standard padded base64 of a JSON map of base64 files. It
// renders as a fixed placeholder everywhere except JSON (LOG-SECRETS): fmt's
// verbs, %#v, slog's handlers. JSON carries it as a plain string, because the
// start command's body is the one place it travels.
type RunnerJIT string

// runnerJITRedacted is what every rendering but JSON shows.
const runnerJITRedacted = "[runner registration redacted]"

// RunnerJITMaxLen is the longest encoded registration accepted: one stdin
// line the agent reads in a bounded buffer.
const RunnerJITMaxLen = 64 << 10

// String hides the registration.
func (RunnerJIT) String() string { return runnerJITRedacted }

// GoString hides the registration from %#v.
func (RunnerJIT) GoString() string { return runnerJITRedacted }

// Format hides the registration from every fmt verb, %d and %x included.
func (RunnerJIT) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, runnerJITRedacted) }

// LogValue hides the registration from slog.
func (RunnerJIT) LogValue() slog.Value { return slog.StringValue(runnerJITRedacted) }

// Reveal is the registration itself: for the agent's one write to the
// worker's stdin, and for the api, which decodes it once to check its
// .runner (the runner's ID and that it is ephemeral) before delivery.
func (j RunnerJIT) Reveal() string { return string(j) }

// Validate checks the registration's shape: 1 byte to RunnerJITMaxLen of
// standard padded base64, with no line break. Its errors never hold the text.
func (j RunnerJIT) Validate() error {
	if len(j) == 0 || len(j) > RunnerJITMaxLen {
		return fmt.Errorf("runnerworker: encodedJITConfig is not 1 to %d bytes", RunnerJITMaxLen)
	}
	if strings.ContainsAny(string(j), "\r\n") {
		return errors.New("runnerworker: encodedJITConfig holds a line break")
	}
	if _, err := base64.StdEncoding.Strict().DecodeString(string(j)); err != nil {
		return errors.New("runnerworker: encodedJITConfig is not standard padded base64")
	}
	return nil
}

// RunnerWorkerStartCmd is the request body on RunnerWorkerStartSubject: the
// admission the worker was created for, repeated whole so the agent can
// recheck it, and the registration to write on the worker's stdin.
type RunnerWorkerStartCmd struct {
	Version          int                  `json:"version"`
	Admission        RunnerWorkerAdmitCmd `json:"admission"`
	EncodedJITConfig RunnerJIT            `json:"encodedJITConfig"`
}

// LogValue renders the start command without its registration.
func (c RunnerWorkerStartCmd) LogValue() slog.Value {
	a := c.Admission
	return slog.GroupValue(slog.Int("version", c.Version), slog.String("nodeId", a.NodeID),
		slog.String("correlationId", a.CorrelationID), slog.String("poolId", a.Scope.PoolID),
		slog.Uint64("generation", a.Scope.Generation), slog.String("attemptId", a.Scope.AttemptID),
		slog.String("encodedJITConfig", runnerJITRedacted))
}

// Validate checks the admission's shape and the registration's.
func (c RunnerWorkerStartCmd) Validate() error {
	if err := c.Admission.Validate(); err != nil {
		return fmt.Errorf("admission: %w", err)
	}
	return c.EncodedJITConfig.Validate()
}

// RunnerWorkerStartAck is the reply to a RunnerWorkerStartCmd. It never
// holds the registration or the worker's output.
type RunnerWorkerStartAck struct {
	OK                bool                `json:"ok"`
	Refusal           RunnerWorkerRefusal `json:"refusal,omitempty"`
	Message           string              `json:"message,omitempty"`
	SupportedVersions []int               `json:"supportedVersions,omitempty"`
	CurrentGeneration uint64              `json:"currentGeneration,omitempty"`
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
	RunnerWorkerAlreadyStarted             RunnerWorkerRefusal = "runner_worker.already_started"
	RunnerWorkerStartFailed                RunnerWorkerRefusal = "runner_worker.start_failed"
	// RunnerWorkerCleanupUnresolved is a removal the agent could not verify,
	// or a scope whose ownership it cannot prove: the board stays out of the
	// pool (geekdojo/geekdojo-brain#1220).
	RunnerWorkerCleanupUnresolved RunnerWorkerRefusal = "runner_worker.cleanup_unresolved"
	// RunnerWorkerRunning is a remove that did not ask for a running worker
	// to be stopped.
	RunnerWorkerRunning RunnerWorkerRefusal = "runner_worker.running"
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
	if err := c.Scope.validate(); err != nil {
		return err
	}
	if err := c.Image.validate(); err != nil {
		return err
	}
	if err := c.Budget.validate(); err != nil {
		return err
	}
	return c.Reach.validate()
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

// The teardown verbs and the exit event (geekdojo/geekdojo-brain#1220). The
// api removes one attempt's worker with runner.worker.remove, and reads
// every attempt the node still owns with runner.worker.list. The agent
// publishes RunnerWorkerExited on the node's own event lane when a started
// worker exits; the bus lets a node publish only under its own subject, so
// the node a subscriber reads from the subject is the one that sent it.
const (
	RunnerWorkerRemoveVerb = "runner.worker.remove"
	RunnerWorkerListVerb   = "runner.worker.list"
)

// RunnerWorkerRemoveSubject is the cmd subject for removing one attempt's
// worker on nodeID.
func RunnerWorkerRemoveSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, RunnerWorkerRemoveVerb)
}

// RunnerWorkerListSubject is the cmd subject for listing the attempts nodeID
// owns.
func RunnerWorkerListSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, RunnerWorkerListVerb)
}

// RunnerWorkerExitedEvent is the event a node publishes when a started
// worker exits.
const RunnerWorkerExitedEvent = "runner.worker.exited"

// RunnerWorkerExitedSubject is the event subject nodeID publishes a worker's
// exit on.
func RunnerWorkerExitedSubject(nodeID string) string {
	return NodeEvtSubject(nodeID, RunnerWorkerExitedEvent)
}

// RunnerWorkerExitedFilter matches every node's exit event.
const RunnerWorkerExitedFilter = "rasputin.node.*.evt." + RunnerWorkerExitedEvent

// RunnerWorkerExitedNode takes RunnerWorkerExitedSubject apart again: the
// node the subject names. ok is false for any other subject, and for a node
// id that is empty or holds a dot.
func RunnerWorkerExitedNode(subject string) (string, bool) {
	const prefix, suffix = "rasputin.node.", ".evt." + RunnerWorkerExitedEvent
	// The length check comes first: the prefix and the suffix can overlap
	// (they share a dot), and the node between them must be non-empty.
	if len(subject) <= len(prefix)+len(suffix) || !strings.HasPrefix(subject, prefix) || !strings.HasSuffix(subject, suffix) {
		return "", false
	}
	node := subject[len(prefix) : len(subject)-len(suffix)]
	if strings.Contains(node, ".") {
		return "", false
	}
	return node, true
}

// RunnerWorkerRemoveWork bounds one remove or list on the agent: a handful
// of local Docker calls and the network teardown. It is set far outside
// normal, so its only job is to mark a hung removal dead (ARCH-FACTS,
// clarified 2026-11-14).
const RunnerWorkerRemoveWork = 5 * time.Minute

// RunnerWorkerExit is what the agent read of a worker that exited: Docker's
// exit code and OOM flag, and the board check's refusal when the worker's
// log carries jobgate's line (LastJobRefusal). These are facts, not a
// classification: no exit code is read as a refusal.
type RunnerWorkerExit struct {
	ExitCode      int              `json:"exitCode"`
	OOMKilled     bool             `json:"oomKilled"`
	RefusalReason JobRefusalReason `json:"refusalReason,omitempty"`
	RefusalEvent  string           `json:"refusalEvent,omitempty"`
}

// RunnerWorkerRemoveCmd is the request body on RunnerWorkerRemoveSubject.
// StopRunning lets the agent remove a worker that is still running; without
// it a running worker is refused as RunnerWorkerRunning and left alone.
type RunnerWorkerRemoveCmd struct {
	Version       int               `json:"version"`
	CorrelationID string            `json:"correlationId"`
	NodeID        string            `json:"nodeId"`
	Scope         RunnerWorkerScope `json:"scope"`
	StopRunning   bool              `json:"stopRunning,omitempty"`
}

// Validate checks the remove command's shape, as RunnerWorkerAdmitCmd's
// does for its correlation id and scope.
func (c RunnerWorkerRemoveCmd) Validate() error {
	if err := validateCorrelationID(c.CorrelationID); err != nil {
		return err
	}
	return c.Scope.validate()
}

// validate checks a scope's shape: two ULIDs and a generation above zero.
func (s RunnerWorkerScope) validate() error {
	if !ValidAppID(s.PoolID) {
		return errors.New("runnerworker: scope.poolId is not a ULID")
	}
	if !ValidAppID(s.AttemptID) {
		return errors.New("runnerworker: scope.attemptId is not a ULID")
	}
	if s.Generation == 0 {
		return errors.New("runnerworker: scope.generation is zero")
	}
	return nil
}

// RunnerWorkerRemoveAck is the reply to a RunnerWorkerRemoveCmd. OK means the
// agent verified that nothing of the attempt is left on the node. Exit holds
// the facts it read of the worker, when it read any. CorrelationID repeats
// the command's, so a cleanup_unresolved answer names the agent log records
// to look for. It never holds Docker's output, a container id or log text.
type RunnerWorkerRemoveAck struct {
	OK                bool                `json:"ok"`
	Refusal           RunnerWorkerRefusal `json:"refusal,omitempty"`
	Message           string              `json:"message,omitempty"`
	CorrelationID     string              `json:"correlationId,omitempty"`
	Exit              *RunnerWorkerExit   `json:"exit,omitempty"`
	SupportedVersions []int               `json:"supportedVersions,omitempty"`
}

// RunnerWorkerListCmd is the request body on RunnerWorkerListSubject.
type RunnerWorkerListCmd struct {
	Version       int    `json:"version"`
	CorrelationID string `json:"correlationId"`
	NodeID        string `json:"nodeId"`
}

// Validate checks the list command's shape.
func (c RunnerWorkerListCmd) Validate() error { return validateCorrelationID(c.CorrelationID) }

// RunnerWorkerOwnedState is what the agent sees of one attempt it owns. Each
// value is an assigned, permanent ID (ARCH-ID).
type RunnerWorkerOwnedState string

// The states. Quarantined takes precedence over what Docker reports.
const (
	RunnerWorkerOwnedCreated     RunnerWorkerOwnedState = "created"
	RunnerWorkerOwnedRunning     RunnerWorkerOwnedState = "running"
	RunnerWorkerOwnedExited      RunnerWorkerOwnedState = "exited"
	RunnerWorkerOwnedAbsent      RunnerWorkerOwnedState = "absent"
	RunnerWorkerOwnedQuarantined RunnerWorkerOwnedState = "quarantined"
)

// RunnerWorkerOwned is one attempt the node owns: its scope, its admission's
// correlation id, whether it was started, its state and its saved exit
// facts.
type RunnerWorkerOwned struct {
	Scope         RunnerWorkerScope      `json:"scope"`
	CorrelationID string                 `json:"correlationId"`
	Started       bool                   `json:"started"`
	State         RunnerWorkerOwnedState `json:"state"`
	Exit          *RunnerWorkerExit      `json:"exit,omitempty"`
}

// RunnerWorkerListAck is the reply to a RunnerWorkerListCmd.
type RunnerWorkerListAck struct {
	OK                bool                `json:"ok"`
	Refusal           RunnerWorkerRefusal `json:"refusal,omitempty"`
	Message           string              `json:"message,omitempty"`
	Owned             []RunnerWorkerOwned `json:"owned,omitempty"`
	SupportedVersions []int               `json:"supportedVersions,omitempty"`
}

// RunnerWorkerExited is the event body on RunnerWorkerExitedSubject.
// CorrelationID is the admission's.
type RunnerWorkerExited struct {
	Version       int               `json:"version"`
	NodeID        string            `json:"nodeId"`
	Scope         RunnerWorkerScope `json:"scope"`
	CorrelationID string            `json:"correlationId"`
	Exit          RunnerWorkerExit  `json:"exit"`
}

// RunnerWorkerCleanupUnresolvedMessage is the remedy for a removal the node
// could not verify: the agent's cleanup_unresolved ack and the api's
// runnerstart sentence both carry it (TC-1220-23).
const RunnerWorkerCleanupUnresolvedMessage = "Rasputin could not verify that this runner worker was removed, so the board stays out of the pool. " +
	"Find this correlation ID in the node's agent log, remove the containers or networks it names, then restart the node's agent; " +
	"the removal is retried when the node comes back."
