// Package runnerworker admits and starts runner-pool workers on a compute
// node (geekdojo/geekdojo-brain#1217, #1219, #1230). The api sends a typed,
// versioned command on the node's own command lane; the Service checks it
// against this node, the persisted reservation fence, the runtime's
// isolation, every other runner job on the node, the budget it works out
// from the node's own totals, free disk and the image store, and only then
// creates one worker container, not started, whose limits it reads back
// from Docker and checks. Apps may run beside a job. Every refusal leaves no
// container behind. Start repeats those checks, verifies the worker's
// network, records the start and writes the registration on the worker's
// stdin, once.
//
// Every attempt is recorded as owned before anything is prepared for it
// (geekdojo/geekdojo-brain#1220). Remove (remove.go) reads a stopped
// worker's facts, removes only what it can prove is the attempt's, verifies
// nothing of it is left, and only then drops the record; a removal it cannot
// verify quarantines the node, which admits nothing else until a later
// remove clears it. Run and the exit watch (observe.go) record and publish
// every started worker's exit, and List (list.go) reports every owned
// attempt.
//
// The handler (handler.go) is the endpoint, the Service the business layer,
// and FileGenerationStore (generation.go) the model layer.
package runnerworker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Runtime is the container runtime as the Service uses it;
// *docker.WorkerRuntime satisfies it.
type Runtime interface {
	Info(ctx context.Context) (docker.WorkerInfo, error)
	Containers(ctx context.Context) ([]docker.WorkerContainer, error)
	ImagePresent(ctx context.Context, ref string) (present bool, arch, os string, err error)
	Create(ctx context.Context, spec docker.WorkerSpec) (string, error)
	Inspect(ctx context.Context, id string) (docker.ObservedWorker, error)
	Remove(ctx context.Context, idOrName string) error
	StartWithStdin(ctx context.Context, id string, line []byte, ready string) error
	Kill(ctx context.Context, id string) error
	Logs(ctx context.Context, id string, tail int) ([]byte, error)
	Wait(ctx context.Context, id string) (int, error)
}

// Publisher publishes one event on the bus. The agent's publishes through
// the connection the subscribe callback last stored, and answers an error
// while there is none.
type Publisher interface {
	Publish(subject string, data []byte) error
}

// Puller fetches the images a compose names; *docker.ComposeBackend
// satisfies it.
type Puller interface {
	Pull(ctx context.Context, appID, composeYAML string) (string, error)
}

// GenerationStore persists the reservation fence.
type GenerationStore interface {
	Load() (Reservation, error)
	Save(Reservation) error
}

// Options is everything a Service is given.
type Options struct {
	NodeID     string
	Arch       string
	Repository string
	Runtime    Runtime
	Puller     Puller
	Store      GenerationStore
	Network    NetworkPolicy
	// Publisher carries the exit event.
	Publisher Publisher
	// DiskFree reads the free bytes on the filesystem holding dir.
	DiskFree func(dir string) (uint64, error)
	// NetworkMemoryBytes is what the worker network's own containers (its
	// egress proxy) take: budgetFor keeps it out of the worker's memory.
	NetworkMemoryBytes uint64
	// ProxyImage is the worker network's egress proxy image, which the
	// preload pulls and verifies beside the runner image.
	ProxyImage string
	Log        *slog.Logger
}

// Service is the runner-worker business layer.
type Service struct {
	o Options
	// mu serialises admissions, rechecks, starts, removals, lists and every
	// save of the record, so two commands never see the same empty node and
	// no save is lost. Preload does not take it.
	mu sync.Mutex
	// runCtx is the agent's context, which Run stores; the exit watches run
	// on it. watching is the containers a watch is waiting on. Both under
	// mu.
	runCtx   context.Context
	watching map[string]bool
}

// NewService builds the Service; every collaborator is required.
func NewService(o Options) (*Service, error) {
	if o.NodeID == "" || o.Arch == "" || o.Repository == "" || o.Runtime == nil || o.Puller == nil ||
		o.Store == nil || o.Network == nil || o.Publisher == nil || o.DiskFree == nil || o.NetworkMemoryBytes == 0 || o.ProxyImage == "" || o.Log == nil {
		return nil, errors.New("runnerworker: every option is required")
	}
	return &Service{o: o, watching: map[string]bool{}}, nil
}

// PreloadAppID is the compose project the preload pulls under.
const PreloadAppID = "runner-worker"

// Refusal is a refused command: its code, the internal detail that goes to
// the log and never to the ack, and the facts the ack or the log carry.
// Recheck returns one as its error.
type Refusal struct {
	Code    proto.RunnerWorkerRefusal
	Detail  string
	Message string
	// Current is the node's generation, set on a stale generation.
	Current     uint64
	ContainerID string
	Conflicts   []string
}

func (r *Refusal) Error() string { return string(r.Code) + ": " + r.Detail }

func refuse(code proto.RunnerWorkerRefusal, format string, args ...any) *Refusal {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// messages are the acks' sentences, one per refusal; none carries Docker's
// output or a container id.
var messages = map[proto.RunnerWorkerRefusal]string{
	proto.RunnerWorkerMalformed:                  "The command is not a valid runner worker command.",
	proto.RunnerWorkerUnsupportedVersion:         "This agent does not support that runner worker command version.",
	proto.RunnerWorkerWrongNode:                  "The command is addressed to another node.",
	proto.RunnerWorkerImageNotAllowed:            "The image is not from the runner repository this node accepts.",
	proto.RunnerWorkerArchMismatch:               "The image is not built for this node's architecture.",
	proto.RunnerWorkerStaleGeneration:            "The command's reservation generation is not this node's current one.",
	proto.RunnerWorkerGenerationRecordUnreadable: "This node cannot read its reservation record.",
	proto.RunnerWorkerIsolationUnavailable:       "This node's container runtime cannot isolate a worker.",
	proto.RunnerWorkerConflict:                   "This node already runs another runner job, or still holds one's egress proxy.",
	proto.RunnerWorkerInsufficientCapacity:       "This node does not have the CPU or memory the worker needs.",
	proto.RunnerWorkerInsufficientDisk:           "This node does not have the free disk space the worker needs.",
	proto.RunnerWorkerImageNotPresent:            "The runner image is not on this node.",
	proto.RunnerWorkerNetworkPolicyUnavailable:   "This node cannot prepare the worker's network.",
	proto.RunnerWorkerLimitNotEnforced:           "The container runtime did not apply the worker's limits.",
	proto.RunnerWorkerRuntimeError:               "The node's container runtime failed.",
	proto.RunnerWorkerAlreadyStarted:             "This worker has already been started; admit a new worker for a new attempt.",
	proto.RunnerWorkerStartFailed:                "The worker did not start.",
	proto.RunnerWorkerCleanupUnresolved:          proto.RunnerWorkerCleanupUnresolvedMessage,
	proto.RunnerWorkerRunning:                    "The worker is still running, so it was not removed.",
}

// Sentences for refusals whose code's own sentence would mislead.
const (
	heldByAnother = "Another reservation already holds this generation on this node; reissue it at a new generation."
	noWorker      = "No worker on this node carries this reservation."
	notLinux      = "The image is not built for Linux."
	// earlierOwned is admission's cleanup_unresolved: an earlier worker is
	// not verified removed yet, which is not the failed removal the code's
	// own sentence describes (F-1220-23).
	earlierOwned = "This node still holds an earlier runner worker whose removal has not been verified, so it takes no new worker; " +
		"it is admitted again once that removal is verified."
)

// said sets the ack sentence for a refusal whose code's sentence would
// describe a different failure.
func (r *Refusal) said(message string) *Refusal {
	r.Message = message
	return r
}

func (r *Refusal) message() string {
	if r.Message != "" {
		return r.Message
	}
	return messages[r.Code]
}

// errorLevel is whether a refusal is a failure (ERROR) rather than policy
// doing its job (WARN).
func errorLevel(code proto.RunnerWorkerRefusal) bool {
	switch code {
	case proto.RunnerWorkerLimitNotEnforced, proto.RunnerWorkerGenerationRecordUnreadable, proto.RunnerWorkerRuntimeError,
		proto.RunnerWorkerStartFailed:
		return true
	}
	return false
}

// logAttrs are the fields every admission record carries.
func (s *Service) logAttrs(cmd proto.RunnerWorkerAdmitCmd) []any {
	return []any{"node_id", s.o.NodeID, "pool_id", cmd.Scope.PoolID, "generation", cmd.Scope.Generation,
		"attempt_id", cmd.Scope.AttemptID, "correlation_id", cmd.CorrelationID}
}

func (s *Service) logRefusal(ctx context.Context, attrs []any, r *Refusal) {
	level := slog.LevelWarn
	if errorLevel(r.Code) {
		level = slog.LevelError
	}
	attrs = append(attrs, "event", "runnerworker.refused", "reason", string(r.Code), "detail", r.Detail)
	if r.ContainerID != "" {
		attrs = append(attrs, "container_id", r.ContainerID)
	}
	if len(r.Conflicts) > 0 {
		attrs = append(attrs, "conflicts", r.Conflicts)
	}
	s.o.Log.Log(ctx, level, "rasputin-agent: runnerworker: a command was refused", attrs...)
}

// checkTarget is the check every verb runs before it reads or touches
// anything: version, shape and node.
func (s *Service) checkTarget(version int, validate func() error, nodeID string) *Refusal {
	if version != proto.RunnerWorkerOpVersion {
		return refuse(proto.RunnerWorkerUnsupportedVersion, "version %d", version)
	}
	if err := validate(); err != nil {
		return refuse(proto.RunnerWorkerMalformed, "%s", err.Error())
	}
	if nodeID != s.o.NodeID {
		return refuse(proto.RunnerWorkerWrongNode, "command for node %q", nodeID)
	}
	return nil
}

// checkCommand is checkTarget and the image's repository and arch, for the
// verbs that name an image.
func (s *Service) checkCommand(version int, validate func() error, nodeID string, img proto.RunnerWorkerImage) *Refusal {
	if r := s.checkTarget(version, validate, nodeID); r != nil {
		return r
	}
	if img.Repository != s.o.Repository {
		return refuse(proto.RunnerWorkerImageNotAllowed, "repository %q", img.Repository)
	}
	if img.Arch != s.o.Arch {
		return refuse(proto.RunnerWorkerArchMismatch, "command arch %q, node arch %q", img.Arch, s.o.Arch)
	}
	return nil
}

// Admit answers one admission.
func (s *Service) Admit(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd) proto.RunnerWorkerAdmitAck {
	s.mu.Lock()
	defer s.mu.Unlock()
	attrs := s.logAttrs(cmd)
	id, replayed, r := s.admit(ctx, cmd, attrs)
	if r != nil {
		s.logRefusal(ctx, attrs, r)
		ack := proto.RunnerWorkerAdmitAck{Refusal: r.Code, Message: r.message()}
		switch r.Code {
		case proto.RunnerWorkerUnsupportedVersion:
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		case proto.RunnerWorkerStaleGeneration:
			ack.CurrentGeneration = r.Current
		}
		return ack
	}
	event, reason := "runnerworker.admitted", "admitted"
	if replayed {
		event, reason = "runnerworker.replayed", "replayed"
	}
	s.o.Log.Info("rasputin-agent: runnerworker: a worker is admitted",
		append(attrs, "event", event, "reason", reason, "container_id", id)...)
	return proto.RunnerWorkerAdmitAck{OK: true, Replayed: replayed, ContainerID: id}
}

func (s *Service) admit(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd, attrs []any) (string, bool, *Refusal) {
	if r := s.checkCommand(cmd.Version, cmd.Validate, cmd.NodeID, cmd.Image); r != nil {
		return "", false, r
	}
	rec, err := s.o.Store.Load()
	if err != nil {
		return "", false, refuse(proto.RunnerWorkerGenerationRecordUnreadable, "%s", err.Error())
	}
	g := cmd.Scope.Generation
	switch {
	case g < rec.Generation:
		return "", false, s.stale(rec, "generation %d is below %d", g, rec.Generation)
	case g == rec.Generation && rec.PoolID == cmd.Scope.PoolID && rec.AttemptID == cmd.Scope.AttemptID:
		id, r := s.replay(ctx, cmd, rec)
		return id, true, r
	case g == rec.Generation:
		return "", false, s.stale(rec, "generation %d is held by another reservation", g).
			said(heldByAnother)
	}
	// A higher generation fences every older command from here on, even if a
	// later check refuses this one. Only the fence's fields change: the
	// attempts the node owns are carried forward (F-1220-02).
	rec.PoolID, rec.Generation, rec.AttemptID, rec.Started = cmd.Scope.PoolID, g, cmd.Scope.AttemptID, false
	if err := s.o.Store.Save(rec); err != nil {
		return "", false, refuse(proto.RunnerWorkerRuntimeError, "save the reservation: %s", err.Error()).
			said(saveFailed)
	}
	// The slot stays out of service until every earlier attempt's removal is
	// verified.
	if rec.ownedOther(cmd.Scope) {
		return "", false, refuse(proto.RunnerWorkerCleanupUnresolved, "%d earlier attempt(s) on this node are not verified removed", len(rec.Owned)).
			said(earlierOwned)
	}
	info, r := s.isolation(ctx)
	if r != nil {
		return "", false, r
	}
	if r := s.exclusive(ctx, cmd); r != nil {
		return "", false, r
	}
	budget, r := s.capacity(info)
	if r != nil {
		return "", false, r
	}
	if r := s.image(ctx, cmd.Image.Ref()); r != nil {
		return "", false, r
	}
	// The attempt is owned before anything is prepared for it, so a crash
	// from here on leaves a record a later remove finds.
	rec.Owned = append(rec.Owned, OwnedAttempt{Scope: cmd.Scope, CorrelationID: cmd.CorrelationID})
	if err := s.o.Store.Save(rec); err != nil {
		return "", false, refuse(proto.RunnerWorkerRuntimeError, "save the owned attempt: %s", err.Error()).said(saveFailed)
	}
	ref := workerRef(s.o.NodeID, cmd)
	att, err := s.o.Network.Prepare(ctx, ref)
	if err != nil {
		s.disown(attrs, rec, cmd.Scope, true)
		return "", false, refuse(proto.RunnerWorkerNetworkPolicyUnavailable, "prepare: %s", err.Error())
	}
	spec, r := specFor(s.o.NodeID, cmd, budget, att)
	if r != nil {
		// Nothing was created; the prepared network is released.
		clean := true
		if err := s.o.Network.Release(ctx, ref); err != nil {
			clean = false
			s.o.Log.Error("rasputin-agent: runnerworker: a refused worker's network could not be released",
				append(attrs, "event", "runnerworker.rollback_failed", "reason", "release", "detail", err.Error())...)
		}
		s.disown(attrs, rec, cmd.Scope, clean)
		return "", false, r
	}
	id, err := s.o.Runtime.Create(ctx, spec)
	if err != nil {
		// A failed create can still leave the named container; remove it by
		// its name, which only this reservation produces.
		s.disown(attrs, rec, cmd.Scope, s.rollback(ctx, attrs, spec.Name, ref))
		return "", false, refuse(proto.RunnerWorkerRuntimeError, "create: %s", err.Error())
	}
	obs, err := s.o.Runtime.Inspect(ctx, id)
	if err != nil {
		s.disown(attrs, rec, cmd.Scope, s.rollback(ctx, attrs, id, ref))
		r := refuse(proto.RunnerWorkerRuntimeError, "inspect: %s", err.Error())
		r.ContainerID = id
		return "", false, r
	}
	if bad := verify(spec, obs); len(bad) > 0 {
		s.disown(attrs, rec, cmd.Scope, s.rollback(ctx, attrs, id, ref))
		r := refuse(proto.RunnerWorkerLimitNotEnforced, "fields differ: %v", bad)
		r.ContainerID = id
		return "", false, r
	}
	if r := s.exclusive(ctx, cmd); r != nil {
		s.disown(attrs, rec, cmd.Scope, s.rollback(ctx, attrs, id, ref))
		r.ContainerID = id
		return "", false, r
	}
	return id, false, nil
}

// saveFailed is the ack sentence when the record could not be saved.
const saveFailed = "This node could not save its reservation record."

// disown settles a refused admission's owned entry: dropped when its
// rollback was clean, kept quarantined when it was not, so the node admits
// nothing else until a remove verifies it. A save that fails is logged at
// ERROR: the refusal stands either way, and the entry the earlier save
// wrote keeps the node out of service.
func (s *Service) disown(attrs []any, rec Reservation, scope proto.RunnerWorkerScope, clean bool) {
	next := rec.without(scope)
	if !clean {
		next = rec
		if i := next.owned(scope); i >= 0 {
			next.Owned = slices.Clone(next.Owned)
			next.Owned[i].Quarantined = true
		}
	}
	if err := s.o.Store.Save(next); err != nil {
		s.o.Log.Error("rasputin-agent: runnerworker: a refused worker's record could not be saved",
			append(attrs, "event", "runnerworker.rollback_failed", "reason", "save", "quarantined", !clean, "detail", err.Error())...)
	}
}

func (s *Service) stale(rec Reservation, format string, args ...any) *Refusal {
	r := refuse(proto.RunnerWorkerStaleGeneration, format, args...)
	r.Current = rec.Generation
	return r
}

// rollback removes the container x and releases the worker's network, and
// reports whether both succeeded. A failure in either still refuses (the
// caller's refusal stands) and is logged at ERROR.
func (s *Service) rollback(ctx context.Context, attrs []any, x string, ref WorkerRef) bool {
	clean := true
	if err := s.o.Runtime.Remove(ctx, x); err != nil {
		clean = false
		s.o.Log.Error("rasputin-agent: runnerworker: a refused worker could not be removed",
			append(attrs, "event", "runnerworker.rollback_failed", "reason", "remove", "container_id", x, "detail", err.Error())...)
	}
	if err := s.o.Network.Release(ctx, ref); err != nil {
		clean = false
		s.o.Log.Error("rasputin-agent: runnerworker: a refused worker's network could not be released",
			append(attrs, "event", "runnerworker.rollback_failed", "reason", "release", "container_id", x, "detail", err.Error())...)
	}
	return clean
}

// replay answers a command that repeats the persisted reservation. It hands
// back the existing worker only after isolation, verify against the spec
// rebuilt from this command, and the exclusivity scan pass again. A failed
// replay removes nothing: the worker keeps blocking the node until its
// admission's rollback or its removal (geekdojo/geekdojo-brain#1220) does.
func (s *Service) replay(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd, rec Reservation) (string, *Refusal) {
	cs, r := s.containers(ctx)
	if r != nil {
		return "", r
	}
	w, r := s.ownWorker(cs, cmd)
	if r != nil {
		if r.Code == proto.RunnerWorkerRuntimeError {
			return "", s.stale(rec, "no worker carries generation %d", cmd.Scope.Generation).
				said("No worker on this node carries this reservation's attempt; reissue it at a new generation.")
		}
		return "", r
	}
	info, r := s.isolation(ctx)
	if r != nil {
		return "", r
	}
	budget, r := budgetFor(info, s.o.NetworkMemoryBytes)
	if r != nil {
		return "", r
	}
	if r := s.verifyExisting(ctx, cmd, budget, w); r != nil {
		return "", r
	}
	if r := s.conflicts(cs, cmd); r != nil {
		return "", r
	}
	return w.ID, nil
}

// Recheck repeats the before-start checks for an admitted worker, with no
// save, no create and no remove: the fence (the persisted reservation must be
// this command's), isolation, exclusivity, capacity, and verify of the
// existing worker against the spec rebuilt from cmd and the policy's network.
// geekdojo/geekdojo-brain#1219 calls it immediately before it starts the
// worker, and refuses the start on any error. The error is a *Refusal.
func (s *Service) Recheck(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, r := s.recheck(ctx, cmd); r != nil {
		s.logRefusal(ctx, append(s.logAttrs(cmd), "check", "recheck"), r)
		return r
	}
	return nil
}

// recheck is Recheck's check, under mu; it returns the worker it checked.
func (s *Service) recheck(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd) (docker.WorkerContainer, *Refusal) {
	none := docker.WorkerContainer{}
	if r := s.checkCommand(cmd.Version, cmd.Validate, cmd.NodeID, cmd.Image); r != nil {
		return none, r
	}
	rec, err := s.o.Store.Load()
	if err != nil {
		return none, refuse(proto.RunnerWorkerGenerationRecordUnreadable, "%s", err.Error())
	}
	if !rec.holds(cmd.Scope) {
		return none, s.stale(rec, "the persisted reservation is generation %d", rec.Generation)
	}
	info, r := s.isolation(ctx)
	if r != nil {
		return none, r
	}
	cs, r := s.containers(ctx)
	if r != nil {
		return none, r
	}
	if r := s.conflicts(cs, cmd); r != nil {
		return none, r
	}
	budget, r := s.capacity(info)
	if r != nil {
		return none, r
	}
	w, r := s.ownWorker(cs, cmd)
	if r != nil {
		return none, r
	}
	if r := s.verifyExisting(ctx, cmd, budget, w); r != nil {
		return none, r
	}
	return w, nil
}

// verifyExisting checks an existing worker against the spec rebuilt from cmd
// and the node's budget on the attachment the policy reports for it.
func (s *Service) verifyExisting(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd, b Budget, w docker.WorkerContainer) *Refusal {
	att, err := s.o.Network.Lookup(ctx, workerRef(s.o.NodeID, cmd))
	if err != nil {
		return refuse(proto.RunnerWorkerNetworkPolicyUnavailable, "lookup: %s", err.Error())
	}
	spec, r := specFor(s.o.NodeID, cmd, b, att)
	if r != nil {
		return r
	}
	obs, err := s.o.Runtime.Inspect(ctx, w.ID)
	if err != nil {
		r := refuse(proto.RunnerWorkerRuntimeError, "inspect: %s", err.Error())
		r.ContainerID = w.ID
		return r
	}
	if bad := verify(spec, obs); len(bad) > 0 {
		r := refuse(proto.RunnerWorkerLimitNotEnforced, "fields differ: %v", bad)
		r.ContainerID = w.ID
		return r
	}
	return nil
}

// isolation reads the runtime and refuses one that cannot isolate a worker:
// not cgroup v2, no seccomp, or seccomp unconfined.
func (s *Service) isolation(ctx context.Context) (docker.WorkerInfo, *Refusal) {
	info, err := s.o.Runtime.Info(ctx)
	if err != nil {
		return info, refuse(proto.RunnerWorkerRuntimeError, "info: %s", err.Error())
	}
	if info.CgroupVersion != "2" {
		return info, refuse(proto.RunnerWorkerIsolationUnavailable, "cgroup version %q", info.CgroupVersion)
	}
	seccomp := false
	for _, opt := range info.SecurityOptions {
		fields := splitSecurityOption(opt)
		if fields["name"] != "seccomp" {
			continue
		}
		if fields["profile"] == "unconfined" {
			return info, refuse(proto.RunnerWorkerIsolationUnavailable, "seccomp is unconfined")
		}
		seccomp = true
	}
	if !seccomp {
		return info, refuse(proto.RunnerWorkerIsolationUnavailable, "no seccomp")
	}
	return info, nil
}

// splitSecurityOption parses Docker's "name=seccomp,profile=builtin".
func splitSecurityOption(opt string) map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Split(opt, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (s *Service) containers(ctx context.Context) ([]docker.WorkerContainer, *Refusal) {
	cs, err := s.o.Runtime.Containers(ctx)
	if err != nil {
		return nil, refuse(proto.RunnerWorkerRuntimeError, "list containers: %s", err.Error())
	}
	return cs, nil
}

// exclusive lists the node's containers and refuses if any blocks cmd.
func (s *Service) exclusive(ctx context.Context, cmd proto.RunnerWorkerAdmitCmd) *Refusal {
	cs, r := s.containers(ctx)
	if r != nil {
		return r
	}
	return s.conflicts(cs, cmd)
}

// ownScope reports whether labels carry exactly cmd's scope labels: the
// worker's own container, or one started for it.
func (s *Service) ownScope(labels map[string]string, cmd proto.RunnerWorkerAdmitCmd) bool {
	return s.scopeLabels(labels, cmd.Scope)
}

// conflicts refuses when any container other than cmd's own belongs to
// another runner job: it carries the worker label, or another attempt's
// scope labels (that attempt's leftover egress proxy). Apps, unlabelled
// containers and the coordinator run beside a job; the owned-attempt record
// keeps one attempt per node (cleanup_unresolved).
func (s *Service) conflicts(cs []docker.WorkerContainer, cmd proto.RunnerWorkerAdmitCmd) *Refusal {
	var ids []string
	for _, c := range cs {
		if s.ownScope(c.Labels, cmd) {
			continue
		}
		if _, worker := c.Labels[proto.RunnerWorkerLabel]; worker || anyScopeLabel(c.Labels) {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) > 0 {
		r := refuse(proto.RunnerWorkerConflict, "%d other runner job container(s)", len(ids))
		r.Conflicts = ids
		return r
	}
	return nil
}

// anyScopeLabel reports whether labels carry any of a worker's scope labels.
func anyScopeLabel(labels map[string]string) bool {
	for k := range proto.RunnerWorkerScopeLabels("", proto.RunnerWorkerScope{}) {
		if _, ok := labels[k]; ok {
			return true
		}
	}
	return false
}

// ownWorker finds cmd's worker: the one worker-labelled container carrying
// its scope. None is a runtime error to the caller, which names it.
func (s *Service) ownWorker(cs []docker.WorkerContainer, cmd proto.RunnerWorkerAdmitCmd) (docker.WorkerContainer, *Refusal) {
	var found []docker.WorkerContainer
	for _, c := range cs {
		if c.Labels[proto.RunnerWorkerLabel] == proto.RunnerWorkerLabelValue && s.ownScope(c.Labels, cmd) {
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return docker.WorkerContainer{}, refuse(proto.RunnerWorkerRuntimeError, "no worker carries this reservation").
			said(noWorker)
	case 1:
		return found[0], nil
	}
	ids := make([]string, len(found))
	for i, c := range found {
		ids[i] = c.ID
	}
	r := refuse(proto.RunnerWorkerConflict, "%d workers carry this reservation", len(found))
	r.Conflicts = ids
	return docker.WorkerContainer{}, r
}

// capacity is the node's budget for a worker (budgetFor), once Docker's root
// has the budget's free-disk floor. It reads the node's totals, never what
// is free now: apps beside a job do not refuse it.
func (s *Service) capacity(info docker.WorkerInfo) (Budget, *Refusal) {
	b, r := budgetFor(info, s.o.NetworkMemoryBytes)
	if r != nil {
		return Budget{}, r
	}
	if r := s.disk(info, b.MinFreeDiskBytes); r != nil {
		return Budget{}, r
	}
	return b, nil
}

// disk refuses when Docker's root has less than floor bytes free, or when the
// reading fails.
func (s *Service) disk(info docker.WorkerInfo, floor uint64) *Refusal {
	if info.DockerRootDir == "" {
		return refuse(proto.RunnerWorkerRuntimeError, "docker info names no root directory")
	}
	free, err := s.o.DiskFree(info.DockerRootDir)
	if err != nil {
		return refuse(proto.RunnerWorkerRuntimeError, "read free space on %s: %s", info.DockerRootDir, err.Error()).
			said("This node could not read the free disk space under its container runtime's root.")
	}
	if free < floor {
		return refuse(proto.RunnerWorkerInsufficientDisk, "%d bytes free on %s, %d required", free, info.DockerRootDir, floor)
	}
	return nil
}

// image refuses an image that is absent, or not really built for
// linux/<this node's arch>.
func (s *Service) image(ctx context.Context, ref string) *Refusal {
	present, arch, os, err := s.o.Runtime.ImagePresent(ctx, ref)
	switch {
	case err != nil:
		return refuse(proto.RunnerWorkerRuntimeError, "image inspect: %s", err.Error())
	case !present:
		return refuse(proto.RunnerWorkerImageNotPresent, "image %s is absent", ref)
	case os != "linux":
		return refuse(proto.RunnerWorkerArchMismatch, "image is %s/%s", os, arch).
			said(notLinux)
	case arch != s.o.Arch:
		return refuse(proto.RunnerWorkerArchMismatch, "image is %s/%s", os, arch)
	}
	return nil
}

// preloadProxyService is the preload compose's service for the proxy image.
const preloadProxyService = "runner-worker-proxy"

// preloadCompose is the compose the preload pulls: the runner image and the
// proxy image, built from constants, the validated reference and the
// agent's own proxy reference.
func preloadCompose(ref, proxy string) string {
	return "services:\n  " + PreloadAppID + ":\n    image: " + strconv.Quote(ref) + "\n" +
		"  " + preloadProxyService + ":\n    image: " + strconv.Quote(proxy) + "\n"
}

// pullFailedMessage is the preload ack's sentence when the pull fails; the
// pull's own output goes to the log.
const pullFailedMessage = "The runner image could not be pulled onto this node."

// proxyNotPresent is the preload ack's sentence when the proxy image is
// still absent after the pull.
const proxyNotPresent = "The worker's egress proxy image is not on this node."

// Preload makes the runner image and the egress proxy image ready, after
// the same scope checks as an admission. When both are already present and
// built for linux/<this node's arch>, it answers at once, with no pull and
// no disk check (F-1230-14). Otherwise it checks the free space on Docker's
// root against the command's floor, pulls one compose holding both, and
// verifies each again. It does not take the admission lock: a pull can be
// long, and it creates no container.
func (s *Service) Preload(ctx context.Context, cmd proto.RunnerWorkerPreloadCmd) proto.RunnerWorkerPreloadAck {
	attrs := []any{"node_id", s.o.NodeID, "correlation_id", cmd.CorrelationID}
	pulled, r := s.preload(ctx, cmd)
	if r != nil {
		s.logRefusal(ctx, attrs, r)
		ack := proto.RunnerWorkerPreloadAck{Refusal: r.Code, Message: r.message()}
		if r.Code == proto.RunnerWorkerUnsupportedVersion {
			ack.SupportedVersions = []int{proto.RunnerWorkerOpVersion}
		}
		return ack
	}
	s.o.Log.Info("rasputin-agent: runnerworker: the runner image is preloaded",
		append(attrs, "event", "runnerworker.preloaded", "reason", "preloaded", "image", cmd.Image.Ref(), "pulled", pulled)...)
	return proto.RunnerWorkerPreloadAck{OK: true}
}

// preload is Preload's work; pulled is whether it pulled.
func (s *Service) preload(ctx context.Context, cmd proto.RunnerWorkerPreloadCmd) (bool, *Refusal) {
	if r := s.checkCommand(cmd.Version, cmd.Validate, cmd.NodeID, cmd.Image); r != nil {
		return false, r
	}
	ref := cmd.Image.Ref()
	if s.image(ctx, ref) == nil && s.image(ctx, s.o.ProxyImage) == nil {
		return false, nil
	}
	info, err := s.o.Runtime.Info(ctx)
	if err != nil {
		return false, refuse(proto.RunnerWorkerRuntimeError, "info: %s", err.Error())
	}
	if r := s.disk(info, cmd.MinFreeDiskBytes); r != nil {
		return false, r
	}
	if detail, err := s.o.Puller.Pull(ctx, PreloadAppID, preloadCompose(ref, s.o.ProxyImage)); err != nil {
		r := refuse(proto.RunnerWorkerRuntimeError, "pull: %s", detail)
		r.Message = pullFailedMessage
		return true, r
	}
	if r := s.image(ctx, ref); r != nil {
		return true, r
	}
	if r := s.image(ctx, s.o.ProxyImage); r != nil {
		if r.Code == proto.RunnerWorkerImageNotPresent {
			r.said(proxyNotPresent)
		}
		return true, r
	}
	return true, nil
}
