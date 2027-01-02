package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// WorkerPath is how a runner worker reaches a board: whether the pool's
// worker image is ready to run there. The Preloader is the real one
// (geekdojo/geekdojo-brain#1230); NoWorkerPath is the off switch tests use.
type WorkerPath interface {
	// Ready is the subset of nodes image is ready to run on. A node it
	// leaves out is not eligible now; an error is a read that failed.
	Ready(ctx context.Context, image proto.RunnerWorkerImage, nodes []string) (map[string]bool, error)
	// Forget drops what is known of node, so the next Ready preloads it at
	// once: its images may be gone (a refusal that names them, or the node
	// registering again).
	Forget(node string)
	// Fail marks node failed now, for attemptID's refusal, so it is not
	// ready for a while and is preloaded again after that: a board that
	// keeps refusing is not reserved in a loop.
	Fail(ctx context.Context, node, attemptID, refusal string)
}

// ErrNoWorkerPath is NoWorkerPath's answer: this control plane cannot start
// runner workers yet.
var ErrNoWorkerPath = errors.New("runnerpools: this control plane cannot start runner workers yet")

// NoWorkerPath is the off switch: every Ready answers ErrNoWorkerPath, so
// Capacity answers eligible 0 and Reserve answers unsupported
// (geekdojo/geekdojo-brain#1229, ruling 2). Production wires the Preloader.
type NoWorkerPath struct{}

// Ready answers ErrNoWorkerPath.
func (NoWorkerPath) Ready(context.Context, proto.RunnerWorkerImage, []string) (map[string]bool, error) {
	return nil, ErrNoWorkerPath
}

// Forget does nothing.
func (NoWorkerPath) Forget(string) {}

// Fail does nothing.
func (NoWorkerPath) Fail(context.Context, string, string, string) {}

// Exclusion is one member that is not a free eligible board now, and why:
// the one reason that applied first.
type Exclusion struct {
	NodeID string `json:"nodeId"`
	Reason string `json:"reason"`
}

// errNoWorkerImage marks a binding with no worker digest for the pool's
// architecture: nothing is eligible.
var errNoWorkerImage = errors.New("runnerpools: no worker image for the pool's architecture")

// The live and in-transaction reasons a member is not eligible now, each
// completing "Node <id> is not eligible now: ".
const (
	reasonNotOnline        = "it is %s"
	reasonImageUnconfirmed = "its OS image is not confirmed"
	reasonNoWorkerCap      = "its agent cannot run workers"
	reasonImageNotReady    = "the runner image is not ready on it"
	reasonFleetHold        = "it is a target of an open fleet update run"
	reasonUpdateHold       = "it is being updated"
	reasonBMCHold          = "it is becoming the BMC host"
	reasonOtherPool        = "it is in use by another runner pool"
	reasonUnresolved       = "the cleanup of its last runner is unresolved (reference %s)"
)

func notEligibleNow(id, reason string) string {
	return fmt.Sprintf("Node %s is not eligible now: %s.", id, reason)
}

// workerImage is the worker image of b for arch, or false when b's version
// has no digest for it.
func workerImage(b Binding, arch string) (proto.RunnerWorkerImage, bool) {
	for _, pd := range b.Worker.Platforms {
		if pd.Arch == arch && pd.Digest != "" {
			return proto.RunnerWorkerImage{Repository: proto.RunnerWorkerRepository, Arch: arch, Digest: pd.Digest}, true
		}
	}
	return proto.RunnerWorkerImage{}, false
}

// preEligible is the members that pass the static rule (memberRefusal) and
// the live facts read before the transaction (presence, a confirmed image,
// the worker capability), in members' order, and why each other member
// does not. nodes is inventory after Presence.
func preEligible(members []string, nodes []*proto.Node, f hostFacts, arch string) ([]string, []Exclusion) {
	byID := make(map[string]*proto.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	var pass []string
	var excl []Exclusion
	for _, id := range members {
		n := byID[id]
		if r := memberRefusal(id, n, f, arch); r != "" {
			excl = append(excl, Exclusion{NodeID: id, Reason: r})
			continue
		}
		switch {
		case n.Status != proto.StatusOnline:
			excl = append(excl, Exclusion{NodeID: id, Reason: notEligibleNow(id, fmt.Sprintf(reasonNotOnline, n.Status))})
		case n.ImageVersionConfirmedAt == nil:
			excl = append(excl, Exclusion{NodeID: id, Reason: notEligibleNow(id, reasonImageUnconfirmed)})
		case !slices.Contains(n.Capabilities, proto.CapabilityRunnerWorker):
			excl = append(excl, Exclusion{NodeID: id, Reason: notEligibleNow(id, reasonNoWorkerCap)})
		default:
			pass = append(pass, id)
		}
	}
	return pass, excl
}

// eligible applies WorkerPath.Ready's answer to the members preEligible
// passed: the candidates, in order, and the members it leaves out.
func eligible(pass []string, ready map[string]bool) ([]string, []Exclusion) {
	var cands []string
	var excl []Exclusion
	for _, id := range pass {
		if !ready[id] {
			excl = append(excl, Exclusion{NodeID: id, Reason: notEligibleNow(id, reasonImageNotReady)})
			continue
		}
		cands = append(cands, id)
	}
	return cands, excl
}

// candidates is the pool's members that are eligible before the
// transaction, and why each other member is not. It reads inventory with
// Presence and the BMC host facts (the host and the former hosts) once; a
// failed read of any, or of WorkerPath.Ready, is an error, never "eligible"
// (ERR-CLOSED).
// ErrNoWorkerPath and errNoWorkerImage pass through.
func (s *Service) candidates(ctx context.Context, set Settings) ([]string, []Exclusion, error) {
	image, ok := workerImage(set.Binding, set.Arch)
	if !ok {
		return nil, nil, errNoWorkerImage
	}
	nodes, err := s.d.Nodes.List(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("runnerpools: list nodes: %w", err)
	}
	s.d.Nodes.Presence(ctx, nodes)
	f, err := readHostFacts(ctx, s.d.BMC)
	if err != nil {
		return nil, nil, fmt.Errorf("runnerpools: read the BMC host setting: %w", err)
	}
	pass, excl := preEligible(set.Members, nodes, f, set.Arch)
	ready, err := s.d.Workers.Ready(ctx, image, pass)
	if errors.Is(err, ErrNoWorkerPath) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, fmt.Errorf("runnerpools: read which boards the runner image is ready on: %w", err)
	}
	cands, more := eligible(pass, ready)
	return cands, append(excl, more...), nil
}

// startsUnavailable logs, once per process, that no pool has usable
// capacity because this control plane cannot start workers yet.
func (s *Service) startsUnavailable(ctx context.Context, poolID string) {
	s.startsOff.Do(func() {
		s.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner pools report no usable capacity: this control plane cannot start runner workers yet",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.starts_unavailable"),
			slog.String("pool_id", poolID))
	})
}
