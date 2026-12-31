package roster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// ConvergeKind is the job kind that delivers the roster.
const ConvergeKind = "roster.converge"

// Mode is a roster.converge pass's mode, set by its spec.
type Mode string

const (
	// ModeEvent is the pass an inventory event submits: it sends to every
	// online compute whose reported roster differs, and a per-node failure
	// fails the job.
	ModeEvent Mode = "event"
	// ModeRefresh is the scheduler's pass: it sends the current roster to
	// every eligible online compute whatever it reports, which sets the state
	// rather than checking it (Bryce's 2026-12-30 ARCH-FACTS ruling). A
	// per-node failure is logged and recorded in the result, and the job
	// succeeds: the compute's own crit guard alert already shows it.
	ModeRefresh Mode = "refresh"
)

// Spec is roster.converge's spec.
type Spec struct {
	Mode Mode `json:"mode"`
}

// RefreshSpec is the scheduler entry's spec.
func RefreshSpec() json.RawMessage {
	b, _ := json.Marshal(Spec{Mode: ModeRefresh})
	return b
}

// convergeStepTimeout bounds the one step of a pass, as trust.converge's
// does. It is far outside a normal pass (one bus round trip and one guard
// restart per compute), so it only marks a stuck pass dead.
const convergeStepTimeout = 2 * time.Minute

// deliverFanout bounds how many computes one pass asks at once.
const deliverFanout = 8

// Requester sends one request and waits for its answer. *nats.Conn satisfies
// it; a job step passes its own connection.
type Requester interface {
	RequestWithContext(ctx context.Context, subj string, data []byte) (*nats.Msg, error)
}

// Submitter submits a job. *jobs.Runner satisfies it.
type Submitter interface {
	Submit(ctx context.Context, kind string, spec any, createdBy string) (*jobs.Job, error)
}

// Options are the service's collaborators.
type Options struct {
	Nodes   Nodes
	Mesh    MeshNodes
	Devices Devices
	// BMC reads the configured BMC host, the one node trusted for the
	// BMC's roster line.
	BMC BMCHost
	// Jobs submits the event passes.
	Jobs Submitter
	Log  *slog.Logger
}

// Service builds and delivers the roster.
type Service struct {
	b    builder
	jobs Submitter
	log  *slog.Logger

	// mu guards the event trigger's state: one event pass in flight at a
	// time, and a rerun bit that folds every event during it into one more
	// evaluation once it ends.
	mu       sync.Mutex
	inFlight string // the event pass's job id, "" when none
	rerun    bool
}

// New builds the service. Every option is required.
func New(o Options) (*Service, error) {
	if o.Nodes == nil || o.Mesh == nil || o.Devices == nil || o.BMC == nil || o.Jobs == nil || o.Log == nil {
		return nil, errors.New("roster: Options needs Nodes, Mesh, Devices, BMC, Jobs and Log")
	}
	return &Service{b: builder{nodes: o.Nodes, mesh: o.Mesh, devices: o.Devices, bmc: o.BMC, log: o.Log}, jobs: o.Jobs, log: o.Log}, nil
}

// Result is what one pass found and did.
type Result struct {
	Mode        Mode   `json:"mode"`
	Fingerprint string `json:"fingerprint"`
	// Delivered is every compute that acknowledged the roster.
	Delivered []string `json:"delivered"`
	// Failed is every compute whose delivery failed, with the error.
	Failed map[string]string `json:"failed"`
	// Current is every online compute an event pass left alone because it
	// reports the roster already.
	Current []string `json:"current"`
	// OldAgent is every online compute skipped because its agent predates
	// roster.install.
	OldAgent []string `json:"oldAgent"`
	// Offline counts computes not online.
	Offline int `json:"offline"`
}

// Workflow is roster.converge: one step, in the mode its spec names. The
// OnTerminal hook ends the event trigger's in-flight pass.
func (s *Service) Workflow() jobs.Workflow {
	return jobs.Workflow{
		Kind:       ConvergeKind,
		System:     true,
		Steps:      []jobs.WorkflowStep{{Name: "converge", Timeout: convergeStepTimeout, Do: s.step}},
		OnTerminal: s.onTerminal,
	}
}

func (s *Service) step(sc *jobs.StepCtx) (json.RawMessage, error) {
	var spec Spec
	if len(sc.Spec) > 0 {
		if err := json.Unmarshal(sc.Spec, &spec); err != nil {
			return nil, fmt.Errorf("read the %s spec: %w", ConvergeKind, err)
		}
	}
	if spec.Mode != ModeEvent && spec.Mode != ModeRefresh {
		return nil, fmt.Errorf("%s: unknown mode %q", ConvergeKind, spec.Mode)
	}
	res, err := s.Converge(sc.Ctx, sc.NATS, spec.Mode)
	if err != nil {
		return nil, err
	}
	out, mErr := json.Marshal(res)
	if mErr != nil {
		return nil, fmt.Errorf("encode the %s result: %w", ConvergeKind, mErr)
	}
	if spec.Mode == ModeEvent && len(res.Failed) > 0 {
		return out, fmt.Errorf("roster.install failed on %d compute(s): %s", len(res.Failed), failedList(res.Failed))
	}
	return out, nil
}

func failedList(f map[string]string) string {
	ids := make([]string, 0, len(f))
	for id := range f {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i, id := range ids {
		ids[i] = id + " (" + f[id] + ")"
	}
	return strings.Join(ids, "; ")
}

// Converge is one pass in mode. It fails only when the roster cannot be
// built; per-node failures are in the result, logged at warn.
func (s *Service) Converge(ctx context.Context, req Requester, mode Mode) (Result, error) {
	res := Result{Mode: mode, Delivered: []string{}, Failed: map[string]string{}, Current: []string{}, OldAgent: []string{}}
	built, err := s.b.build(ctx)
	if err != nil {
		return res, err
	}
	res.Fingerprint = built.Fingerprint
	targets, current, old, offline := s.targets(ctx, built, mode == ModeRefresh)
	res.Current, res.OldAgent, res.Offline = current, old, offline
	cmd, err := json.Marshal(proto.RosterInstallCmd{File: built.File})
	if err != nil {
		return res, fmt.Errorf("encode roster.install: %w", err)
	}
	errs := make([]error, len(targets))
	sem := make(chan struct{}, deliverFanout)
	var wg sync.WaitGroup
	for i, id := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			errs[i] = s.deliver(ctx, req, id, cmd, built.Fingerprint)
		}()
	}
	wg.Wait()
	for i, id := range targets {
		if errs[i] != nil {
			res.Failed[id] = errs[i].Error()
			s.log.WarnContext(ctx, "roster: roster.install failed", "node", id, "mode", string(mode), "err", errs[i].Error())
			continue
		}
		res.Delivered = append(res.Delivered, id)
	}
	s.log.InfoContext(ctx, "roster: converge finished", "mode", string(mode), "fingerprint", proto.ShortFingerprint(built.Fingerprint),
		"delivered", len(res.Delivered), "failed", len(res.Failed), "current", len(res.Current), "old_agent", len(res.OldAgent), "offline", res.Offline)
	return res, nil
}

// targets picks the computes a pass sends to: online, with an agent that
// answers roster.install, and — unless all is set — reporting another roster
// than built. Sorted.
func (s *Service) targets(ctx context.Context, built Built, all bool) (send, current, old []string, offline int) {
	floor, _ := proto.VerbMinAgentVersion(proto.RosterInstallVerb)
	send, current, old = []string{}, []string{}, []string{}
	for _, n := range built.Nodes {
		if n.Role != proto.RoleCompute {
			continue
		}
		if n.Status != proto.StatusOnline {
			offline++
			continue
		}
		if inventory.AgentPredates(n.AgentVersion, floor) {
			s.log.InfoContext(ctx, "roster: compute skipped: its agent predates roster.install", "node", n.ID,
				"agent_version", n.AgentVersion, "min_version", floor)
			old = append(old, n.ID)
			continue
		}
		if !all && reported(n) == built.Fingerprint {
			current = append(current, n.ID)
			continue
		}
		send = append(send, n.ID)
	}
	sort.Strings(send)
	sort.Strings(current)
	sort.Strings(old)
	return send, current, old, offline
}

// reported is the roster fingerprint n reports, "" for none.
func reported(n *proto.Node) string {
	s, _ := n.Metadata[proto.MetadataClusterRoster].(string)
	return s
}

// deliver sends cmd to nodeID. It succeeds only on an OK ack for the roster
// the api built.
func (s *Service) deliver(ctx context.Context, req Requester, nodeID string, cmd []byte, want string) error {
	subject := proto.RosterInstallSubject(nodeID)
	msg, err := req.RequestWithContext(ctx, subject, cmd)
	if err != nil {
		if errors.Is(err, nats.ErrNoResponders) {
			return fmt.Errorf("roster.install to %s: %s", nodeID, s.b.nodes.ExplainNoResponder(ctx, subject))
		}
		return fmt.Errorf("roster.install to %s: %w", nodeID, err)
	}
	var ack proto.RosterInstallAck
	if err := json.Unmarshal(msg.Data, &ack); err != nil {
		return fmt.Errorf("roster.install to %s: the node's answer could not be read: %w", nodeID, err)
	}
	if !ack.OK {
		detail := ack.Detail
		if detail == "" {
			detail = "the agent refused the roster and gave no reason"
		}
		return fmt.Errorf("roster.install to %s: %s (guard %s)", nodeID, detail, proto.SSHGuardReport(ack.GuardState, ack.GuardReason))
	}
	if ack.Fingerprint != want {
		return fmt.Errorf("roster.install to %s: the agent acknowledged %s, but the api sent %s",
			nodeID, proto.ShortFingerprint(ack.Fingerprint), proto.ShortFingerprint(want))
	}
	return nil
}
