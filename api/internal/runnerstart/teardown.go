package runnerstart

// Teardown (geekdojo/geekdojo-brain#1220): the calls geekdojo-brain#1229's
// reservation ledger makes to take an attempt off a node and off GitHub.
// This package removes and reports; #1229 writes every phase of the row.
//
// Release, Retire and Stop remove the attempt's worker through the node's
// runner.worker.remove, which answers OK only once it verified nothing of
// the attempt is left. Removing GitHub's record never stands in for stopping
// the worker: the node's answer alone sets NodeClean. A running worker is
// stopped only after GitHub agrees to drop its runner, because GitHub
// refuses while it still counts a job on it (ErrRunnerBusy), and that busy
// job is the one the board must not lose; only Stop, which an owner's
// action asks for, ends a running job, node first. RemoveRegistration is one DELETE
// of the runner id recorded at mint, with no timer and no retry: the next
// fact (the job's completion through Capacity, a node registration, the api
// starting) drives the next attempt. List reads what a node owns, and
// DecodeExited reads a node's exit event, trusting only the subject for
// the node.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TeardownRequest is one attempt to take down. Every field comes from the
// api's reservation record. RunnerID is the id recorded at mint
// (Result.RunnerID, also after cleanup_failed); 0 when none was minted.
type TeardownRequest struct {
	AppID, PoolID, NodeID, AttemptID, TargetKey, CorrelationID string
	Generation                                                 uint64
	RunnerID                                                   int64
}

// TeardownResult is what a teardown did. NodeClean is the node's verified
// removal; RegistrationRemoved is GitHub's 204 (or 404) for RunnerID;
// RegistrationBusy is GitHub still counting a job on it. Exit is the facts
// the node read of the worker, when it read any.
type TeardownResult struct {
	TargetKey           string
	NodeClean           bool
	RegistrationRemoved bool
	RegistrationBusy    bool
	Exit                *proto.RunnerWorkerExit
}

// ExitReport is a node's exit event: NodeID from the subject only.
type ExitReport struct {
	NodeID        string
	Scope         proto.RunnerWorkerScope
	CorrelationID string
	Exit          proto.RunnerWorkerExit
}

// teardownBound bounds a whole teardown: up to two node removes and one
// GitHub removal, each far outside normal (ARCH-FACTS, clarified
// 2026-11-14).
const teardownBound = 2*proto.RunnerWorkerRemoveWork + startBound

// teardown is one Release, Retire or RemoveRegistration: its request, the
// fields every record carries, and the GitHub connection once opened.
type teardown struct {
	s       *Service
	req     TeardownRequest
	op      string
	setKind string
	// event names the refusal's record when the refusal came from the
	// GitHub removal (runnerstart.deregister_failed).
	event string
	admin *url.URL
	tok   secret.Value
}

func (t *teardown) log(ctx context.Context, level slog.Level, msg string, a ...slog.Attr) {
	r := t.req
	attrs := append([]slog.Attr{slog.String("component", "runnerstart"), slog.String("app_id", r.AppID), slog.String("pool_id", r.PoolID),
		slog.String("attempt_id", r.AttemptID), slog.String("node_id", r.NodeID), slog.String("correlation_id", r.CorrelationID),
		slog.String("target_key", r.TargetKey), slog.String("set_kind", t.setKind), slog.Int64("runner_id", r.RunnerID),
		slog.String("op", t.op)}, a...)
	t.s.d.Log.LogAttrs(ctx, level, msg, attrs...)
}

// Release takes down an attempt whose job may be over: it asks the node to
// remove a worker that is not running. A running worker is stopped only
// once GitHub has dropped its runner; while GitHub counts a job on it, the
// answer is CodeConflict and the worker is left alone. After the node's
// verified removal, the runner's registration is removed once; GitHub still
// counting its job sets RegistrationBusy with a nil error, and any other
// GitHub failure is CodeGitHubUnavailable with NodeClean still true.
func (s *Service) Release(ctx context.Context, r TeardownRequest) (TeardownResult, error) {
	return s.teardownRun(ctx, "release", r, (*teardown).release)
}

// Retire takes down an attempt that must end now, GitHub first: the runner's
// registration is removed, and only then is the node asked to stop and
// remove the worker. GitHub still counting a job is CodeConflict, and any
// other GitHub failure CodeGitHubUnavailable; neither sends the node
// anything. A request with no runner is malformed.
func (s *Service) Retire(ctx context.Context, r TeardownRequest) (TeardownResult, error) {
	return s.teardownRun(ctx, "retire", r, (*teardown).retire)
}

// Stop takes down an attempt that must end now, running job and all
// (geekdojo/geekdojo-brain#1229: Update now and a BMC host change): the node
// is asked to stop and remove the worker first, and only once it verified
// the removal is the runner's registration removed, once. GitHub still
// counting the stopped job sets RegistrationBusy with NodeClean true and a
// nil error: the board is free, and GitHub fails the job on its own. A node
// that cannot verify the removal sends nothing to GitHub.
func (s *Service) Stop(ctx context.Context, r TeardownRequest) (TeardownResult, error) {
	return s.teardownRun(ctx, "stop", r, (*teardown).stop)
}

// RemoveRegistration removes the runner's registration once, with no node
// request and no retry. GitHub still counting a job sets RegistrationBusy
// with a nil error. A request with no runner is malformed.
func (s *Service) RemoveRegistration(ctx context.Context, r TeardownRequest) (TeardownResult, error) {
	return s.teardownRun(ctx, "remove_registration", r, (*teardown).removeRegistration)
}

func (s *Service) teardownRun(ctx context.Context, op string, r TeardownRequest, fn func(*teardown, context.Context, *TeardownResult) error) (TeardownResult, error) {
	ctx, cancel := context.WithTimeout(ctx, teardownBound)
	defer cancel()
	t := &teardown{s: s, req: r, op: op}
	defer func() { t.tok.Destroy() }() // set once the GitHub connection opens
	res := TeardownResult{TargetKey: r.TargetKey}
	err := t.check()
	if err == nil {
		err = fn(t, ctx, &res)
	}
	if err == nil {
		t.log(ctx, slog.LevelInfo, "runner attempt taken down", slog.String("event", "runnerstart."+op+"_done"),
			slog.Bool("node_clean", res.NodeClean), slog.Bool("registration_removed", res.RegistrationRemoved),
			slog.Bool("registration_busy", res.RegistrationBusy))
		return res, nil
	}
	var ref *Refusal
	if !errors.As(err, &ref) {
		ref = refusal(CodeGitHubUnavailable, false, err)
		err = ref
	}
	ref.Message = t.sentence(ref)
	level := slog.LevelWarn
	if errorCodes[ref.Code] {
		level = slog.LevelError
	}
	event := "runnerstart.teardown_refused"
	if t.event != "" {
		event = t.event
	}
	t.log(ctx, level, "runner attempt not taken down", slog.String("event", event), slog.String("reason", string(ref.Code)),
		slog.Bool("node_clean", res.NodeClean), slog.Bool("registration_removed", res.RegistrationRemoved),
		slog.String("node_correlation_id", ref.CorrelationID), slog.Any("cause", causeText(ref.Cause)))
	return res, err
}

// check refuses a request with an empty field, or a scope the node would
// refuse, before anything is sent.
func (t *teardown) check() error {
	r := t.req
	if r.AppID == "" || r.PoolID == "" || r.NodeID == "" || r.AttemptID == "" || r.TargetKey == "" || r.RunnerID < 0 {
		return refusal(CodeMalformed, false, errors.New("a field of the teardown request is empty"))
	}
	if err := t.removeCmd(false).Validate(); err != nil {
		return refusal(CodeMalformed, false, fmt.Errorf("the remove command: %w", err))
	}
	return nil
}

// Teardown's own sentences (F-1229-64): what failed, taking the runner off
// GitHub or stopping its worker on the node, and what happens next. The
// start path's sentences name the start, so a teardown never shows them.
const (
	tdMalformed  = "The request to remove the runner is malformed, so nothing was sent to GitHub or the node. The pool's reservation is kept."
	tdGitHub     = "Rasputin could not remove the runner from GitHub."
	tdNodeFailed = "Rasputin could not stop and remove the runner's worker on the node"
	tdNext       = " The pool's reservation is kept, and the removal is tried again at the next job completion, node registration or api start."
)

// tdNode is the reason for each node-side code that has no sentence of its
// own from the node or the silence explainer.
var tdNode = map[Code]string{
	CodeNodeRefused:      "The node refused to stop and remove the runner's worker.",
	CodeAgentUnavailable: "The node's agent did not answer the request to stop and remove the runner's worker.",
	CodeEncodeFailed:     "The api could not encode the request to stop and remove the runner's worker, so the node was not asked.",
}

// sentence is ref's sentence for a teardown. CodeConflict and
// CodeCleanupUnresolved are teardown's own already. A refusal from the
// GitHub removal (t.event set) keeps its reason when it has one of its own:
// the app, grant or binding that stopped the removal. A silent node keeps
// the explainer's sentence, which names the verb and the remedy.
func (t *teardown) sentence(ref *Refusal) string {
	switch {
	case ref.Code == CodeConflict, ref.Code == CodeCleanupUnresolved:
		return ref.Message
	case ref.Code == CodeMalformed:
		return tdMalformed
	case ref.Code == CodeGitHubUnavailable:
		return tdGitHub + tdNext
	case t.event != "":
		return tdGitHub + " " + sentences[ref.Code] + tdNext
	case ref.Message != sentences[ref.Code]:
		return tdNodeFailed + ": " + ref.Message + "." + tdNext
	}
	return tdNode[ref.Code] + tdNext
}

func (t *teardown) removeCmd(stop bool) proto.RunnerWorkerRemoveCmd {
	r := t.req
	return proto.RunnerWorkerRemoveCmd{Version: proto.RunnerWorkerOpVersion, CorrelationID: r.CorrelationID, NodeID: r.NodeID,
		Scope: proto.RunnerWorkerScope{PoolID: r.PoolID, Generation: r.Generation, AttemptID: r.AttemptID}, StopRunning: stop}
}

func (t *teardown) release(ctx context.Context, res *TeardownResult) error {
	ack, err := t.nodeRemove(ctx, false, res)
	if err != nil {
		return err
	}
	if ack.Refusal == proto.RunnerWorkerRunning {
		// The worker runs: stop it only once GitHub has dropped its runner.
		if t.req.RunnerID != 0 {
			if err := t.deregister(ctx, res); err != nil {
				return err
			}
			if res.RegistrationBusy {
				res.RegistrationBusy = false
				return refusal(CodeConflict, false, ErrRunnerBusy)
			}
		}
		// With stop, nodeRemove answers nil only on the node's OK, which
		// sets NodeClean; a worker still running is CodeNodeRefused.
		_, err := t.nodeRemove(ctx, true, res)
		return err
	}
	if t.req.RunnerID != 0 {
		return t.deregister(ctx, res)
	}
	return nil
}

func (t *teardown) retire(ctx context.Context, res *TeardownResult) error {
	if t.req.RunnerID == 0 {
		return refusal(CodeMalformed, false, errors.New("retire names no runner"))
	}
	if err := t.deregister(ctx, res); err != nil {
		return err
	}
	if res.RegistrationBusy {
		res.RegistrationBusy = false
		return refusal(CodeConflict, false, ErrRunnerBusy)
	}
	// nodeRemove with stop answers nil only on the node's OK, which sets
	// NodeClean; a running worker is CodeNodeRefused.
	_, err := t.nodeRemove(ctx, true, res)
	return err
}

func (t *teardown) stop(ctx context.Context, res *TeardownResult) error {
	// A nil error here is the node's OK, so NodeClean is set (nodeRemove).
	if _, err := t.nodeRemove(ctx, true, res); err != nil {
		return err
	}
	if t.req.RunnerID != 0 {
		return t.deregister(ctx, res)
	}
	return nil
}

func (t *teardown) removeRegistration(ctx context.Context, res *TeardownResult) error {
	if t.req.RunnerID == 0 {
		return refusal(CodeMalformed, false, errors.New("the request names no runner"))
	}
	return t.deregister(ctx, res)
}

// deregister removes RunnerID's registration once. Busy sets
// RegistrationBusy and logs INFO runnerstart.registration_busy; a removal
// sets RegistrationRemoved; anything else is CodeGitHubUnavailable, logged
// as runnerstart.deregister_failed. No answer's body is kept.
func (t *teardown) deregister(ctx context.Context, res *TeardownResult) error {
	fail := func(err error) error {
		t.event = "runnerstart.deregister_failed"
		var le *LookupError
		if errors.As(err, &le) {
			err = fmt.Errorf("status %d (request %s): %w", le.Status, le.RequestID, err)
		}
		var ref *Refusal
		if errors.As(err, &ref) {
			return ref
		}
		return refusal(CodeGitHubUnavailable, false, err)
	}
	if t.admin == nil {
		inst, target, err := t.s.issueTarget(ctx, t.req.AppID, t.req.TargetKey)
		if err != nil {
			return fail(err)
		}
		t.setKind = target.Kind
		admin, tok, err := (&run{s: t.s}).open(ctx, target.ConfigURL, inst)
		inst.Destroy()
		if err != nil {
			return fail(err)
		}
		t.admin, t.tok = admin, tok
	}
	err := t.s.gh.removeRunner(ctx, t.admin, t.tok, t.req.RunnerID)
	switch {
	case err == nil:
		res.RegistrationRemoved = true
		return nil
	case errors.Is(err, ErrRunnerBusy):
		res.RegistrationBusy = true
		t.log(ctx, slog.LevelInfo, "GitHub still counts a job on the runner; its registration is kept", slog.String("event", "runnerstart.registration_busy"))
		return nil
	}
	return fail(err)
}

// nodeRemove sends the node's remove. OK sets NodeClean and the facts;
// RunnerWorkerRunning is handed back for the caller to decide; a silent
// node is CodeUnsupported for an agent too old for the verb and
// CodeAgentUnavailable otherwise, never a removal; cleanup_unresolved is
// CodeCleanupUnresolved with the node's correlation id.
func (t *teardown) nodeRemove(ctx context.Context, stop bool, res *TeardownResult) (proto.RunnerWorkerRemoveAck, error) {
	body, err := json.Marshal(t.removeCmd(stop))
	if err != nil {
		return proto.RunnerWorkerRemoveAck{}, refusal(CodeEncodeFailed, false, errors.New("the remove command could not be encoded"))
	}
	data, err := t.s.request(ctx, proto.RunnerWorkerRemoveSubject(t.req.NodeID), body)
	if err != nil {
		return proto.RunnerWorkerRemoveAck{}, silence(err)
	}
	var ack proto.RunnerWorkerRemoveAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return ack, refusal(CodeNodeRefused, false, errors.New("the node's answer is not a remove ack"))
	}
	switch {
	case ack.OK:
		res.NodeClean, res.Exit = true, ack.Exit
		return ack, nil
	case ack.Refusal == proto.RunnerWorkerRunning && !stop:
		return ack, nil
	case ack.Refusal == proto.RunnerWorkerCleanupUnresolved:
		ref := refusal(CodeCleanupUnresolved, false, errors.New("the node could not verify the removal"))
		ref.CorrelationID = ack.CorrelationID
		return ack, ref
	}
	return ack, refusal(CodeNodeRefused, false, fmt.Errorf("the node refused: %s", ack.Refusal))
}

// silence is the refusal for a teardown request that failed on the bus.
func silence(err error) *Refusal {
	var sn *silentNode
	if !errors.As(err, &sn) {
		return refusal(CodeAgentUnavailable, false, err)
	}
	code := CodeAgentUnavailable
	if sn.nr.Kind == inventory.SilenceOldAgent {
		code = CodeUnsupported
	}
	ref := refusal(code, false, err)
	ref.Message = sn.nr.String() // for an old agent, its "update the node" sentence
	return ref
}

// List is every attempt nodeID owns, as its agent reports it. A silent or
// refusing node is a *Refusal, as for the teardown calls.
func (s *Service) List(ctx context.Context, nodeID string) ([]proto.RunnerWorkerOwned, error) {
	ctx, cancel := context.WithTimeout(ctx, proto.RunnerWorkerRemoveWork)
	defer cancel()
	cmd := proto.RunnerWorkerListCmd{Version: proto.RunnerWorkerOpVersion, CorrelationID: fmt.Sprintf("runnerstart-list-%d", s.d.Now().UnixNano()), NodeID: nodeID}
	fail := func(ref *Refusal) ([]proto.RunnerWorkerOwned, error) {
		level := slog.LevelWarn
		if errorCodes[ref.Code] {
			level = slog.LevelError
		}
		s.d.Log.LogAttrs(ctx, level, "the node's owned attempts could not be read", slog.String("component", "runnerstart"),
			slog.String("event", "runnerstart.list_refused"), slog.String("node_id", nodeID), slog.String("correlation_id", cmd.CorrelationID),
			slog.String("reason", string(ref.Code)), slog.Any("cause", causeText(ref.Cause)))
		return nil, ref
	}
	if nodeID == "" {
		return fail(refusal(CodeMalformed, false, errors.New("no node")))
	}
	body, err := json.Marshal(cmd)
	if err != nil {
		return fail(refusal(CodeEncodeFailed, false, errors.New("the list command could not be encoded")))
	}
	data, err := s.request(ctx, proto.RunnerWorkerListSubject(nodeID), body)
	if err != nil {
		return fail(silence(err))
	}
	var ack proto.RunnerWorkerListAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return fail(refusal(CodeNodeRefused, false, errors.New("the node's answer is not a list ack")))
	}
	if !ack.OK {
		return fail(refusal(CodeNodeRefused, false, fmt.Errorf("the node refused: %s", ack.Refusal)))
	}
	return ack.Owned, nil
}

// DecodeExited reads one exit event. The node is the one the subject names;
// a body naming another node, a subject that is not an exit event's, and a
// body that does not parse or has no valid scope are CodeMalformed.
func (s *Service) DecodeExited(subject string, data []byte) (ExitReport, error) {
	node, ok := proto.RunnerWorkerExitedNode(subject)
	if !ok {
		return ExitReport{}, refusal(CodeMalformed, false, errors.New("the subject is not a runner worker exit event"))
	}
	var ev proto.RunnerWorkerExited
	if err := json.Unmarshal(data, &ev); err != nil {
		return ExitReport{}, refusal(CodeMalformed, false, errors.New("the exit event does not parse"))
	}
	if ev.Version != proto.RunnerWorkerOpVersion || ev.NodeID != node {
		return ExitReport{}, refusal(CodeMalformed, false, errors.New("the exit event's version or node is not its subject's"))
	}
	if err := (proto.RunnerWorkerRemoveCmd{CorrelationID: ev.CorrelationID, Scope: ev.Scope}).Validate(); err != nil {
		return ExitReport{}, refusal(CodeMalformed, false, fmt.Errorf("the exit event: %w", err))
	}
	return ExitReport{NodeID: node, Scope: ev.Scope, CorrelationID: ev.CorrelationID, Exit: ev.Exit}, nil
}
