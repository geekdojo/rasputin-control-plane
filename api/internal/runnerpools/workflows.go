package runnerpools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The owner job kinds (operations 142 to 144). An owner submits them through
// POST /api/jobs; each is privileged and audited, with the app as its target.
const (
	SetMembersKind = "runner_pool.set_members"
	SetNetworkKind = "runner_pool.set_network"
	SetLimitKind   = "runner_pool.set_limit"
)

// ownerStepTimeout bounds an owner job's one step: a few local reads and one
// write, so it only marks a hung step dead.
const ownerStepTimeout = time.Minute

// startStepTimeout bounds the start job's step: the agent's own bounds on an
// admission and a start, plus room for the GitHub calls and the bus.
const startStepTimeout = proto.RunnerWorkerAdmitWork + proto.RunnerWorkerStartWork + 2*time.Minute

type setMembersSpec struct {
	AppID   string   `json:"appId"`
	Arch    string   `json:"arch"`
	NodeIDs []string `json:"nodeIds"`
}

type setNetworkSpec struct {
	AppID string                  `json:"appId"`
	Reach proto.RunnerWorkerReach `json:"reach"`
	Ack   bool                    `json:"acknowledgeHomeNetworkWarnings"`
}

type setLimitSpec struct {
	AppID      string `json:"appId"`
	MaxRunning *int   `json:"maxRunning"`
}

// generationResult is an owner job's result: the pool's new generation.
type generationResult struct {
	PoolID     string `json:"poolId,omitempty"`
	Generation uint64 `json:"generation"`
}

// decodeSpec decodes a job spec strictly: one object of the spec's fields
// alone.
func decodeSpec(raw json.RawMessage, out any, kind string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil || dec.More() {
		return ownerRefusal("The %s request is not a JSON object of its own fields alone.", kind)
	}
	return nil
}

// Workflows are the four runner pool job kinds over s: the three owner kinds
// and the system-only start.
func Workflows(s *Service) []jobs.Workflow {
	return []jobs.Workflow{s.setMembersWorkflow(), s.setNetworkWorkflow(), s.setLimitWorkflow(), s.StartWorkflow()}
}

func (s *Service) setMembersWorkflow() jobs.Workflow {
	return jobs.Workflow{Kind: SetMembersKind, Steps: []jobs.WorkflowStep{{Name: "set_members", Timeout: ownerStepTimeout,
		Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
			var spec setMembersSpec
			if err := decodeSpec(sc.Spec, &spec, SetMembersKind); err != nil {
				return nil, err
			}
			p, err := s.SetMembers(sc.Ctx, spec.AppID, spec.Arch, spec.NodeIDs)
			if err != nil {
				return nil, err
			}
			return json.Marshal(generationResult{PoolID: p.ID, Generation: p.Generation})
		}}}}
}

func (s *Service) setNetworkWorkflow() jobs.Workflow {
	return jobs.Workflow{Kind: SetNetworkKind, Steps: []jobs.WorkflowStep{{Name: "set_network", Timeout: ownerStepTimeout,
		Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
			var spec setNetworkSpec
			if err := decodeSpec(sc.Spec, &spec, SetNetworkKind); err != nil {
				return nil, err
			}
			gen, err := s.SetReach(sc.Ctx, spec.AppID, spec.Reach, spec.Ack)
			if err != nil {
				return nil, err
			}
			return json.Marshal(generationResult{Generation: gen})
		}}}}
}

func (s *Service) setLimitWorkflow() jobs.Workflow {
	return jobs.Workflow{Kind: SetLimitKind, Steps: []jobs.WorkflowStep{{Name: "set_limit", Timeout: ownerStepTimeout,
		Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
			var spec setLimitSpec
			if err := decodeSpec(sc.Spec, &spec, SetLimitKind); err != nil {
				return nil, ownerRefusal("The running-job limit must be a whole number from 0 to %d; 0 pauses the pool.", MaxRunning)
			}
			if spec.MaxRunning == nil {
				return nil, ownerRefusal("The request names no maxRunning; it must be a whole number from 0 to %d.", MaxRunning)
			}
			gen, err := s.SetMaxRunning(sc.Ctx, spec.AppID, *spec.MaxRunning)
			if err != nil {
				return nil, err
			}
			return json.Marshal(generationResult{Generation: gen})
		}}}}
}

// StartWorkflow is runner_pool.start: system-only, with one irreversible
// step that is never retried. The step reads the reservation's record,
// the pool's current generation and the grant; a generation that moved
// finishes the row stale_generation, and a lost grant or a changed compose
// stale_grant, neither calling the Starter. Otherwise it has the node admit
// the worker from the record alone, checks the slot again (Admitted), then
// starts the runner and hands the Result or the Refusal to the ledger.
// A job that ends without finishing its row finishes it job_failed
// (OnTerminal).
func (s *Service) StartWorkflow() jobs.Workflow {
	return jobs.Workflow{
		Kind:   StartKind,
		System: true,
		Steps: []jobs.WorkflowStep{{Name: "start_runner", Timeout: startStepTimeout, Irreversible: true,
			Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
				var spec startSpec
				if err := decodeSpec(sc.Spec, &spec, StartKind); err != nil {
					return nil, err
				}
				return nil, s.startStep(sc.Ctx, sc.JobID, spec)
			}}},
		OnTerminal: func(ctx context.Context, jobID string, success bool, _ string) {
			if success {
				return
			}
			if err := s.d.Ledger.FinishStartByJob(ctx, jobID, CodeJobFailed); err != nil {
				s.d.Log.LogAttrs(ctx, slog.LevelError, "a failed runner start job's reservation could not be finished",
					slog.String("component", "runnerpools"),
					slog.String("event", "runnerpools.finish_failed"),
					slog.String("job_id", jobID),
					slog.String("err", err.Error()))
			}
		},
	}
}

// startStep is the start job's step: the checks, then Admit, Admitted, Start
// and FinishStart (geekdojo/geekdojo-brain#1230). A refused or unanswered
// admission, or a refused Admitted, finishes the row without a start.
func (s *Service) startStep(ctx context.Context, jobID string, spec startSpec) error {
	rec, err := s.d.Ledger.StartRecord(ctx, spec.AttemptID)
	if err != nil {
		return fmt.Errorf("runnerpools: read the reservation %s: %w", spec.AttemptID, err)
	}
	finish := func(code runnerstart.Code, msg string) error {
		if err := s.d.Ledger.FinishStart(ctx, spec.AttemptID, nil, &runnerstart.Refusal{Code: code, Message: msg}); err != nil {
			return fmt.Errorf("runnerpools: finish the reservation %s: %w", spec.AttemptID, err)
		}
		return &OwnerRefusal{msg: msg}
	}
	p, ok, err := s.d.Store.Pool(ctx, spec.AppID)
	if err != nil {
		return err
	}
	if !ok || p.ID != spec.PoolID || rec.PoolID != spec.PoolID || rec.Generation != p.Generation {
		return finish(RefusalStaleGeneration, msgStartStale)
	}
	app, err := s.d.Apps.Get(ctx, spec.AppID)
	if err != nil {
		return fmt.Errorf("runnerpools: read app %s: %w", spec.AppID, err)
	}
	if app == nil {
		return finish(RefusalStaleGrantCode, "The app no longer exists, so the runner was not started.")
	}
	_, gerr := s.d.Grant.Check(ctx, app)
	var gr *GrantRefusal
	switch {
	case errors.As(gerr, &gr), gerr == nil && app.ComposeSHA256 != rec.ComposeSHA256:
		return finish(RefusalStaleGrantCode, "The app's compose or its grant changed after the reservation was made, so the runner was not started.")
	case gerr != nil:
		return gerr
	}
	if ack, err := s.d.Starter.Admit(ctx, rec.NodeID, rec.Admission); err != nil {
		var ref *runnerstart.Refusal
		if !errors.As(err, &ref) {
			ref = &runnerstart.Refusal{Code: runnerstart.CodeAgentUnavailable, Message: "The node's agent did not answer the admission.", Spent: true, Cause: err}
		}
		s.admitRefused(ctx, rec, spec.AttemptID, ack.Refusal, ref.Code)
		if ferr := s.d.Ledger.FinishStart(ctx, spec.AttemptID, nil, ref); ferr != nil {
			return fmt.Errorf("runnerpools: finish the reservation %s: %w", spec.AttemptID, ferr)
		}
		return &OwnerRefusal{msg: ref.Message}
	}
	var ref *runnerstart.Refusal
	switch err := s.d.Ledger.Admitted(ctx, spec.PoolID, spec.AttemptID, jobID); {
	case errors.As(err, &ref):
		return &OwnerRefusal{msg: ref.Message}
	case err != nil:
		return fmt.Errorf("runnerpools: record the admission of %s: %w", spec.AttemptID, err)
	}
	res, err := s.d.Starter.Start(ctx, runnerstart.Request{AppID: spec.AppID, PoolID: rec.PoolID, NodeID: rec.NodeID,
		Admission: rec.Admission, AttemptID: spec.AttemptID, TargetKey: rec.TargetKey})
	switch {
	case errors.As(err, &ref):
		if ref.Code == runnerstart.CodeNodeRefused {
			s.d.Workers.Fail(ctx, rec.NodeID, spec.AttemptID, string(ref.Code))
		}
		if ferr := s.d.Ledger.FinishStart(ctx, spec.AttemptID, nil, ref); ferr != nil {
			return fmt.Errorf("runnerpools: finish the reservation %s: %w", spec.AttemptID, ferr)
		}
		return &OwnerRefusal{msg: ref.Message}
	case err != nil:
		return fmt.Errorf("runnerpools: start the reservation %s: %w", spec.AttemptID, err)
	}
	if err := s.d.Ledger.FinishStart(ctx, spec.AttemptID, &res, nil); err != nil {
		return fmt.Errorf("runnerpools: finish the reservation %s: %w", spec.AttemptID, err)
	}
	return nil
}

// admitRefused tells the worker path what a refused or unanswered admission
// means for the board: an image the node lacks (image_not_present,
// arch_mismatch) is forgotten, so the next Ready preloads it at once; a
// stale generation is the reservation's, not the board's; anything else
// marks the board failed, so it is not reserved again in a loop.
func (s *Service) admitRefused(ctx context.Context, rec StartRecord, attemptID string, agent proto.RunnerWorkerRefusal, code runnerstart.Code) {
	switch agent {
	case proto.RunnerWorkerImageNotPresent, proto.RunnerWorkerArchMismatch:
		s.d.Workers.Forget(rec.NodeID)
	case proto.RunnerWorkerStaleGeneration:
	default:
		refusal := string(agent)
		if refusal == "" {
			refusal = string(code)
		}
		s.d.Workers.Fail(ctx, rec.NodeID, attemptID, refusal)
	}
}
