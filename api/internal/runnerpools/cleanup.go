package runnerpools

import (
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

// The cleanup job kinds (geekdojo/geekdojo-brain#1229): system-only, each one
// teardown of one attempt, bound to its row before the job exists.
const (
	ReleaseKind = "runner_pool.release"
	RetireKind  = "runner_pool.retire"
)

// cleanupStepTimeout bounds a cleanup job's step: up to two node removes and
// the GitHub calls, far outside normal (ARCH-FACTS).
const cleanupStepTimeout = 2*proto.RunnerWorkerRemoveWork + 2*time.Minute

// Teardown is what the cleanup takes from #1220's removal
// (*runnerstart.Service).
type Teardown interface {
	Release(ctx context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error)
	Retire(ctx context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error)
	Stop(ctx context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error)
	RemoveRegistration(ctx context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error)
	List(ctx context.Context, nodeID string) ([]proto.RunnerWorkerOwned, error)
	DecodeExited(subject string, data []byte) (runnerstart.ExitReport, error)
}

// CleanupDeps is everything a Cleanup needs; every field is required. Ledger
// is the store holding the reservation ledger's rows.
type CleanupDeps struct {
	Ledger    *Store
	Jobs      JobSubmitter
	JobStatus JobReader
	Teardown  Teardown
	Log       *slog.Logger
}

// Cleanup takes a reservation's runner down (geekdojo/geekdojo-brain#1229,
// Part B, the #1220 hand-off items 1 to 9): the relay's release and retire,
// their jobs, resubmission on facts (a Capacity call, an exit, a node's
// registration), the one stop path, exits and recovery. It reads no holds.
type Cleanup struct {
	d CleanupDeps
	// noListVerb is the nodes whose agent lacks the list verb, warned once
	// per process.
	noListVerb syncSet
}

var _ Cleaner = (*Cleanup)(nil)

// NewCleanup refuses a CleanupDeps with a nil field.
func NewCleanup(d CleanupDeps) (*Cleanup, error) {
	switch {
	case d.Ledger == nil:
		return nil, errors.New("runnerpools: NewCleanup: Ledger is nil")
	case d.Jobs == nil:
		return nil, errors.New("runnerpools: NewCleanup: Jobs is nil")
	case d.JobStatus == nil:
		return nil, errors.New("runnerpools: NewCleanup: JobStatus is nil")
	case d.Teardown == nil:
		return nil, errors.New("runnerpools: NewCleanup: Teardown is nil")
	case d.Log == nil:
		return nil, errors.New("runnerpools: NewCleanup: Log is nil")
	}
	return &Cleanup{d: d}, nil
}

// cleanupSpec is a cleanup job's spec: identifiers only.
type cleanupSpec struct {
	AttemptID string `json:"attemptId"`
}

// Release gives a reservation back: a reserved row is deleted, a starting
// or admitted row answers starting, a row already on its way is left, and a started,
// exited or start_refused row becomes releasing with a release job bound
// and submitted. It answers the ledger's seq.
func (c *Cleanup) Release(ctx context.Context, poolID, attemptID string) (uint64, error) {
	return c.begin(ctx, poolID, attemptID, false)
}

// Retire ends a started runner now: the row becomes retiring with a retire
// job bound and submitted. A retiring row is already on its way; any other
// phase answers conflict.
func (c *Cleanup) Retire(ctx context.Context, poolID, attemptID string) (uint64, error) {
	return c.begin(ctx, poolID, attemptID, true)
}

func (c *Cleanup) begin(ctx context.Context, poolID, attemptID string, retire bool) (uint64, error) {
	kind := ReleaseKind
	if retire {
		kind = RetireKind
	}
	var seq uint64
	_, err := c.d.Jobs.SubmitPrepared(ctx, kind, cleanupSpec{AttemptID: attemptID}, "runnerpools", func(jobID string) error {
		var err error
		seq, err = c.d.Ledger.beginCleanup(ctx, c.d.Log, poolID, attemptID, jobID, retire)
		return err
	})
	if errors.Is(err, errNoJob) {
		return seq, nil
	}
	return seq, err
}

// ResubmitKept resubmits poolID's freed rows GitHub still counts a runner
// for, each whose bound job has ended (hand-off item 5). Each Capacity call
// runs it; a busy answer writes nothing, so nothing loops.
func (c *Cleanup) ResubmitKept(ctx context.Context, poolID string) error {
	rows, err := c.d.Ledger.keptRows(ctx, poolID)
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range rows {
		errs = append(errs, c.resubmit(ctx, r))
	}
	return errors.Join(errs...)
}

// resubmit submits a cleanup job for r when no job of its is queued or
// running, binding it in place of the one that ended: at most one bound job
// per row (hand-off item 4). Binding changes cleanup_job_id alone.
func (c *Cleanup) resubmit(ctx context.Context, r resRow) error {
	if r.CleanupJobID != "" {
		j, err := c.d.JobStatus.GetJob(ctx, r.CleanupJobID)
		if err != nil {
			return fmt.Errorf("runnerpools: read the cleanup job %s: %w", r.CleanupJobID, err)
		}
		if j != nil && (j.Status == jobs.StatusQueued || j.Status == jobs.StatusRunning) {
			return nil
		}
	}
	kind := ReleaseKind
	if r.Phase == proto.RunnerPoolPhaseRetiring {
		kind = RetireKind
	}
	_, err := c.d.Jobs.SubmitPrepared(ctx, kind, cleanupSpec{AttemptID: r.AttemptID}, "runnerpools", func(jobID string) error {
		ok, err := c.d.Ledger.bindCleanup(ctx, r.AttemptID, r.CleanupJobID, jobID)
		if err == nil && !ok {
			return errNoJob
		}
		return err
	})
	if errors.Is(err, errNoJob) {
		return nil
	}
	return err
}

// StopJobs is the one stop path, Update now's and the BMC host change's:
// on node's unfreed row, a runner past starting is asked to stop (its job
// calls Teardown.Stop), a starting one is reported pending and an
// unconfirmable one reported as such. byJob is the job asking, for the log.
func (c *Cleanup) StopJobs(ctx context.Context, node, byJob string) (StopOutcome, error) {
	out, submit, err := c.d.Ledger.requestStop(ctx, c.d.Log, node)
	if err != nil {
		return StopOutcome{}, err
	}
	if submit == nil {
		return out, nil
	}
	c.d.Log.LogAttrs(ctx, slog.LevelInfo, "runner pool job asked to stop",
		slog.String("component", "runnerpools"),
		slog.String("event", "runnerpools.stop_requested"),
		slog.String("node_id", node),
		slog.String("job_id", byJob),
		slog.Any("attempts", []string{submit.AttemptID}))
	if err := c.resubmit(ctx, *submit); err != nil {
		return StopOutcome{}, err
	}
	return out, nil
}

// Workflows are the release and retire job kinds. Each literal names its
// kind as a constant, so authz's kind-table scan (TC-1001-16) resolves it.
func (c *Cleanup) Workflows() []jobs.Workflow {
	return []jobs.Workflow{
		{Kind: ReleaseKind, System: true, Steps: c.steps(ReleaseKind)},
		{Kind: RetireKind, System: true, Steps: c.steps(RetireKind)},
	}
}

func (c *Cleanup) steps(kind string) []jobs.WorkflowStep {
	return []jobs.WorkflowStep{{Name: "teardown", Timeout: cleanupStepTimeout, Irreversible: true,
		Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
			var spec cleanupSpec
			if err := decodeSpec(sc.Spec, &spec, kind); err != nil {
				return nil, err
			}
			return nil, c.teardown(sc.Ctx, sc.JobID, spec.AttemptID)
		}}}
}

// teardown is a cleanup job's step: the one teardown the row calls for,
// with the recorded runner, then the row settled from what it did. A row
// that is gone, or has another job bound, is left alone. The job fails only
// when the ledger cannot be read or written; a refusal is on the row.
func (c *Cleanup) teardown(ctx context.Context, jobID, attemptID string) error {
	r, ok, err := c.d.Ledger.cleanupRow(ctx, attemptID)
	if err != nil || !ok || r.CleanupJobID != jobID {
		return err
	}
	req := runnerstart.TeardownRequest{AppID: r.AppID, PoolID: r.PoolID, NodeID: r.NodeID, AttemptID: r.AttemptID,
		TargetKey: r.TargetKey, CorrelationID: r.AttemptID, Generation: r.NodeGeneration, RunnerID: r.RunnerID}
	var res runnerstart.TeardownResult
	var terr error
	switch {
	case r.NodeClean && r.RunnerID == 0:
		res.RegistrationRemoved = true
	case r.NodeClean:
		res, terr = c.d.Teardown.RemoveRegistration(ctx, req)
	case r.StopRequested:
		res, terr = c.d.Teardown.Stop(ctx, req)
	case r.Phase == proto.RunnerPoolPhaseRetiring:
		res, terr = c.d.Teardown.Retire(ctx, req)
	default:
		res, terr = c.d.Teardown.Release(ctx, req)
	}
	if terr == nil && !r.NodeClean && res.NodeClean && r.RunnerID != 0 && !res.RegistrationRemoved && !res.RegistrationBusy {
		var rr runnerstart.TeardownResult
		rr, terr = c.d.Teardown.RemoveRegistration(ctx, req)
		res.RegistrationRemoved, res.RegistrationBusy = rr.RegistrationRemoved, rr.RegistrationBusy
	}
	return c.d.Ledger.settle(ctx, c.d.Log, attemptID, jobID, res, terr)
}
