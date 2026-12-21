package jobs

import (
	"context"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// The runner's feed of the audit record (geekdojo/geekdojo-brain#322;
// audit-record.md §4.2 (a)): a started record and an outcome for every Job a
// person, a repair session or a bridge grant submits, a refused record for
// every submission the runner refuses them, and a record for each job event
// a workflow declares as recorded.

// Recorder writes one audit record (*audit.Recorder).
type Recorder interface {
	Record(ctx context.Context, r audit.Record) error
}

// actionUnknown is the action of a kind the kind table does not know: the
// kind is the requester's own text, so it is never recorded (F-322-01).
const actionUnknown = "unknown"

// auditAction is the action a record of kind carries: the kind when the kind
// table knows it, else actionUnknown.
func auditAction(kind string) string {
	if authz.Known(kind) {
		return kind
	}
	return actionUnknown
}

// specTarget is a spec field a kind's target is read from, and the target's
// kind.
type specTarget struct {
	field string
	kind  string
}

// kindTargets are the kinds whose target is not read by the fallback order
// (F-322-02): bmc.power names the node it powers as targetNodeId.
var kindTargets = map[string]specTarget{
	"bmc.power": {field: "targetNodeId", kind: "node"},
}

// fallbackTargets is the order a target is read in for every other kind: the
// account (which is also the subject), then the node, then the app.
var fallbackTargets = []specTarget{
	{field: "accountId", kind: "account"},
	{field: "nodeId", kind: "node"},
	{field: "appId", kind: "app"},
}

// auditTarget is the target and subject a record of kind with spec names.
// Only a known kind has one; the Recorder bounds what is read.
func auditTarget(kind string, spec []byte) (targetKind, targetID, subject string) {
	if !authz.Known(kind) {
		return "", "", ""
	}
	if t, ok := kindTargets[kind]; ok {
		if id, ok := authz.SpecTarget(spec, t.field); ok {
			return t.kind, id, ""
		}
		return "", "", ""
	}
	for _, t := range fallbackTargets {
		if id, ok := authz.SpecTarget(spec, t.field); ok {
			if t.kind == "account" {
				return t.kind, id, id
			}
			return t.kind, id, ""
		}
	}
	return "", "", ""
}

// jobRecord is the part of a Job's records every one of them shares: its
// action, target and subject, and the request's via and source.
func jobRecord(ctx context.Context, kind string, spec []byte, actor string) audit.Record {
	rec := audit.Record{Class: audit.ClassJob, Actor: actor, Action: auditAction(kind)}
	rec.TargetKind, rec.TargetID, rec.Subject = auditTarget(kind, spec)
	if req, ok := audit.RequestFrom(ctx); ok {
		rec.Via, rec.Source = req.Via, req.Source
	}
	return rec
}

// recordRefused records by's refused submission of kind, best effort: the
// refusal is the answer whatever the record does, and the Recorder logs a
// failure. Its id is the request's correlation id with the action, or a ULID
// outside a request.
func (r *Runner) recordRefused(ctx context.Context, by authz.Submitter, kind string, spec []byte) {
	if r.rec == nil || by.IsSystem() {
		return
	}
	rec := jobRecord(ctx, kind, spec, by.CreatedBy())
	rec.Outcome = audit.OutcomeRefused
	if req, ok := audit.RequestFrom(ctx); ok && req.Ref != "" {
		rec.ID, rec.Ref = "req:"+req.Ref+":refused:"+rec.Action, req.Ref
	} else {
		id := ulid.Make().String()
		rec.ID, rec.Ref = id, id
	}
	_ = r.rec.Record(ctx, rec) // best effort; the Recorder logged a failure
}

// recordStarted records j's started record, before its prepare call and its
// row: an error refuses the submission (ERR-CLOSED).
func (r *Runner) recordStarted(ctx context.Context, by authz.Submitter, j *Job) error {
	rec := jobRecord(ctx, j.Kind, j.Spec, j.CreatedBy)
	rec.ID, rec.Outcome, rec.Ref = audit.JobStartedID(j.ID), audit.OutcomeStarted, j.ID
	rec.Capability = "control"
	if authz.PassesAsSelf(j.Kind, j.Spec, by) {
		rec.Capability = audit.CapabilitySelf
	}
	return r.rec.Record(ctx, rec)
}

// recordOutcome records j's outcome after its started record, best effort:
// the Job has ended either way. A Job with no started record (a system or
// child Job) gets none.
func (r *Runner) recordOutcome(ctx context.Context, jobID, createdBy string, succeeded bool) {
	if r.rec == nil {
		return
	}
	_ = r.rec.Record(ctx, audit.JobOutcome(jobID, succeeded, createdBy)) // best effort; logged
}

// recordEvent records job jobID's event eventID of type t when wf declares t
// recorded, under actor system for a system Job and the submitter otherwise.
// A failure is logged and the step goes on: the Recorder logs its own, and
// an event whose data does not decode is logged here.
func (r *Runner) recordEvent(ctx context.Context, wf Workflow, j *Job, system bool, eventID int64, t proto.JobEventType, data []byte) {
	if r.rec == nil || !declares(wf, t) {
		return
	}
	actor := j.CreatedBy
	if system {
		actor = audit.ActorSystem
	}
	rec, err := audit.FromJobEvent(j.ID, eventID, t, actor, data)
	if err != nil {
		r.log.LogAttrs(ctx, slog.LevelError, "jobs: job event not recorded",
			slog.String("job_id", j.ID), slog.String("type", string(t)), slog.String("err", err.Error()))
		return
	}
	_ = r.rec.Record(ctx, rec) // best effort; the Recorder logged a failure
}

// declares reports whether wf declares t a recorded job event.
func declares(wf Workflow, t proto.JobEventType) bool {
	for _, d := range wf.RecordedEvents {
		if d == t {
			return true
		}
	}
	return false
}
