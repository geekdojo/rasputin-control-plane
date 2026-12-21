package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"
)

// StepCtx is the per-step context handed to a WorkflowStep's Do function.
type StepCtx struct {
	Ctx   context.Context
	JobID string
	Spec  json.RawMessage
	NATS  *nats.Conn
	// PriorResults holds the json.RawMessage each previously-completed
	// step in this workflow returned, keyed by step name. Steps that
	// returned nil are absent. Lets a later step reuse an earlier
	// step's output (e.g. install reading precheck's ack) without
	// re-issuing the RPC. nil-safe — a freshly-constructed StepCtx may
	// have a nil map.
	PriorResults map[string]json.RawMessage
	// CreatedBy is the job's submitter as the server recorded it: the
	// account id for a job an endpoint submitted on a person's session, or
	// the subsystem's name for an internal one. A step that acts on the
	// person's behalf records them by it (geekdojo/geekdojo-brain#783,
	// #1001).
	CreatedBy string
	// Log appends a log line both to the persistent job_events table and to
	// the live NATS event stream so the UI sees it in real time.
	Log func(level, message string)
	// event appends a typed job event (Event); nil in a StepCtx built
	// outside the runner.
	event func(t proto.JobEventType, data any)
}

// Event appends a job event of type t with data to the job's ledger and its
// live stream. When the workflow declares t in RecordedEvents, the runner
// also writes it to the audit record (geekdojo/geekdojo-brain#322,
// audit-record.md §4.2 (a)); a record that fails is logged and the step
// goes on. A StepCtx built outside the runner has nowhere to append to, so
// Event does nothing there.
func (sc *StepCtx) Event(t proto.JobEventType, data any) {
	if sc.event != nil {
		sc.event(t, data)
	}
}

// DoFn executes one step. It may return a JSON-encodable result that will be
// recorded against the step. A non-nil error triggers the step's retry
// policy and, on exhaustion, fails the job.
type DoFn func(sc *StepCtx) (json.RawMessage, error)

// WorkflowStep declares one step of a Workflow.
type WorkflowStep struct {
	Name    string
	Do      DoFn
	Timeout time.Duration
	Retries int // additional attempts beyond the first

	// Irreversible declares that this step's side effect cannot be undone by
	// the saga: there is no compensation in this runner, so once the step has
	// run, running it again does the thing a second time. A `dd` into a slot,
	// a mkfs, a mint-and-hand-out of a credential.
	//
	// Declaring it changes two things in the runner:
	//
	//  1. The step is never auto-retried, whatever Retries says. Register
	//     REJECTS a workflow that declares both (see ValidateWorkflow); the
	//     runner also clamps maxAttempts to 1 so a Workflow assembled without
	//     going through Register cannot slip past.
	//  2. The step refuses to run at all when the ledger already holds a
	//     record of it for this job — see assertNoPriorAttempt. It fails the
	//     job with ErrIrreversibleReplay rather than repeating the effect.
	//
	// Declarative rather than by convention, deliberately. A step that depends
	// on its author remembering `Retries: 0` reads as correct in review and is
	// wrong the first time someone copies an existing workflow as a starting
	// point.
	//
	// This is the DECLARATION, not the mechanism that makes a re-run safe. The
	// agent-side operation ledger is what would make such a step idempotent;
	// until that exists the runner's answer to "did this already happen?" is to
	// refuse, not to reconcile.
	Irreversible bool
}

// Workflow is a registered, named sequence of WorkflowSteps. Workflows are
// linear sagas: steps run in order; a step's failure terminates the job.
type Workflow struct {
	Kind  string
	Steps []WorkflowStep

	// OnTerminal, when set, fires exactly once when a job of this Kind reaches
	// a terminal state — from run() on both success and failure, from Recover()
	// for jobs orphaned by an api restart, and from FinishDeferred() for jobs a
	// resume handler drove to an outcome. ADR-0005 Decision 5.
	//
	// It exists because a workflow can own state the runner knows nothing
	// about. node.update writes a per-node row that only ever reached a
	// terminal status on the verify/commit path, so a saga that failed at
	// download, install, or verify left the row reading `in_progress` forever
	// while the job itself was correctly `failed` — the Updates page then
	// rendered a failed run as one still in progress (#53, and reproduced on
	// e3bench 2026-08-12 by a firewall update that failed at step 5).
	//
	// A workflow hook rather than a JobFailed bus subscriber, deliberately: it
	// keeps the runner generic — the runner still knows nothing about
	// node_updates, the knowledge lives in the workflow that owns the table —
	// while being in-process, synchronous, and unit-testable with no bus
	// round-trip or delivery-ordering risk.
	//
	// The hook must be idempotent. It is called once per terminal transition,
	// but a job that Recover() defers and a resume handler later finishes will
	// see one call from the path that actually terminated it, and a workflow
	// that also finalizes its own row on the happy path will see a call for a
	// row already in a terminal state.
	OnTerminal func(ctx context.Context, jobID string, success bool, errMsg string)

	// RecordedEvents are the job event types a step appends with
	// StepCtx.Event that the runner also writes to the audit record.
	// Register refuses a type the audit record does not know
	// (audit.KnownEvent).
	RecordedEvents []proto.JobEventType

	// System marks a kind only the system starts: SubmitOperatorSpec, the
	// operator's entry point (POST /api/jobs), refuses it with ErrSystemKind
	// before any job exists, while Submit and the scheduler's SubmitRawSpec
	// still run it (geekdojo/geekdojo-brain#978: identity.recover_admin
	// re-creates the identity service's administrator client).
	System bool
}

// ErrStopWorkflow, returned by a step's Do, ends the saga *successfully*
// without running the remaining steps. Use it for guard steps that decide the
// rest of the workflow is a no-op (e.g. firewall apply/reconcile in LAN-peer
// mode, where the box is idle). Distinct from any other error, which fails the
// job. Not retried — the step is marked succeeded and the job completes.
var ErrStopWorkflow = errors.New("jobs: stop workflow early")

// ErrIrreversibleReplay is the error a job fails with when the runner declines
// to run an Irreversible step because the ledger already holds a record of that
// step for this job — or because it could not read the ledger to find out.
//
// The message is deliberately fixed and greppable: it is the string an operator
// sees on the failed job, and the string a log sweep looks for. It is a refusal,
// not a crash: the effect did NOT happen a second time, and the job was failed
// so a human decides what to do next.
var ErrIrreversibleReplay = errors.New("jobs: irreversible step refused")

// ValidateWorkflow reports programming errors in a Workflow that the runner
// must not paper over at runtime. Register calls it and panics on a non-nil
// result; call it directly to check a Workflow without that.
func ValidateWorkflow(w Workflow) error {
	for i, s := range w.Steps {
		if s.Irreversible && s.Retries > 0 {
			return fmt.Errorf("jobs: workflow %q step %d (%q): an Irreversible step cannot declare Retries (got %d) — a retry would repeat the side effect the declaration exists to protect",
				w.Kind, i, s.Name, s.Retries)
		}
	}
	for _, t := range w.RecordedEvents {
		if !audit.KnownEvent(t) {
			return fmt.Errorf("jobs: workflow %q declares job event %q recorded, and the audit record does not know it", w.Kind, t)
		}
	}
	return nil
}

// Runner is the saga executor. One Runner per api process; workflows are
// registered at startup and looked up at Submit time.
type Runner struct {
	store *Store
	nc    *nats.Conn
	// az decides every submission by kind before anything exists. nil is
	// the system-only runner NewRunner builds: it runs the system's
	// submissions and refuses everyone else's with ErrNotSystem.
	az        Authorizer
	mu        sync.RWMutex
	workflows map[string]Workflow
	wg        sync.WaitGroup
	// backoff returns the delay to wait before retry N (1-indexed).
	// Defaults to N seconds — preserves the previous hard-coded behavior
	// in production while letting tests inject a near-zero delay so
	// "step succeeds on retry" cases don't pay a real second per attempt.
	backoff func(attempt int) time.Duration
	// recoverDecider, when set, is consulted per in-flight job during Recover.
	// Returning RecoverDefer leaves the job *running* instead of failing it —
	// for workflows whose completion intentionally spans the api's own restart
	// (the control-plane self-update reboots the api mid-saga; a separate
	// resume handler finishes the job). Default (nil) = fail everything, the
	// v0 "abort, not resume" policy. See architecture O-8.
	recoverDecider func(j *Job, steps []*JobStep) RecoverDecision
	// rec is the audit record's feed (NewRecordedRunner); nil records
	// nothing, as NewRunner's and NewAuthorizedRunner's runners do.
	rec Recorder
	// log is the logger the runner's audit code writes through; non-nil
	// whenever rec is.
	log *slog.Logger
}

// RecoverDecision is what to do with an in-flight job found at startup.
type RecoverDecision int

const (
	// RecoverFail marks the job failed ("control plane restarted mid-job") —
	// the default, v0 abort-not-resume behavior.
	RecoverFail RecoverDecision = iota
	// RecoverDefer leaves the job running for a separate resume handler that
	// owns its completion (e.g. the self-update reconciler).
	RecoverDefer
)

// DefaultBackoff is the production retry-delay schedule: N seconds before
// retry N. Exported so callers / tests can wrap it.
func DefaultBackoff(attempt int) time.Duration { return time.Duration(attempt) * time.Second }

// Authorizer decides whether by may submit a job of kind with spec, the
// bytes the job will record: nil, a refusal, or an error when the check
// cannot finish. *authz.KindPolicy implements it.
type Authorizer interface {
	Authorize(ctx context.Context, kind string, spec []byte, by authz.Submitter) error
}

// ErrNotSystem is a system-only runner's refusal of a submitter that is not
// the system: a runner built without an Authorizer cannot decide a person's
// submission, so it refuses it (ERR-CLOSED).
var ErrNotSystem = errors.New("jobs: this runner runs only the system's jobs")

// ErrUnknownKind is a submission of a kind no workflow is registered for on
// this runner, so no job was created.
var ErrUnknownKind = errors.New("unknown job kind")

// NewRunner constructs the system-only Runner bound to a Store and NATS
// connection: it runs every system submission and refuses every other
// submitter with ErrNotSystem. The api's runner is NewAuthorizedRunner's.
func NewRunner(store *Store, nc *nats.Conn) *Runner {
	return &Runner{
		store:     store,
		nc:        nc,
		workflows: make(map[string]Workflow),
		backoff:   DefaultBackoff,
	}
}

// NewAuthorizedRunner is NewRunner with az deciding every submission, the
// system's included, before a job id, a prepare call, a row or a step
// exists. It refuses a nil az.
func NewAuthorizedRunner(store *Store, nc *nats.Conn, az Authorizer) (*Runner, error) {
	if az == nil {
		return nil, errors.New("jobs: NewAuthorizedRunner: the authorizer is nil")
	}
	r := NewRunner(store, nc)
	r.az = az
	return r, nil
}

// NewRecordedRunner is NewAuthorizedRunner feeding the audit record
// (geekdojo/geekdojo-brain#322): every Job a person, a repair session or a
// bridge grant submits is recorded as started before its prepare call and
// its row, and its outcome when it ends; every submission the runner refuses
// them is recorded as refused. A started record that cannot be written
// refuses the submission with an error wrapping audit.ErrUnavailable. It
// refuses a nil az, rec or log. The api's runner is this one.
func NewRecordedRunner(store *Store, nc *nats.Conn, az Authorizer, rec Recorder, log *slog.Logger) (*Runner, error) {
	if rec == nil || log == nil {
		return nil, errors.New("jobs: NewRecordedRunner: the recorder and the logger are required")
	}
	r, err := NewAuthorizedRunner(store, nc, az)
	if err != nil {
		return nil, err
	}
	r.rec, r.log = rec, log
	return r, nil
}

// SetBackoff overrides the retry-delay function. Intended for tests that
// want runStep to retry without waiting; production callers should leave
// the default in place. Safe to call before or after Start; a nil hook
// resets to DefaultBackoff so the runner never ends up with a nil
// callback at the time-sensitive moment.
func (r *Runner) SetBackoff(fn func(attempt int) time.Duration) {
	if fn == nil {
		fn = DefaultBackoff
	}
	r.backoff = fn
}

// SetRecoverDecider installs a policy consulted for each in-flight job during
// Recover (see RecoverDecision). nil restores the default fail-everything
// behavior. Set before Recover runs.
func (r *Runner) SetRecoverDecider(fn func(j *Job, steps []*JobStep) RecoverDecision) {
	r.recoverDecider = fn
}

// Register adds a Workflow to the runner's registry. Calling Register after
// the runner is in use is safe.
//
// It PANICS on a workflow that fails ValidateWorkflow. Registration happens
// once, at api startup, from a call site with no error path (main.go registers
// two dozen workflows as bare statements), so the only fail-closed option is to
// refuse to come up. The alternative — accept the workflow and quietly ignore
// its Retries — leaves the author's stated intent and the runner's behaviour
// permanently disagreeing, in the one place where that disagreement is
// unrecoverable. A boot that stops with the offending workflow and step named
// is a five-minute fix; a saga that silently means something other than what it
// says is the failure mode this field exists to remove.
func (r *Runner) Register(w Workflow) {
	if err := ValidateWorkflow(w); err != nil {
		panic(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.workflows[w.Kind] = w
}

// ErrSecretInSpec is the refusal for a spec whose type can carry a
// secret.Value. A spec is persisted and rendered on the Tasks page, so a
// secret is held beside the job (SubmitPrepared), never in it (ADR-0009).
var ErrSecretInSpec = errors.New("jobs: a job spec cannot carry a secret.Value")

// Submit creates a new Job and kicks it off in a background goroutine. The
// returned Job is the initial persisted state; callers should not assume it
// reflects later step progress (use GetJob for that).
//
// spec is the typed spec struct, which the runner marshals, or nil for a
// specless kind. A pre-marshalled json.RawMessage, *json.RawMessage or []byte
// is refused with ErrRawSpec, and a spec whose type can carry a secret.Value
// with ErrSecretInSpec, both before anything is persisted (see encodeSpec).
//
// It is the system path: the job is the subsystem createdBy's. A job a
// person asked for goes through SubmitFor.
func (r *Runner) Submit(ctx context.Context, kind string, spec any, createdBy string) (*Job, error) {
	return r.submit(ctx, authz.SystemSubmitter(createdBy), kind, spec, "", nil)
}

// SubmitFor is SubmitPrepared for the submitter by, who the runner's
// Authorizer decides on before anything exists. prepare may be nil. It is
// the person path: an endpoint passes the request's submitter, never one it
// built (specargs_test.go pins this).
func (r *Runner) SubmitFor(ctx context.Context, by authz.Submitter, kind string, spec any, prepare func(jobID string) error) (*Job, error) {
	return r.submit(ctx, by, kind, spec, "", prepare)
}

// SubmitPrepared is Submit with a prepare callback that runs with the job's id
// after the id is minted and BEFORE the job is recorded or started. A non-nil
// error from prepare is returned as is and no job exists.
//
// It exists for input a job needs that must not be in its spec. A spec is
// persisted and rendered on the Tasks page, so anything secret has to be held
// somewhere else, keyed to the job — and it has to be there before the job's
// first step runs. Submit starts the job's goroutine before it returns, so a
// caller that stored the input after Submit would race its own job.
//
// If SubmitPrepared returns an error after prepare succeeded (the job could not
// be recorded), no job will ever run under that id and the workflow's
// OnTerminal hook will not fire for it: whatever prepare stored is the caller's
// to discard.
func (r *Runner) SubmitPrepared(ctx context.Context, kind string, spec any, createdBy string, prepare func(jobID string) error) (*Job, error) {
	return r.submit(ctx, authz.SystemSubmitter(createdBy), kind, spec, "", prepare)
}

// SubmitChild creates a new Job whose parent_id is set to parentID. The
// child runs in its own goroutine independently of the parent; the parent
// saga is expected to await terminal status via NATS or by polling the
// store. Used by orchestrating sagas like system.update.
func (r *Runner) SubmitChild(ctx context.Context, kind string, spec any, createdBy, parentID string) (*Job, error) {
	if parentID == "" {
		return nil, errors.New("SubmitChild requires a parentID; call Submit for a root job")
	}
	return r.submit(ctx, authz.SystemSubmitter(createdBy), kind, spec, parentID, nil)
}

// SubmitRawSpec is Submit for a spec that is raw JSON by nature: the body of
// POST /api/jobs and a scheduler entry's configured spec. An empty spec is
// stored as "{}"; anything else is stored as given.
//
// It is the only way a pre-marshalled spec reaches the ledger. Every other
// caller passes its typed spec to Submit, which refuses raw bytes with
// ErrRawSpec, so a secret cannot be marshalled past the secret.Value refusal.
// It submits as the system, so its only caller is Scheduler.fire, pinned by a
// type-checked test (specargs_test.go); a person's POST /api/jobs goes through
// Runner.SubmitOperatorSpec, which creates the row itself as that person.
func (r *Runner) SubmitRawSpec(ctx context.Context, kind string, spec json.RawMessage, createdBy string) (*Job, error) {
	if len(spec) == 0 {
		spec = json.RawMessage("{}")
	}
	return r.create(ctx, authz.SystemSubmitter(createdBy), kind, spec, "", nil)
}

// ErrSystemKind is SubmitOperatorSpec's refusal of a kind whose Workflow is
// System.
var ErrSystemKind = errors.New("jobs: this kind runs only when the system starts it")

// SubmitOperatorSpec is SubmitRawSpec for a job a person asked for: the
// body of POST /api/jobs, submitted by by. The runner owns the kinds, so it
// decides here whether by may start this one: a System kind is refused with
// ErrSystemKind before any job row exists, and every other kind is decided
// by the runner's Authorizer (SEC-AUTHZ). An empty spec is "{}". Its one
// caller is pinned to Server.handleCreateJob (specargs_test.go).
func (r *Runner) SubmitOperatorSpec(ctx context.Context, kind string, spec json.RawMessage, by authz.Submitter) (*Job, error) {
	if wf, ok := r.workflowFor(kind); ok && wf.System {
		// Refused before any job exists, so the refusal is recorded here
		// (F-322-06).
		r.recordRefused(ctx, by, kind, spec)
		return nil, fmt.Errorf("%w: job kind %q", ErrSystemKind, kind)
	}
	if len(spec) == 0 {
		spec = json.RawMessage("{}")
	}
	return r.create(ctx, by, kind, spec, "", nil)
}

func (r *Runner) submit(ctx context.Context, by authz.Submitter, kind string, spec any, parentID string, prepare func(jobID string) error) (*Job, error) {
	raw, err := encodeSpec(kind, spec)
	if err != nil {
		return nil, err
	}
	return r.create(ctx, by, kind, raw, parentID, prepare)
}

// authorize decides by's submission of kind with raw: the Authorizer when
// the runner has one, else the system alone.
func (r *Runner) authorize(ctx context.Context, by authz.Submitter, kind string, raw json.RawMessage) error {
	if r.az == nil {
		if by.IsSystem() {
			return nil
		}
		return fmt.Errorf("%w: job kind %q", ErrNotSystem, kind)
	}
	return r.az.Authorize(ctx, kind, raw, by)
}

// create authorizes, then records a job with its encoded spec and starts it:
// the path that submit, SubmitRawSpec and SubmitOperatorSpec share once the
// spec is bytes. A refusal returns before the id is minted, so no prepare
// call, row, step or event exists for it.
//
// On a recorded runner, a submitter other than the system has its refusal
// recorded, and its root Job's started record written once the id is minted
// and before prepare: a started record that fails refuses the submission
// (ERR-CLOSED). A prepare or row that fails after it is recorded as the Job's
// failed outcome, and the original error is returned (F-322-03).
func (r *Runner) create(ctx context.Context, by authz.Submitter, kind string, raw json.RawMessage, parentID string, prepare func(jobID string) error) (*Job, error) {
	if err := r.authorize(ctx, by, kind, raw); err != nil {
		r.recordRefused(ctx, by, kind, raw)
		return nil, err
	}
	r.mu.RLock()
	wf, ok := r.workflows[kind]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrUnknownKind, kind)
	}
	j := &Job{
		ID:        ulid.Make().String(),
		Kind:      kind,
		Spec:      raw,
		Status:    StatusQueued,
		CreatedBy: by.CreatedBy(),
		CreatedAt: time.Now().UTC(),
	}
	if parentID != "" {
		j.ParentID = &parentID
	}
	recorded := r.rec != nil && !by.IsSystem() && parentID == ""
	if recorded {
		if err := r.recordStarted(ctx, by, j); err != nil {
			return nil, fmt.Errorf("jobs: record the start of a %s job: %w: %w", auditAction(kind), audit.ErrUnavailable, err)
		}
	}
	if prepare != nil {
		if err := prepare(j.ID); err != nil {
			if recorded {
				r.recordOutcome(ctx, j.ID, j.CreatedBy, false)
			}
			return nil, err
		}
	}
	if err := r.store.CreateJob(ctx, j); err != nil {
		if recorded {
			r.recordOutcome(ctx, j.ID, j.CreatedBy, false)
		}
		return nil, fmt.Errorf("create job: %w", err)
	}
	r.emit(ctx, j.ID, proto.JobCreated, j)

	system := by.IsSystem()
	r.wg.Add(1)
	go func() {
		r.run(j, wf, system)
	}()
	return j, nil
}

// ErrRawSpec is the refusal for a pre-marshalled spec (json.RawMessage,
// *json.RawMessage or []byte, empty or not) passed to Submit, SubmitPrepared or
// SubmitChild. Bytes hide their type, so the secret.Value refusal cannot see
// into them; a typed caller passes its struct and the runner marshals it.
var ErrRawSpec = errors.New("jobs: a pre-marshalled spec is accepted only through SubmitRawSpec")

// encodeSpec turns a submitted spec into the bytes the ledger stores. It runs
// before the job id is minted and before prepare, so a refusal leaves nothing
// behind. In order:
//
//  1. nil is "{}". spec is persisted verbatim into a TEXT column and scanned
//     straight back into a json.RawMessage (store.go); an empty one
//     round-trips as RawMessage(""), which FAILS to marshal and takes the
//     whole /api/jobs response down with it. The genuinely specless kinds
//     (obs.enable / obs.disable) rely on this.
//  2. A json.RawMessage, *json.RawMessage or []byte is refused with
//     ErrRawSpec; raw JSON enters only through SubmitRawSpec.
//  3. A spec whose type can carry a secret.Value is refused.
//  4. Anything else is json.Marshal(spec).
func encodeSpec(kind string, spec any) (json.RawMessage, error) {
	switch spec.(type) {
	case nil:
		return json.RawMessage("{}"), nil
	case json.RawMessage, *json.RawMessage, []byte:
		return nil, fmt.Errorf("%w: job kind %q", ErrRawSpec, kind)
	}
	if secret.Contains(spec) {
		return nil, fmt.Errorf("%w: job kind %q", ErrSecretInSpec, kind)
	}
	b, err := json.Marshal(spec)
	if err != nil {
		return nil, fmt.Errorf("jobs: marshal %s spec: %w", kind, err)
	}
	return b, nil
}

// Wait blocks until all running jobs finish. Used by main during shutdown.
func (r *Runner) Wait() { r.wg.Wait() }

// Recover marks any in-flight (queued or running) jobs as failed. Called at
// api startup to keep the ledger honest after a crash or restart. v0 policy
// is conservative: we abort, we don't resume. Resume would require knowing
// whether each step's side effects had been applied, which we don't track
// yet (it's a v1 problem; see architecture doc §6.4).
func (r *Runner) Recover(ctx context.Context) error {
	inFlight, err := r.store.ListJobsByStatus(ctx, []Status{StatusQueued, StatusRunning})
	if err != nil {
		return err
	}
	const msg = "control plane restarted mid-job"
	for _, j := range inFlight {
		if r.recoverDecider != nil {
			steps, _ := r.store.ListSteps(ctx, j.ID)
			if r.recoverDecider(j, steps) == RecoverDefer {
				log.Printf("jobs: recover %s [%s]: deferred to a resume handler (left running)", j.ID, j.Kind)
				continue
			}
		}
		now := time.Now().UTC()
		if err := r.store.MarkJobFailed(ctx, j.ID, msg, now); err != nil {
			log.Printf("jobs: recover %s: %v", j.ID, err)
			continue
		}
		steps, _ := r.store.ListSteps(ctx, j.ID)
		for _, st := range steps {
			if st.Status == StepRunning {
				_ = r.store.MarkStepFailed(ctx, j.ID, st.Seq, msg, now)
			}
		}
		r.emit(ctx, j.ID, proto.JobFailed, map[string]any{
			"error":     msg,
			"recovered": true,
		})
		// An orphan is exactly the case the hook exists for: nothing else will
		// ever run for this job, so whatever state the workflow owns is stranded
		// unless it is finalized here.
		if wf, ok := r.workflowFor(j.Kind); ok {
			r.fireTerminal(ctx, wf, j.ID, false, msg)
		}
		r.recordOutcome(ctx, j.ID, j.CreatedBy, false)
		log.Printf("jobs: recovered (failed) %s [%s]", j.ID, j.Kind)
	}
	return nil
}

// FinishDeferred terminally completes a job that Recover left running
// (RecoverDefer) once a resume handler has driven it to an outcome. Marks the
// job succeeded/failed and emits the matching job event so the UI updates live,
// exactly as a normally-run job would. errMsg is ignored on success.
func (r *Runner) FinishDeferred(ctx context.Context, jobID string, success bool, errMsg string) {
	now := time.Now().UTC()
	// This is a terminal transition like any other, and the ADR's list of hook
	// sites predates it. A deferred job that a resume handler fails — a
	// self-update whose post-reboot verify did not pass — strands its workflow
	// state exactly as a step failure would, so it fires the hook too.
	var wf Workflow
	haveWF := false
	createdBy := ""
	if j, err := r.store.GetJob(ctx, jobID); err == nil && j != nil {
		wf, haveWF = r.workflowFor(j.Kind)
		createdBy = j.CreatedBy
	}
	if success {
		_ = r.store.MarkJobSucceeded(ctx, jobID, now)
		r.emit(ctx, jobID, proto.JobSucceeded, nil)
		if haveWF {
			r.fireTerminal(ctx, wf, jobID, true, "")
		}
		r.recordOutcome(ctx, jobID, createdBy, true)
		return
	}
	_ = r.store.MarkJobFailed(ctx, jobID, errMsg, now)
	r.emit(ctx, jobID, proto.JobFailed, map[string]string{"error": errMsg})
	if haveWF {
		r.fireTerminal(ctx, wf, jobID, false, errMsg)
	}
	r.recordOutcome(ctx, jobID, createdBy, false)
}

// run runs j's steps and ends it. system is whether the system submitted
// it, so its recorded job events carry actor system.
func (r *Runner) run(j *Job, wf Workflow, system bool) {
	defer r.wg.Done()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := r.store.MarkJobStarted(ctx, j.ID, now); err != nil {
		log.Printf("jobs: mark started %s: %v", j.ID, err)
	}
	r.emit(ctx, j.ID, proto.JobStarted, nil)

	prior := make(map[string]json.RawMessage, len(wf.Steps))
	event := func(t proto.JobEventType, data any) {
		id, raw := r.emitID(ctx, j.ID, t, data)
		if id > 0 {
			r.recordEvent(ctx, wf, j, system, id, t, raw)
		}
	}
	for seq, step := range wf.Steps {
		if err := r.runStep(ctx, j, seq, step, prior, event); err != nil {
			if errors.Is(err, ErrStopWorkflow) {
				// Guard step decided the rest is a no-op — succeed early.
				break
			}
			now := time.Now().UTC()
			_ = r.store.MarkJobFailed(ctx, j.ID, err.Error(), now)
			r.emit(ctx, j.ID, proto.JobFailed, map[string]string{"error": err.Error()})
			r.fireTerminal(ctx, wf, j.ID, false, err.Error())
			r.recordOutcome(ctx, j.ID, j.CreatedBy, false)
			return
		}
	}
	now = time.Now().UTC()
	_ = r.store.MarkJobSucceeded(ctx, j.ID, now)
	r.emit(ctx, j.ID, proto.JobSucceeded, nil)
	r.fireTerminal(ctx, wf, j.ID, true, "")
	r.recordOutcome(ctx, j.ID, j.CreatedBy, true)
}

// fireTerminal invokes a workflow's OnTerminal hook, if it has one.
//
// The panic guard is load-bearing rather than defensive habit: the hook is
// workflow-owned code touching a store the runner does not know about, and it
// runs on the runner's goroutine AFTER the job ledger has already been made
// consistent. A panic there must not unwind past this point and take the runner
// down or, worse, make a correctly-recorded job look like a crash.
func (r *Runner) fireTerminal(ctx context.Context, wf Workflow, jobID string, success bool, errMsg string) {
	if wf.OnTerminal == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			log.Printf("jobs: OnTerminal %s [%s] panicked: %v", jobID, wf.Kind, p)
		}
	}()
	wf.OnTerminal(ctx, jobID, success, errMsg)
}

// workflowFor looks up a registered workflow by kind. Returns false for a kind
// this process has no workflow for, which is normal after a downgrade: the
// ledger can hold jobs whose workflow no longer exists.
func (r *Runner) workflowFor(kind string) (Workflow, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	wf, ok := r.workflows[kind]
	return wf, ok
}

// assertNoPriorAttempt refuses an Irreversible step whose execution this job's
// ledger already records.
//
// The check reads the ledger rather than trusting the in-memory loop, because
// the loop is not the only thing that can reach a step: a job can be resumed
// after a Recover left it running (RecoverDefer), and a workflow's step list
// can differ between the process that started the job and the process that
// picks it up. Both are ways for run() to arrive at a step that already
// happened while believing it is running it for the first time.
//
// Matching is on seq OR name, not seq alone, and that asymmetry is on purpose:
// if a workflow's step list changed between the two processes, seq no longer
// identifies the same step, and the only safe reading of "there is a record
// named install" is that install ran. Over-refusing costs a failed job an
// operator can inspect; under-refusing costs a second `dd`.
//
// It does NOT touch the existing step row. That row is the record of what
// actually happened — succeeded, failed, or running when the process died — and
// overwriting it with this refusal would destroy the only evidence of the very
// thing being refused.
func (r *Runner) assertNoPriorAttempt(ctx context.Context, jobID string, seq int, step WorkflowStep) error {
	steps, err := r.store.ListSteps(ctx, jobID)
	if err != nil {
		// Fail closed. Not knowing whether the side effect already happened is
		// the same as knowing that it might have.
		return fmt.Errorf("%w: job %s step %d (%q): cannot read the step ledger: %v",
			ErrIrreversibleReplay, jobID, seq, step.Name, err)
	}
	for _, st := range steps {
		if st.Seq != seq && st.Name != step.Name {
			continue
		}
		return fmt.Errorf("%w: job %s step %d (%q) already has a recorded attempt (ledger seq %d %q, status %s, attempt %d); an irreversible step is never re-run",
			ErrIrreversibleReplay, jobID, seq, step.Name, st.Seq, st.Name, st.Status, st.Attempt)
	}
	return nil
}

func (r *Runner) runStep(ctx context.Context, j *Job, seq int, step WorkflowStep, prior map[string]json.RawMessage, event func(proto.JobEventType, any)) error {
	if step.Irreversible {
		// Before CreateStep, deliberately: creating the row is itself the
		// record of an attempt, and on a replay the row is already there.
		if err := r.assertNoPriorAttempt(ctx, j.ID, seq, step); err != nil {
			log.Printf("jobs: %v", err)
			// Event only — no store write. The refusal is why the JOB fails
			// (run() records that); the step row keeps the prior attempt's
			// verdict.
			r.emit(ctx, j.ID, proto.JobStepFailed, proto.StepEventData{
				Seq: seq, Name: step.Name, Error: err.Error(),
			})
			return err
		}
	}
	startedAt := time.Now().UTC()
	stepRow := &JobStep{
		JobID:     j.ID,
		Seq:       seq,
		Name:      step.Name,
		Status:    StepRunning,
		StartedAt: &startedAt,
	}
	if err := r.store.CreateStep(ctx, stepRow); err != nil {
		log.Printf("jobs: create step %s/%d: %v", j.ID, seq, err)
	}
	r.emit(ctx, j.ID, proto.JobStepStarted, proto.StepEventData{Seq: seq, Name: step.Name})

	var lastErr error
	maxAttempts := step.Retries + 1
	if step.Irreversible {
		// Never auto-retry, whatever Retries says. Register rejects the
		// combination outright, so in practice this only fires for a Workflow
		// that never went through Register (a hand-built one in a test, or a
		// future caller that bypasses the registry) — which is exactly the case
		// a validation-only guard would miss.
		maxAttempts = 1
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			r.emit(ctx, j.ID, proto.JobStepRetrying, proto.StepEventData{
				Seq: seq, Name: step.Name, Attempt: attempt, Error: lastErr.Error(),
			})
			delay := r.backoff(attempt)
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		stepCtx, cancel := context.WithTimeout(ctx, step.Timeout)
		stepCtx = ContextWithJobID(stepCtx, j.ID)
		sc := &StepCtx{
			Ctx:          stepCtx,
			JobID:        j.ID,
			Spec:         j.Spec,
			NATS:         r.nc,
			PriorResults: prior,
			CreatedBy:    j.CreatedBy,
			Log: func(level, message string) {
				r.emit(ctx, j.ID, proto.JobLog, proto.LogEventData{
					Level: level, Message: message,
				})
			},
			event: event,
		}
		result, err := step.Do(sc)
		cancel()
		if err == nil {
			_ = r.store.MarkStepSucceeded(ctx, j.ID, seq, attempt, result, time.Now().UTC())
			r.emit(ctx, j.ID, proto.JobStepSucceeded, proto.StepEventData{
				Seq: seq, Name: step.Name, Attempt: attempt, Result: result,
			})
			if prior != nil && result != nil {
				prior[step.Name] = result
			}
			return nil
		}
		// A stop-early signal marks the step succeeded (not failed) and
		// propagates up so run() can end the saga successfully. Never retried.
		if errors.Is(err, ErrStopWorkflow) {
			_ = r.store.MarkStepSucceeded(ctx, j.ID, seq, attempt, result, time.Now().UTC())
			r.emit(ctx, j.ID, proto.JobStepSucceeded, proto.StepEventData{
				Seq: seq, Name: step.Name, Attempt: attempt, Result: result,
			})
			return ErrStopWorkflow
		}
		lastErr = err
	}
	_ = r.store.MarkStepFailed(ctx, j.ID, seq, lastErr.Error(), time.Now().UTC())
	r.emit(ctx, j.ID, proto.JobStepFailed, proto.StepEventData{
		Seq: seq, Name: step.Name, Error: lastErr.Error(),
	})
	return lastErr
}

// emit persists a job event and publishes it on the live NATS subject.
// Best-effort: failures are logged but do not fail the saga.
func (r *Runner) emit(ctx context.Context, jobID string, t proto.JobEventType, data any) {
	r.emitID(ctx, jobID, t, data)
}

// emitID is emit, returning the persisted event's id (0 when it was not
// persisted) and the data as encoded.
func (r *Runner) emitID(ctx context.Context, jobID string, t proto.JobEventType, data any) (int64, json.RawMessage) {
	var raw json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err == nil {
			raw = b
		}
	}
	now := time.Now().UTC()
	id, err := r.store.AppendEventID(ctx, jobID, string(t), raw, now)
	if err != nil {
		log.Printf("jobs: append event %s/%s: %v", jobID, t, err)
	}
	ev := proto.JobEvent{Type: t, JobID: jobID, Ts: now, Data: raw}
	payload, err := json.Marshal(ev)
	if err != nil {
		return id, raw
	}
	if err := r.nc.Publish(proto.JobEventsSubject(jobID), payload); err != nil {
		log.Printf("jobs: publish event %s/%s: %v", jobID, t, err)
	}
	return id, raw
}
