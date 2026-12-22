package radius

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

// The job kinds. Every one is already in the kind table
// (authz/kinds.go): administrator-only, and radius.converge system-only.
const (
	KindEnable          = "radius.enable"
	KindDisable         = "radius.disable"
	KindSetPasswordWiFi = "radius.set_password_wifi"
	KindSetWiFiNames    = "radius.set_wifi_names"
	KindConverge        = "radius.converge"
)

// convergeStepTimeout bounds one converge, a pull of the image included.
// It marks a converge that ran far outside normal bounds as failed; nothing
// waits on it.
const convergeStepTimeout = 10 * time.Minute

// jobStepTimeout bounds every other job's one step.
const jobStepTimeout = time.Minute

// childCreator is the system name the converge children are created by.
const childCreator = "radius"

// maxWiFiNameBytes is an SSID's limit (IEEE 802.11).
const maxWiFiNameBytes = 32

// Refusal is a job refusal a person reads on the job: its Error is a whole
// sentence (ERR-MESSAGE), unlike this package's internal errors. A failure
// carries its internal cause for errors.Is and the log, never in Error.
type Refusal struct {
	Sentence string
	err      error
}

func (e *Refusal) Error() string { return e.Sentence }
func (e *Refusal) Unwrap() error { return e.err }

// The failure sentences a person reads on a failed RADIUS job
// (ERR-MESSAGE), as identity.move's are (api/internal/identity/move).
const (
	sentenceEnableCA   = "RADIUS couldn't be enabled because its certificate authority couldn't be set up."
	sentenceEnableLeaf = "RADIUS couldn't be enabled because its server certificate couldn't be issued. Check that the control plane's clock is right, then enable RADIUS again."
	sentenceEnableSave = "RADIUS couldn't be enabled because the setting couldn't be saved. Try again."
	sentenceApply      = "The RADIUS setting was saved, but RADIUS couldn't start applying it. Make the change again to retry."
	sentenceDisable    = "RADIUS couldn't be fully disabled. Try disabling RADIUS again."
	sentencePWSave     = "RADIUS couldn't save the password Wi-Fi setting. Try again."
	sentenceNamesSave  = "RADIUS couldn't save the Wi-Fi names. Try again."
	sentenceConverge   = "RADIUS couldn't apply its current settings. To try again, enable or disable RADIUS again."
)

// The causes a radius.job.failed record carries: a fixed code for what
// failed (LOG-STRUCT).
const (
	causeCA       = "ca"
	causeLeaf     = "leaf"
	causeStore    = "store"
	causeSubmit   = "submit"
	causeDisable  = "disable"
	causeConverge = "converge"
)

// ErrWiFiName is radius.set_wifi_names' refusal.
var ErrWiFiName error = &Refusal{Sentence: "Each Wi-Fi name must be 1 to 32 bytes."}

// ErrSpec is the refusal of a spec that is not the kind's exact shape.
var ErrSpec error = &Refusal{Sentence: "This job's settings are not valid."}

// ChildSubmitter starts a child job; production passes the job runner.
type ChildSubmitter interface {
	SubmitChild(ctx context.Context, kind string, spec any, createdBy, parentID string) (*jobs.Job, error)
}

// jobStore is the slice of Store the jobs use.
type jobStore interface {
	SetEnabled(ctx context.Context, on bool) error
	SetPasswordWiFi(ctx context.Context, on bool) error
	SetWiFiNames(ctx context.Context, names []string) error
}

// convergeDisabler is the slice of Converger the jobs use.
type convergeDisabler interface {
	Converge(ctx context.Context) error
	Disable(ctx context.Context) error
}

// JobDeps are the jobs' collaborators, from the composition root.
type JobDeps struct {
	Store     jobStore
	Converger convergeDisabler
	// TrustDir holds the network-access CA.
	TrustDir string
	// CADeps date, randomise and log the CA and the leaf.
	CADeps         tlsca.Deps
	ControlplaneCA *tlsca.CA
	LeafDir        string
	ClusterID      string
	Jobs           ChildSubmitter
}

// Jobs builds the five RADIUS workflows.
type Jobs struct{ d JobDeps }

// NewJobs returns the workflows' builder.
func NewJobs(d JobDeps) (*Jobs, error) {
	if d.Store == nil || d.Converger == nil || d.TrustDir == "" || d.CADeps.Log == nil || d.ControlplaneCA == nil ||
		d.LeafDir == "" || d.Jobs == nil {
		return nil, errors.New("radius: NewJobs: a collaborator is missing")
	}
	return &Jobs{d: d}, nil
}

// Workflows are the five workflows. None carries a confirmation or a token.
// Each Kind is a constant in its literal, so the kind-table scan
// (jobs/kinds_complete_test.go) resolves it.
func (j *Jobs) Workflows() []jobs.Workflow {
	step := func(timeout time.Duration, do jobs.DoFn) []jobs.WorkflowStep {
		return []jobs.WorkflowStep{{Name: "apply", Timeout: timeout, Do: do}}
	}
	return []jobs.Workflow{
		{Kind: KindEnable, Steps: step(jobStepTimeout, j.enable)},
		{Kind: KindDisable, Steps: step(convergeStepTimeout, j.disable)},
		{Kind: KindSetPasswordWiFi, Steps: step(jobStepTimeout, j.setPasswordWiFi)},
		{Kind: KindSetWiFiNames, Steps: step(jobStepTimeout, j.setWiFiNames)},
		{Kind: KindConverge, System: true, Steps: step(convergeStepTimeout, j.converge)},
	}
}

// EmptySpec is radius.enable's and radius.disable's spec: {} and nothing
// else.
type EmptySpec struct{}

// PasswordWiFiSpec is radius.set_password_wifi's: on is required, so {}
// cannot turn password Wi-Fi off (F-1042-24).
type PasswordWiFiSpec struct {
	On *bool `json:"on"`
}

// WiFiNamesSpec is radius.set_wifi_names'.
type WiFiNamesSpec struct {
	Names *[]string `json:"names"`
}

// decodeSpec decodes raw into v strictly: no unknown field, nothing after
// the object, and an empty spec is {}. As accounts' requests do
// (api/internal/accounts/requests.go).
func decodeSpec(raw json.RawMessage, v any) error {
	if t := bytes.TrimSpace(raw); len(t) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		return ErrSpec
	}
	return nil
}

// fail writes the failure's one ERROR record, with the job, the kind, the
// cause code and the internal error, and returns the sentence the runner
// records as the job's error.
func (j *Jobs) fail(sc *jobs.StepCtx, kind, cause, sentence string, err error, attrs ...any) error {
	return jobFailed(j.d.CADeps.Log, sc, kind, cause, sentence, err, attrs...)
}

// jobFailed writes a radius job's one ERROR radius.job.failed record, with
// its internal error, and returns its sentence as the job's error.
func jobFailed(log *slog.Logger, sc *jobs.StepCtx, kind, cause, sentence string, err error, attrs ...any) error {
	args := append([]any{"event", "radius.job.failed", "kind", kind, "cause", cause, "err", err.Error()}, attrs...)
	jobs.LogStep(log, sc, slog.LevelError, kind+": failed", args...)
	return &Refusal{Sentence: sentence, err: err}
}

func (j *Jobs) submitConverge(sc *jobs.StepCtx, kind string) error {
	return submitConvergeChild(j.d.CADeps.Log, j.d.Jobs, sc, kind)
}

// submitConvergeChild submits the converge as sc's child; a submission that
// fails is the job's one ERROR record and sentenceApply.
func submitConvergeChild(log *slog.Logger, js ChildSubmitter, sc *jobs.StepCtx, kind string) error {
	if _, err := js.SubmitChild(sc.Ctx, KindConverge, nil, childCreator, sc.JobID); err != nil {
		return jobFailed(log, sc, kind, causeSubmit, sentenceApply, fmt.Errorf("radius: submit the converge: %w", err))
	}
	return nil
}

// enable mints the network-access CA (or keeps the one there), mints the
// server leaf (or keeps it), and only then sets enabled and converges.
func (j *Jobs) enable(sc *jobs.StepCtx) (json.RawMessage, error) {
	if err := decodeSpec(sc.Spec, &EmptySpec{}); err != nil {
		return nil, err
	}
	log := j.d.CADeps.Log
	ca, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), j.d.TrustDir, j.d.ClusterID, j.d.CADeps)
	if err != nil {
		return nil, j.fail(sc, KindEnable, causeCA, sentenceEnableCA, fmt.Errorf("radius: the network-access CA: %w", err),
			"ca", tlsca.NetworkAccessConfig().Name)
	}
	cp := j.d.ControlplaneCA
	if _, err := cp.MintLeafToDisk(j.d.LeafDir, cp.Fit(ServerLeafSpec(j.d.ClusterID))); err != nil {
		return nil, j.fail(sc, KindEnable, causeLeaf, sentenceEnableLeaf, fmt.Errorf("radius: the server leaf: %w", err),
			"leaf", LeafConsumerName)
	}
	if err := j.d.Store.SetEnabled(sc.Ctx, true); err != nil {
		return nil, j.fail(sc, KindEnable, causeStore, sentenceEnableSave, err)
	}
	log.InfoContext(sc.Ctx, "radius enabled", "ca_sha256", fingerprint(ca.Cert.Raw))
	return nil, j.submitConverge(sc, KindEnable)
}

func (j *Jobs) disable(sc *jobs.StepCtx) (json.RawMessage, error) {
	if err := decodeSpec(sc.Spec, &EmptySpec{}); err != nil {
		return nil, err
	}
	if err := j.d.Converger.Disable(sc.Ctx); err != nil {
		return nil, j.fail(sc, KindDisable, causeDisable, sentenceDisable, err)
	}
	return nil, nil
}

func (j *Jobs) setPasswordWiFi(sc *jobs.StepCtx) (json.RawMessage, error) {
	var spec PasswordWiFiSpec
	if err := decodeSpec(sc.Spec, &spec); err != nil {
		return nil, err
	}
	if spec.On == nil {
		return nil, ErrSpec
	}
	if err := j.d.Store.SetPasswordWiFi(sc.Ctx, *spec.On); err != nil {
		return nil, j.fail(sc, KindSetPasswordWiFi, causeStore, sentencePWSave, err)
	}
	return nil, j.submitConverge(sc, KindSetPasswordWiFi)
}

// setWiFiNames stores the names; the server never reads them, so it submits
// no converge.
func (j *Jobs) setWiFiNames(sc *jobs.StepCtx) (json.RawMessage, error) {
	var spec WiFiNamesSpec
	if err := decodeSpec(sc.Spec, &spec); err != nil {
		return nil, err
	}
	if spec.Names == nil {
		return nil, ErrSpec
	}
	for _, n := range *spec.Names {
		if len(n) < 1 || len(n) > maxWiFiNameBytes {
			return nil, ErrWiFiName
		}
	}
	if err := j.d.Store.SetWiFiNames(sc.Ctx, *spec.Names); err != nil {
		return nil, j.fail(sc, KindSetWiFiNames, causeStore, sentenceNamesSave, err)
	}
	return nil, nil
}

func (j *Jobs) converge(sc *jobs.StepCtx) (json.RawMessage, error) {
	if err := j.d.Converger.Converge(sc.Ctx); err != nil {
		return nil, j.fail(sc, KindConverge, causeConverge, sentenceConverge, err)
	}
	return nil, nil
}

// SubmitConverge starts a system converge, for the composition root's
// facts (api start, a LAN change, a renewed leaf).
func SubmitConverge(ctx context.Context, submit func(ctx context.Context, kind string, spec any, createdBy string) (*jobs.Job, error)) error {
	if _, err := submit(ctx, KindConverge, nil, childCreator); err != nil {
		return fmt.Errorf("radius: submit a converge: %w", err)
	}
	return nil
}
