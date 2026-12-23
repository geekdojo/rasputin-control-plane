package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// SignInKind is the sign-in's converge job: a system job its trigger submits
// on facts (geekdojo/geekdojo-brain#1035). It writes the client secret
// Headscale reads and, when Headscale started before the identity service
// and so built no sign-in provider, restarts it once.
const SignInKind = "mesh.signin_converge"

// SignInPausedAlertID is the warning raised while sign-in is set up but
// Headscale is running without its provider.
const SignInPausedAlertID = "mesh-signin-paused"

// SignInPausedSentence is that warning's title.
const SignInPausedSentence = "Adding devices by signing in is paused until the private network's coordinator restarts."

// The secret source's errors, by class. A source wraps one of them, so the
// ERROR record can name the class without the error's text.
var (
	// ErrSignInClientMissing is the realm holding no sign-in client.
	ErrSignInClientMissing = errors.New("the identity service holds no sign-in client for the private network")
	// ErrSignInSecretEmpty is the identity service answering an empty secret.
	ErrSignInSecretEmpty = errors.New("the identity service answered an empty client secret")
)

// SecretWriteError is SetSignInSecret failing to write the secret's file.
type SecretWriteError struct {
	Path string
	Err  error
}

func (e *SecretWriteError) Error() string {
	return fmt.Sprintf("mesh supervisor: write %s: %v", e.Path, e.Err)
}

func (e *SecretWriteError) Unwrap() error { return e.Err }

// signInCoordinator is the coordinator as the watch reads and drives it
// (*DockerSupervisor).
type signInCoordinator interface {
	ContainerStarted(ctx context.Context) (running bool, startedAt string, err error)
	SignInRendered() (bool, error)
	SignInProbe(ctx context.Context) (healthy bool, p Provider, err error)
	SignInFact(ctx context.Context) (SignInFact, error)
	SetSignInSecret(ctx context.Context, v secret.Value) (written, restarted bool, err error)
	RestartForSignIn(ctx context.Context) error
}

// signInSecrets is where the client secret comes from: the identity service's
// Admin API, through the composition root.
type signInSecrets interface {
	MeshClientSecret(ctx context.Context) (secret.Value, error)
}

// SignInWatchDeps are a SignInWatch's collaborators, all required.
type SignInWatchDeps struct {
	Coordinator signInCoordinator
	Secrets     signInSecrets
	Now         func() time.Time
	Log         *slog.Logger
}

// SignInWatch keeps the coordinator's sign-in reading, arms its converge job
// on facts, runs it, and raises the paused warning. Headscale builds its
// provider once per process, so the probes run once per container start: a
// settled reading (healthy, and the provider built or not) is kept for its
// StartedAt, and only docker inspect runs on later checks.
type SignInWatch struct {
	d   SignInWatchDeps
	log *slog.Logger

	mu sync.Mutex
	// fact is the last reading, valid while have; err is the last check's
	// error, which makes the reading unknown.
	fact    SignInFact
	have    bool
	settled bool
	err     error
	// own is the StartedAt of the last start this watch caused, and key the
	// last re-arm key Cond gave.
	own, key string
	// paused and since are the warning's state.
	paused bool
	since  time.Time
}

// NewSignInWatch checks d and returns a watch. It does no I/O.
func NewSignInWatch(d SignInWatchDeps) (*SignInWatch, error) {
	switch {
	case d.Coordinator == nil:
		return nil, errors.New("mesh: sign-in watch: Coordinator is nil")
	case d.Secrets == nil:
		return nil, errors.New("mesh: sign-in watch: Secrets is nil")
	case d.Now == nil:
		return nil, errors.New("mesh: sign-in watch: Now is nil")
	case d.Log == nil:
		return nil, errors.New("mesh: sign-in watch: Log is nil")
	}
	return &SignInWatch{d: d, log: d.Log.With("component", "mesh")}, nil
}

// Observe takes one reading. docker inspect runs every time; /health and
// /oidc/callback run only while the reading for the current StartedAt is not
// settled. An unknown reading is not kept, so the next check asks again.
func (w *SignInWatch) Observe(ctx context.Context) {
	running, startedAt, err := w.d.Coordinator.ContainerStarted(ctx)
	if err != nil {
		w.unknown(err)
		return
	}
	rendered, err := w.d.Coordinator.SignInRendered()
	if err != nil {
		w.unknown(err)
		return
	}
	w.mu.Lock()
	if running && w.have && w.settled && w.err == nil && w.fact.Running && w.fact.StartedAt == startedAt {
		w.fact.Rendered = rendered
		w.alertLocked()
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	f := SignInFact{Running: running, StartedAt: startedAt, Rendered: rendered}
	if running {
		if f.Healthy, f.Provider, err = w.d.Coordinator.SignInProbe(ctx); err != nil {
			w.unknown(err)
			return
		}
	}
	w.set(f)
}

// unknown records a check that could not be read.
func (w *SignInWatch) unknown(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.err = err
	w.settled = false
}

// set keeps f as the reading and moves the warning.
func (w *SignInWatch) set(f SignInFact) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fact, w.have, w.err = f, true, nil
	w.settled = f.Running && f.Healthy && f.Provider != ProviderUnknown
	w.alertLocked()
}

// alertLocked raises the warning on a running, rendered, healthy reading
// whose provider is not built, and clears it on a built provider, on no
// secret file and on a stopped container. Any other reading leaves it. The
// caller holds mu.
func (w *SignInWatch) alertLocked() {
	f := w.fact
	switch {
	case f.Running && f.Rendered && f.Healthy && f.Provider == ProviderNotBuilt:
		if !w.paused {
			w.paused, w.since = true, w.d.Now()
		}
	case f.Provider == ProviderBuilt || !f.Rendered || !f.Running:
		w.paused = false
	}
}

// Cond is the trigger's condition (converge.Cond's shape): due while the
// reading is running and healthy, re-armed by each container start this watch
// did not cause. An unknown reading is the error.
func (w *SignInWatch) Cond(context.Context) (bool, string, string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return false, "", "", w.err
	}
	if !w.have || !w.fact.Running || !w.fact.Healthy {
		return false, "", "", nil
	}
	if w.fact.StartedAt != w.own {
		w.key = w.fact.StartedAt
	}
	return true, "the private network's coordinator is running and its sign-in is to be checked", w.key, nil
}

// Alerts is the paused warning, read from the kept reading.
func (w *SignInWatch) Alerts(context.Context, time.Time) []proto.Alert {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.paused {
		return nil
	}
	return []proto.Alert{{
		ID:       SignInPausedAlertID,
		Severity: proto.AlertWarn,
		Source:   proto.AlertSourceNode,
		Title:    SignInPausedSentence,
		Detail:   "The private network's coordinator started before the identity service, so it cannot sign anyone in yet. The newest " + SignInKind + " task says what was done about it.",
		Since:    w.since,
	}}
}

// signInOutput is the job's output.
type signInOutput struct {
	Secret    string `json:"secret"`
	Restarted bool   `json:"restarted"`
	Live      bool   `json:"live"`
	StartedAt string `json:"started_at"`
}

// Workflow is SignInKind's one step, bounded by stepTimeout.
func (w *SignInWatch) Workflow(stepTimeout time.Duration) jobs.Workflow {
	return jobs.Workflow{Kind: SignInKind, System: true, Steps: []jobs.WorkflowStep{
		{Name: "converge", Timeout: stepTimeout, Do: w.converge},
	}}
}

// converge writes the secret, restarts the coordinator once when it runs
// with the secret and without its provider, and reports what it found.
func (w *SignInWatch) converge(sc *jobs.StepCtx) (json.RawMessage, error) {
	ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
	v, err := w.d.Secrets.MeshClientSecret(ctx)
	if err != nil {
		w.log.LogAttrs(ctx, slog.LevelError, "The private network's sign-in secret could not be read from the identity service.",
			slog.String("event", "mesh.signin_secret_unavailable"), slog.String("job_id", sc.JobID),
			slog.String("class", secretErrClass(err)))
		return nil, fmt.Errorf("mesh: the sign-in client secret: %w", err)
	}
	defer v.Destroy()
	written, restarted, err := w.d.Coordinator.SetSignInSecret(ctx, v)
	if err != nil {
		var we *SecretWriteError
		if errors.As(err, &we) {
			w.log.LogAttrs(ctx, slog.LevelError, "The private network's sign-in secret could not be written.",
				slog.String("event", "mesh.signin_secret_write"), slog.String("job_id", sc.JobID),
				slog.String("path", we.Path), slog.String("err", we.Err.Error()))
		}
		return nil, err
	}
	f, err := w.d.Coordinator.SignInFact(ctx)
	if err != nil {
		return nil, err
	}
	if f.Running && f.Rendered && f.Healthy && f.Provider == ProviderNotBuilt && !restarted {
		if err := w.d.Coordinator.RestartForSignIn(ctx); err != nil {
			return nil, err
		}
		restarted = true
		if f, err = w.d.Coordinator.SignInFact(ctx); err != nil {
			return nil, err
		}
	}
	w.mu.Lock()
	if restarted {
		w.own = f.StartedAt
	}
	w.mu.Unlock()
	w.set(f)
	live := f.Provider == ProviderBuilt
	if restarted && !live {
		w.log.LogAttrs(ctx, slog.LevelError, "The private network's coordinator still cannot sign anyone in after its restart.",
			slog.String("event", "mesh.signin_still_paused"), slog.String("job_id", sc.JobID),
			slog.String("started_at", f.StartedAt), slog.String("provider", f.Provider.String()))
	}
	out := signInOutput{Secret: "unchanged", Restarted: restarted, Live: live, StartedAt: f.StartedAt}
	if written {
		out.Secret = "written"
	}
	return json.Marshal(out)
}

// secretErrClass is the class of a secret source's error.
func secretErrClass(err error) string {
	switch {
	case errors.Is(err, ErrSignInClientMissing):
		return "client_missing"
	case errors.Is(err, ErrSignInSecretEmpty):
		return "empty"
	default:
		return "admin_call"
	}
}
