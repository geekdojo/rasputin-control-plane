// Package aliastune sets case_sensitive_alias=true on the secret store's
// auth/cert mount (geekdojo/geekdojo-brain#1173), the hardening OpenBao
// advises with GHSA-fgmw-h9wp-wc7g.
//
// The api does it as the store identity rasputin-app-cert-tune, which the
// store provisioner adds and whose policy can set only that one flag to true
// on that one mount. It runs as a one-step job, submitted once per api
// process by Gate as soon as two facts hold: the store is ready, and the
// tune leaf is usable. The job reads the setting first, so a store that is
// already tuned gets no write. Every failure fails the job with a sentence
// for its step, which the job-failed alert carries, and writes one ERROR
// record; nothing is retried before the next api start.
package aliastune

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Kind is the tune's job kind.
const Kind = "secretstore.cert_alias_tune"

// Role is the store cert role the job signs in through. It admits only the
// api's tune leaf, whose CommonName is the same name.
const Role = "rasputin-app-cert-tune"

// stepTimeout bounds the one step's I/O: a login, a read and at most one
// write, each under the client's own per-call bound. It decides nothing else.
const stepTimeout = 2 * time.Minute

// CertLogin is the store's cert login as the job uses it
// (secretstore.Client.CertLogin, over the tune leaf's own client).
type CertLogin interface {
	CertLogin(ctx context.Context, role string) (secret.Value, error)
}

// CertTuner reads and sets the auth/cert mount's case_sensitive_alias
// (secretstore.Client, over the same client).
type CertTuner interface {
	CertAliasCaseSensitive(ctx context.Context, token secret.Value) (bool, error)
	SetCertAliasCaseSensitive(ctx context.Context, token secret.Value) error
}

// Deps is everything the job needs. Workflow refuses a nil one.
type Deps struct {
	Login CertLogin
	Tuner CertTuner
	Log   *slog.Logger
}

// result is the job's result.
type result struct {
	Changed bool `json:"changed"`
}

// jobError is an error whose text is a sentence the job records and the
// job-failed alert carries (ERR-MESSAGE).
type jobError string

func (e jobError) Error() string { return string(e) }

// The sentences, one per failure (F-1173-04). None names a token or the
// store's own text.
const (
	errLoginRefused jobError = "The api could not sign in to the secret store as " + Role +
		", so certificate sign-in still matches names regardless of case. Check the secret store's provisioning job, which adds that role; this is tried again at the next api start."
	errLoginUnreachable jobError = "The secret store could not be reached when the api tried to sign in as " + Role +
		", so certificate sign-in still matches names regardless of case. It is tried again at the next api start."
	errRead  jobError = "The secret store did not say whether certificate sign-in matches names by exact case, so it was left unchanged. It is tried again at the next api start."
	errWrite jobError = "The secret store refused to make certificate sign-in match names by exact case; the " + Role +
		" policy on this store may not be this release's. It is tried again at the next api start."
)

// Workflow returns the secretstore.cert_alias_tune workflow: one step, tune.
func Workflow(d Deps) (jobs.Workflow, error) {
	switch {
	case d.Login == nil:
		return jobs.Workflow{}, errors.New("aliastune: Workflow: Deps.Login is nil")
	case d.Tuner == nil:
		return jobs.Workflow{}, errors.New("aliastune: Workflow: Deps.Tuner is nil")
	case d.Log == nil:
		return jobs.Workflow{}, errors.New("aliastune: Workflow: Deps.Log is nil")
	}
	t := &tune{d: d}
	return jobs.Workflow{
		Kind:   Kind,
		System: true,
		Steps:  []jobs.WorkflowStep{{Name: "tune", Timeout: stepTimeout, Do: t.run}},
	}, nil
}

type tune struct{ d Deps }

// run signs in, reads the setting, and writes it only when it is not true.
// An unread setting is never taken as tuned (ERR-CLOSED).
func (t *tune) run(sc *jobs.StepCtx) (json.RawMessage, error) {
	ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
	tok, err := t.d.Login.CertLogin(ctx, Role)
	if err != nil {
		t.failed(ctx, sc, "login", err)
		if unreachable(err) {
			return nil, errLoginUnreachable
		}
		return nil, errLoginRefused
	}
	defer tok.Destroy()
	on, err := t.d.Tuner.CertAliasCaseSensitive(ctx, tok)
	if err != nil {
		t.failed(ctx, sc, "read", err)
		return nil, errRead
	}
	outcome := "already"
	if !on {
		if err := t.d.Tuner.SetCertAliasCaseSensitive(ctx, tok); err != nil {
			t.failed(ctx, sc, "write", err)
			return nil, errWrite
		}
		outcome = "set"
	}
	t.d.Log.LogAttrs(ctx, slog.LevelInfo, "secret store cert sign-in matches names by exact case",
		slog.String("component", "secretstore"), slog.String("event", "secretstore.cert_alias_tuned"),
		slog.String("outcome", outcome), slog.String("job_id", sc.JobID))
	sc.Log("info", fmt.Sprintf("case_sensitive_alias on auth/cert: %s", outcome))
	return json.Marshal(result{Changed: !on})
}

// unreachable reports whether a sign-in failed because the store could not
// answer it, rather than because it refused it.
func unreachable(err error) bool {
	return errors.Is(err, secretstore.ErrUnreachable) || errors.Is(err, secretstore.ErrSealed) ||
		errors.Is(err, secretstore.ErrUninitialised)
}

// failed writes the step's one ERROR record, with the store error's fields
// when it is one, and a job log line.
func (t *tune) failed(ctx context.Context, sc *jobs.StepCtx, step string, err error) {
	attrs := []slog.Attr{
		slog.String("component", "secretstore"), slog.String("event", "secretstore.cert_alias_tune_failed"),
		slog.String("step", step), slog.String("job_id", sc.JobID),
	}
	var se *secretstore.Error
	if errors.As(err, &se) {
		attrs = append(attrs, se.LogAttrs()...)
	} else {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	t.d.Log.LogAttrs(ctx, slog.LevelError, "secret store cert sign-in tune failed", attrs...)
	sc.Log("error", "the cert sign-in tune failed at "+step+"; the api log names the cause")
}
