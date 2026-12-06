// Package refcheck is identity.reference_check (geekdojo/geekdojo-brain#1010,
// Identity 5.7): once per api process, on the first ready reading of the
// identity service, it checks that every account this cluster's records
// name is still held by sign-in.
//
// A restore puts back rasputin.db and the identity data from one backup, but
// an account removed while that backup was being taken can be gone from the
// one and still named by the other. The records checked are the
// designations (#990) and the move's rows (#1004); a move row whose new name
// is on the removed-name list was removed on purpose and is skipped. Each
// dangling reference is one ERROR, which names its kind and account id and
// never a sign-in name, and the job fails with a sentence naming them all,
// which the job-failed alert carries. A reference that could not be read is
// never counted present (ERR-CLOSED).
package refcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/move"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// Kind is the check's job kind: a System job (authz's kind table).
const Kind = "identity.reference_check"

// The reference kinds a dangling reference names.
const (
	refDesignation = "designation"
	refMove        = "move"
)

// Designations lists the designations (*accounts.Designations).
type Designations interface {
	List(ctx context.Context) ([]accounts.Designation, error)
}

// Moves lists the move's rows (*move.Store).
type Moves interface {
	Rows(ctx context.Context) ([]move.Row, error)
}

// Removed is the removed-name list (*removednames.Store).
type Removed interface {
	Removed(ctx context.Context, name, email string) (bool, error)
}

// Persons reads one account from sign-in (*accounts.Users); an account sign-in
// does not hold is an error matching idclient.ErrNotFound.
type Persons interface {
	Read(ctx context.Context, sub string) (accounts.Person, error)
}

// Deps are the check's collaborators. All are required.
type Deps struct {
	Designations Designations
	Moves        Moves
	Removed      Removed
	Persons      Persons
	Log          *slog.Logger
	// StepTimeout bounds the step; it marks work gone far outside normal
	// and decides nothing else.
	StepTimeout time.Duration
}

// Check runs identity.reference_check.
type Check struct {
	d   Deps
	log *slog.Logger
	// started is set when the step starts: the check is due once per api
	// process (Cond).
	started atomic.Bool
}

// New checks d and returns a Check. It does no I/O.
func New(d Deps) (*Check, error) {
	switch {
	case d.Designations == nil:
		return nil, errors.New("refcheck: Deps.Designations is nil")
	case d.Moves == nil:
		return nil, errors.New("refcheck: Deps.Moves is nil")
	case d.Removed == nil:
		return nil, errors.New("refcheck: Deps.Removed is nil")
	case d.Persons == nil:
		return nil, errors.New("refcheck: Deps.Persons is nil")
	case d.Log == nil:
		return nil, errors.New("refcheck: Deps.Log is nil")
	case d.StepTimeout <= 0:
		return nil, fmt.Errorf("refcheck: Deps.StepTimeout %v is not positive", d.StepTimeout)
	}
	return &Check{d: d, log: d.Log.With("component", "identity")}, nil
}

// Workflow is the check's one step, check_references. It is System: only
// its trigger submits it.
func (c *Check) Workflow() jobs.Workflow {
	return jobs.Workflow{Kind: Kind, System: true, Steps: []jobs.WorkflowStep{{
		Name: "check_references", Timeout: c.d.StepTimeout, Do: c.check,
	}}}
}

// Cond is the trigger's condition (converge.Cond): due until the step has
// started in this api process. The trigger reads it only on a ready
// service.
func (c *Check) Cond(context.Context) (bool, string, string, error) {
	return !c.started.Load(), "the sign-in references have not been checked since the api started", "", nil
}

// jobError is a sentence the job records and the job-failed alert carries
// (ERR-MESSAGE).
type jobError string

func (e jobError) Error() string { return string(e) }

// errUnchecked is the check that could not finish.
const errUnchecked jobError = "The sign-in references in this cluster's records could not be checked, so an account lost when sign-in's data was put back would not be noticed. The api log names the cause; the check runs again at the next api start."

// dangling is one reference sign-in no longer holds.
type dangling struct{ kind, accountID string }

// result is the job's result when nothing dangles.
type result struct {
	Designations int `json:"designations"`
	Moves        int `json:"moves"`
}

// check reads every designation and move row's account from sign-in.
func (c *Check) check(sc *jobs.StepCtx) (json.RawMessage, error) {
	c.started.Store(true)
	ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
	ds, err := c.d.Designations.List(ctx)
	if err != nil {
		return nil, c.unchecked(ctx, sc, "", "", fmt.Errorf("list the designations: %w", err))
	}
	rows, err := c.d.Moves.Rows(ctx)
	if err != nil {
		return nil, c.unchecked(ctx, sc, "", "", fmt.Errorf("list the move's records: %w", err))
	}
	var out []dangling
	for _, d := range ds {
		gone, err := c.gone(ctx, d.Sub)
		if err != nil {
			return nil, c.unchecked(ctx, sc, refDesignation, d.Sub, err)
		}
		if gone {
			out = append(out, dangling{kind: refDesignation, accountID: d.Sub})
		}
	}
	for _, r := range rows {
		gone, err := c.gone(ctx, r.AccountID)
		if err != nil {
			return nil, c.unchecked(ctx, sc, refMove, r.AccountID, err)
		}
		if !gone {
			continue
		}
		removed, err := c.d.Removed.Removed(ctx, r.NewName, "")
		if err != nil {
			return nil, c.unchecked(ctx, sc, refMove, r.AccountID, fmt.Errorf("read the removed-name list: %w", err))
		}
		if !removed {
			out = append(out, dangling{kind: refMove, accountID: r.AccountID})
		}
	}
	for _, x := range out {
		c.log.LogAttrs(ctx, slog.LevelError, "Sign-in no longer holds an account this cluster's records name.",
			slog.String("event", "identity.dangling_ref"), slog.String("kind", x.kind),
			slog.String("account_id", x.accountID), slog.String("job_id", sc.JobID))
	}
	if len(out) > 0 {
		return nil, danglingRefs(out)
	}
	c.log.LogAttrs(ctx, slog.LevelInfo, "The sign-in references in this cluster's records are all held.",
		slog.String("event", "identity.reference_check"), slog.String("outcome", "ok"),
		slog.Int("designations", len(ds)), slog.Int("moves", len(rows)), slog.String("job_id", sc.JobID))
	return json.Marshal(result{Designations: len(ds), Moves: len(rows)})
}

// gone reports whether sign-in no longer holds sub. Any other read error is
// returned.
func (c *Check) gone(ctx context.Context, sub string) (bool, error) {
	_, err := c.d.Persons.Read(ctx, sub)
	switch {
	case errors.Is(err, idclient.ErrNotFound):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("read the account: %w", err)
	}
	return false, nil
}

// unchecked logs a check that could not finish at ERROR, with its cause, and
// returns the job's sentence.
func (c *Check) unchecked(ctx context.Context, sc *jobs.StepCtx, kind, accountID string, err error) error {
	c.log.LogAttrs(ctx, slog.LevelError, "The sign-in references could not be checked.",
		slog.String("event", "identity.reference_check"), slog.String("outcome", "unchecked"),
		slog.String("kind", kind), slog.String("account_id", accountID), slog.String("err", err.Error()),
		slog.String("job_id", sc.JobID))
	return errUnchecked
}

// danglingRefs is the failed check's sentence, naming every reference.
func danglingRefs(out []dangling) error {
	names := make([]string, 0, len(out))
	for _, x := range out {
		names = append(names, x.kind+" "+x.accountID)
	}
	return jobError(fmt.Sprintf("Sign-in no longer holds %d account(s) that this cluster's records still name: %s. "+
		"They were removed while a backup was being taken, so the records were left behind.", len(out), strings.Join(names, ", ")))
}
