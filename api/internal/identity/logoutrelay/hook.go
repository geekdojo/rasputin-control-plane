package logoutrelay

import (
	"context"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The apps hook's outcomes.
const (
	// OutcomeRelayed is a revocation whose session ends caused relays: one
	// target per relay, with its result.
	OutcomeRelayed = "relayed"
	// OutcomeNoneTold is a revocation that caused no relay.
	OutcomeNoneTold = "none_told"
	// OutcomeNotRecorded is a revocation with no entry of its own: a later
	// revocation of the same person took it over.
	OutcomeNotRecorded = "not_recorded"
)

// AppsHook is the revoker's apps step (accounts.Hook, Identity 7.5): which
// apps the revocation's session ends told, each with its result.
type AppsHook struct{ Reg *Register }

// Revoke takes the running job's entry for sub and waits on each relay's
// terminal fact. A context that ends first is an error, which the revoke
// step turns into its own sentence.
func (h AppsHook) Revoke(ctx context.Context, sub string, _ accounts.RevokeKind) (accounts.Outcome, error) {
	e, ok := h.Reg.take(sub, jobs.JobIDFromContext(ctx))
	if !ok {
		return accounts.Outcome{Outcome: OutcomeNotRecorded}, nil
	}
	if len(e.relays) == 0 {
		return accounts.Outcome{Outcome: OutcomeNoneTold}, nil
	}
	targets := make([]accounts.TargetResult, 0, len(e.relays))
	for _, r := range e.relays {
		select {
		case <-r.done:
		case <-ctx.Done():
			return accounts.Outcome{}, fmt.Errorf("logoutrelay: waiting for the apps' sign-outs: %w", ctx.Err())
		}
		targets = append(targets, accounts.TargetResult{Target: r.target, Result: r.result})
	}
	return accounts.Outcome{Outcome: OutcomeRelayed, Targets: targets}, nil
}
