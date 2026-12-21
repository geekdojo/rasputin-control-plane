package accounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// What a change to someone's held console roles leaves behind
// (geekdojo/geekdojo-brain#1195; identity-authz.md §3.5.2 and §3.5.6): one
// accounts.role_effective job event per account whose set of roles
// changed, which the runner writes to the audit record, and the open
// consoles of every affected account brought up to date in the Job's own
// console_sessions step.

// The causes an accounts.role_effective event names.
const (
	causeOwn             = "own"
	causeGroupMembership = "group_membership"
	causeGroupRole       = "group_role"
	causeGroupDeleted    = "group_deleted"
)

// roleEvents are the job event types the role-change workflows declare
// recorded (jobs.Workflow.RecordedEvents).
var roleEvents = []proto.JobEventType{audit.EventRoleEffective}

// sentenceConsoles is console_sessions' failure when some open consoles
// could be neither rewritten nor ended (ERR-MESSAGE).
const sentenceConsoles = "Rasputin couldn't update some people's open consoles. Try again."

// recordEffects appends one accounts.role_effective event for each effect
// whose held roles changed, with ids and role names only. Appending is
// best effort: the change is already applied, and the runner logs a
// failed append or record.
func recordEffects(sc *jobs.StepCtx, effs []authz.Effect, cause, groupID string) {
	for _, e := range effs {
		if slices.Equal(e.Before, e.After) {
			continue
		}
		sc.Event(audit.EventRoleEffective, audit.RoleEffective{Account: e.Sub, Before: nonNil(e.Before), After: nonNil(e.After),
			Cause: cause, GroupID: groupID})
	}
}

// affected is the effects' accounts, the ids the change step records for
// console_sessions.
func affected(effs []authz.Effect) []string {
	out := make([]string, 0, len(effs))
	for _, e := range effs {
		out = append(out, e.Sub)
	}
	return out
}

// consoleStep is kind's console_sessions step: every account its change
// step recorded has its open console sessions rewritten to the roles it
// holds now (auth.RefreshRoles), under the one accounts lock, or ended when that can't be done
// (ERR-CLOSED). An ending caused by a failure is one WARN naming no
// person; only sessions left neither rewritten nor ended fail the step.
func (c *Changes) consoleStep(kind string) jobs.WorkflowStep {
	return c.stepOf(kind, StepConsoleSessions, func(sc *jobs.StepCtx) (map[string]any, error) {
		var prior struct {
			Accounts []string `json:"accounts"`
		}
		if err := json.Unmarshal(sc.PriorResults[StepChange], &prior); err != nil {
			return nil, failStep(StepConsoleSessions, sentenceConsoles, fmt.Errorf("the change step's accounts: %w", err))
		}
		// Under the one accounts lock, as every definition step's identity
		// reads are: the roles read are the roles no change is half way
		// through.
		c.d.Lock.Lock()
		defer c.d.Lock.Unlock()
		outcomes := map[string]string{}
		refreshed, ended := 0, 0
		var failed error
		for _, sub := range prior.Accounts {
			rr, err := auth.RefreshRoles(sc.Ctx, c.d.Console, c.d.Users, sub)
			switch {
			case err != nil:
				failed = errors.Join(failed, err)
				outcomes[sub] = "failed"
				continue
			case !rr.Ended:
				refreshed++
				outcomes[sub] = outcomeRefreshed
				continue
			}
			ended++
			outcomes[sub] = outcomeEnded
			if rr.Err != nil {
				attrs := []any{"event", kind + ".refresh_failed", "step", StepConsoleSessions, "cause", rr.Cause}
				var ie *idclient.Error
				if errors.As(rr.Err, &ie) {
					attrs = append(attrs, "kind", fmt.Sprint(ie.Kind))
				}
				jobs.LogStep(c.log, sc, slog.LevelWarn, StepConsoleSessions+": refresh failed, sessions ended", attrs...)
			}
		}
		if failed != nil {
			return nil, failStep(StepConsoleSessions, sentenceConsoles, failed)
		}
		return map[string]any{"outcome": outcomeRefreshed, "refreshed": refreshed, "ended": ended, "accounts": outcomes}, nil
	})
}
