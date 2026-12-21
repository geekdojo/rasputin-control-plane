package accounts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The group kinds (identity-authz.md §3.4): flat realm groups an
// administrator defines, and each person's membership of them.

// groupName is a group's name: 1 to 40 letters, digits, spaces, dots,
// dashes or underscores.
var groupName = regexp.MustCompile(`^[A-Za-z0-9 _.-]{1,40}$`)

const (
	sentenceGroupName = "A group name is 1 to 40 letters, digits, spaces, dots, dashes or underscores."
	sentenceNoGroup   = "This request doesn't say which group it acts on, so nothing was changed."
	// sentenceGroupRoleRecord is a group role change the identity service
	// kept and the api couldn't record: the integrity check puts it back.
	sentenceGroupRoleRecord = "Rasputin changed this group's role but couldn't record it, so it will be put back. Try again."
	// sentenceGroupRecordGone is a deleted group whose recorded roles
	// stay; running the deletion again removes them.
	sentenceGroupRecordGone = "Rasputin deleted this group but couldn't remove its recorded roles. Try again."
)

// defineGroup creates the group; a name the realm already holds reads that
// group back, with no error.
func (c *Changes) defineGroup(ctx context.Context, _ *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error) {
	if !groupName.MatchString(spec.Name) {
		return nil, refusal(StepChange, "group_name", sentenceGroupName)
	}
	id, existed, err := users.DefineGroup(ctx, spec.Name)
	if err != nil {
		return nil, definitionWritten(err)
	}
	out := map[string]any{"outcome": outcomeDefined, "groupId": id}
	if existed {
		out["outcome"] = outcomeExists
	}
	return out, nil
}

// deleteGroup deletes the group through the guard, which refuses it when
// it would leave no administrator; one already gone counts as deleted.
func (c *Changes) deleteGroup(ctx context.Context, sc *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error) {
	if spec.GroupID == "" {
		return nil, refusal(StepChange, "no_group", sentenceNoGroup)
	}
	ch := authz.RoleChange{Op: authz.OpDeleteGroup, Group: spec.GroupID}
	d, err := c.decided(ctx, sc, ch, func(ctx context.Context, _ authz.Decision) error {
		if err := users.DeleteGroup(ctx, spec.GroupID); err != nil {
			return definitionWritten(err)
		}
		if err := c.d.GroupRoles.Delete(ctx, spec.GroupID); err != nil {
			return failStep(StepChange, sentenceGroupRecordGone, err)
		}
		// The rows of a gone group add nothing (wantGroupsAttrs) and a new
		// group gets a new id, so rows kept are logged, not a failure
		// (geekdojo/geekdojo-brain#1196).
		if err := c.d.GroupApps.Delete(ctx, spec.GroupID); err != nil {
			jobs.LogStep(c.log, sc, slog.LevelWarn, StepChange+": the group's app rows were kept",
				"event", "accounts.delete_group.apps_record_kept", "err_kind", ErrKind(err))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	recordEffects(sc, d.Effects, causeGroupDeleted, spec.GroupID)
	return map[string]any{"outcome": outcomeRemoved, "accounts": affected(d.Effects)}, nil
}

// setGroupRole makes the spec's roles the group's whole set of console
// roles through the guard (geekdojo/geekdojo-brain#1195): every role must
// exist (unknown_role), the group must exist (no_group), the change must
// leave an administrator (last_admin), and a raise of any member's roles
// needs the fresh mark (C24). The set is normalised once, so the identity
// service and the record hold the same set: the identity service is written
// and read back first, then the record. The job's fresh mark is always
// taken, so none lingers.
func (c *Changes) setGroupRole(ctx context.Context, sc *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error) {
	fresh := c.d.Fresh.Take(sc.JobID)
	switch {
	case spec.GroupID == "":
		return nil, refusal(StepChange, "no_group", sentenceNoGroup)
	case spec.Roles == nil:
		return nil, failStep(StepChange, sentenceSpec, errors.New("the spec names no roles"))
	}
	roles := authz.RoleSet(*spec.Roles)
	ch := authz.RoleChange{Op: authz.OpSetGroupRole, Group: spec.GroupID, Roles: roles, Fresh: fresh}
	d, err := c.decided(ctx, sc, ch, func(ctx context.Context, _ authz.Decision) error {
		if err := users.SetGroupRoles(ctx, spec.GroupID, roles); err != nil {
			return definitionWritten(err)
		}
		if err := c.d.GroupRoles.Set(ctx, spec.GroupID, roles); err != nil {
			return failStep(StepChange, sentenceGroupRoleRecord, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	recordEffects(sc, d.Effects, causeGroupRole, spec.GroupID)
	return map[string]any{"outcome": outcomeChanged, "roles": roles, "accounts": affected(d.Effects)}, nil
}

// setGroups makes the spec's groups the account's through the guard: every
// one must exist (unknown_group), the change must leave an administrator,
// and a raise of the account's effective role needs the fresh mark (C24).
// Only the difference is applied. The job's fresh mark is always taken,
// so none lingers; a change to the submitter's own account without it was
// not submitted at a fresh sign-in's callback, and is refused before
// anything is read or written (C24, geekdojo/geekdojo-brain#1021).
func (c *Changes) setGroups(ctx context.Context, sc *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error) {
	fresh := c.d.Fresh.Take(sc.JobID)
	if spec.AccountID == sc.CreatedBy && !fresh {
		return nil, refusal(StepChange, authz.CodeFreshSignIn, sentenceFresh)
	}
	want := slices.Compact(slices.Sorted(slices.Values(spec.GroupIDs)))
	var joined, left int
	ch := authz.RoleChange{Target: spec.AccountID, Op: authz.OpSetGroups, Groups: want, Fresh: fresh}
	d, err := c.decided(ctx, sc, ch, func(ctx context.Context, _ authz.Decision) error {
		var err error
		if joined, left, err = users.SetGroups(ctx, spec.AccountID, want); err != nil {
			return written(err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	recordEffects(sc, d.Effects, causeGroupMembership, "")
	return map[string]any{"outcome": outcomeChanged, "joined": joined, "left": left, "accounts": affected(d.Effects)}, nil
}

// StepGroupApps is the group kinds' step that brings what their apps
// receive up to date (geekdojo/geekdojo-brain#1196).
const StepGroupApps = "group_apps"

// setGroupApps makes the spec's clients the whole list of apps that receive
// the group's name (geekdojo/geekdojo-brain#1196), in order: a spec naming
// no group is no_group; the list is sorted with no repeat; every client must
// be one apps lists (group_app_unknown) and of the groups shape
// (group_app_takes_role); the group must exist (no_group); and no client may
// already carry another mapper writing groups (group_app_claim_taken),
// checked for every client before any is written. Then each client gets its
// declaration and mapper, and the record holds the list. A failed read of
// apps fails the step with the check sentence. The group's roles are never
// touched.
func (c *Changes) setGroupApps(ctx context.Context, users DefinitionUsers, apps GroupAppSource, spec defSpec) (map[string]any, error) {
	if spec.GroupID == "" {
		return nil, refusal(StepChange, "no_group", sentenceNoGroup)
	}
	clients := slices.Compact(slices.Sorted(slices.Values(spec.Clients)))
	if clients == nil {
		clients = []string{}
	}
	listed, err := groupAppsOf(ctx, apps)
	if err != nil {
		return nil, failStep(StepChange, sentenceCheck, err)
	}
	if ref := groupAppRefusal(clients, listed); ref != nil {
		return nil, failStep(StepChange, ref.Sentence, ref)
	}
	groups, err := users.Groups(ctx)
	if err != nil {
		return nil, definitionWritten(err)
	}
	if !slices.ContainsFunc(groups, func(g Group) bool { return g.ID == spec.GroupID }) {
		return nil, refusal(StepChange, "no_group", sentenceGroupGone)
	}
	for _, cl := range clients {
		taken, err := users.GroupsClaimTaken(ctx, cl)
		switch {
		case err != nil:
			return nil, definitionWritten(err)
		case taken:
			return nil, refusal(StepChange, codeGroupAppClaimTaken, fmt.Sprintf(sentenceGroupAppClaimTaken, listed[cl].Name))
		}
	}
	for _, cl := range clients {
		if err := users.EnsureGroupsClient(ctx, cl); err != nil {
			return nil, definitionWritten(err)
		}
	}
	if err := c.d.GroupApps.Set(ctx, spec.GroupID, clients); err != nil {
		return nil, failStep(StepChange, sentenceGroupAppsRecord, err)
	}
	return map[string]any{"outcome": outcomeChanged, "clients": clients}, nil
}

// groupAppsStep is kind's group_apps step: under the one accounts lock, the
// sync gives every account what the record now implies, and the step
// records how many it wrote. A failure leaves the sync due, so the next
// drain pass tries again.
func (c *Changes) groupAppsStep(kind string) jobs.WorkflowStep {
	return c.stepOf(kind, StepGroupApps, func(sc *jobs.StepCtx) (map[string]any, error) {
		c.d.Lock.Lock()
		defer c.d.Lock.Unlock()
		n, err := c.d.AppSync.Sync(sc.Ctx)
		if err != nil {
			return nil, failStep(StepGroupApps, sentenceGroupAppsSync, err)
		}
		return map[string]any{"outcome": outcomeChanged, "accounts": n}, nil
	})
}
