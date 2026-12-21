package accounts

import (
	"context"
	"errors"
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
