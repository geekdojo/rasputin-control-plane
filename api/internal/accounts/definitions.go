package accounts

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// Identity 4.12's definitions and their values (geekdojo/geekdojo-brain#994,
// PR 2; identity-authz.md §3.4): the groups and custom claims an
// administrator defines, and each person's groups and claim values. Each is
// one Job, submitted through the same Requests seam as every account change,
// and its one step runs under the one accounts lock, so a write of a whole
// account here never overlaps another account change. delete_group and
// set_groups take the lock through the guard, which judges the roles they
// change (geekdojo/geekdojo-brain#1194).

// The definition kinds.
const (
	KindDefineGroup = "accounts.define_group"
	KindDeleteGroup = "accounts.delete_group"
	KindSetGroups   = "accounts.set_groups"
	// KindSetGroupRole sets a group's whole set of console roles
	// (geekdojo/geekdojo-brain#1195).
	KindSetGroupRole = "accounts.set_group_role"
	// KindSetGroupApps sets the whole list of apps that receive a group's
	// name (geekdojo/geekdojo-brain#1196).
	KindSetGroupApps = "accounts.set_group_apps"
	KindDefineClaim  = "accounts.define_claim"
	KindDeleteClaim  = "accounts.delete_claim"
	KindSetClaims    = "accounts.set_claims"
)

// The definition specs. Each carries ids, a definition's own name, its kind
// and its allowed values only; a person's claim values travel beside the
// job in Held, never in its spec.
type (
	// GroupSpec is define_group's: the group's name.
	GroupSpec struct {
		Name string `json:"name"`
	}
	// GroupIDSpec is delete_group's.
	GroupIDSpec struct {
		GroupID string `json:"groupId"`
	}
	// GroupsSpec is set_groups': the account's whole set of groups.
	GroupsSpec struct {
		AccountID string   `json:"accountId"`
		GroupIDs  []string `json:"groupIds"`
	}
	// GroupRoleSpec is set_group_role's: the group's whole set of console
	// roles, empty to clear them.
	GroupRoleSpec struct {
		GroupID string   `json:"groupId"`
		Roles   []string `json:"roles"`
	}
	// GroupAppsSpec is set_group_apps': the group's whole list of apps,
	// by client id, empty to clear it.
	GroupAppsSpec struct {
		GroupID string   `json:"groupId"`
		Clients []string `json:"clients"`
	}
	// ClaimSpec is define_claim's. Clients are the apps chosen to
	// receive the claim, each one of the listed ClaimApps (claimDef).
	ClaimSpec struct {
		Name    string   `json:"name"`
		Kind    string   `json:"kind"`
		Values  []string `json:"values,omitempty"`
		Clients []string `json:"clients,omitempty"`
	}
	// ClaimNameSpec is delete_claim's.
	ClaimNameSpec struct {
		Name string `json:"name"`
	}
)

// The definition steps' outcomes and sentences (ERR-MESSAGE).
const (
	outcomeDefined = "defined"
	outcomeExists  = "exists"

	sentenceDefinition   = "Rasputin couldn't change this definition at the sign-in service. Try again."
	sentenceUnknownGroup = "One of the chosen groups doesn't exist, so nothing was changed."
	sentenceUnknownClaim = "One of these claims isn't defined, so nothing was changed."
	sentenceClaimValues  = "The claim values for this change couldn't be read, so nothing was changed."
	sentenceClaimRefused = "A value doesn't fit its claim's kind or allowed values, so nothing was changed."
)

// DefinitionUsers is the identity-service calls the definitions make
// (*Users).
type DefinitionUsers interface {
	DefineGroup(ctx context.Context, name string) (string, bool, error)
	DeleteGroup(ctx context.Context, id string) error
	SetGroups(ctx context.Context, sub string, want []string) (int, int, error)
	SetGroupRoles(ctx context.Context, id string, roles []string) error
	Claims(ctx context.Context) ([]string, error)
	DefineClaim(ctx context.Context, d ClaimDef) error
	SetClaimClients(ctx context.Context, name string, chosen, known []string) error
	DeleteClaim(ctx context.Context, name string) (int, error)
	SetClaims(ctx context.Context, sub string, values map[string][]string) error
	// The group-app calls (geekdojo/geekdojo-brain#1196).
	Groups(ctx context.Context) ([]Group, error)
	GroupsClaimTaken(ctx context.Context, clientID string) (bool, error)
	EnsureGroupsClient(ctx context.Context, clientID string) error
}

// defSpec is every definition spec's fields, as a step reads them.
type defSpec struct {
	AccountID string   `json:"accountId"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Values    []string `json:"values"`
	Clients   []string `json:"clients"`
	GroupID   string   `json:"groupId"`
	GroupIDs  []string `json:"groupIds"`
	// Roles is set_group_role's; nil when the spec has none, which is
	// refused, never read as a clear (ERR-CLOSED).
	Roles *[]string `json:"roles"`
}

// defDo is one definition step's work.
type defDo func(ctx context.Context, sc *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error)

// DefinitionWorkflows are the definition kinds' workflows, one literal per
// kind, over users; define_claim checks its chosen apps against apps, and
// set_group_apps against groupApps. Each is one change step under the one
// accounts lock, and the group kinds' steps after it.
func (c *Changes) DefinitionWorkflows(users DefinitionUsers, apps ClaimApps, groupApps GroupAppSource) ([]jobs.Workflow, error) {
	if users == nil || apps == nil || groupApps == nil {
		return nil, errors.New("accounts: DefinitionWorkflows: a collaborator is nil")
	}
	defineClaim := func(ctx context.Context, _ *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error) {
		return c.defineClaim(ctx, users, apps, spec)
	}
	setGroupApps := func(ctx context.Context, _ *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error) {
		return c.setGroupApps(ctx, users, groupApps, spec)
	}
	one := func(kind string, do defDo) []jobs.WorkflowStep {
		return []jobs.WorkflowStep{c.defStep(kind, users, c.lockedDef(do))}
	}
	// delete_group, set_groups and set_group_role go through the guard,
	// which takes the one accounts lock itself (geekdojo/geekdojo-brain#1194);
	// each records the role events it causes and then brings the affected
	// accounts' open consoles up to date (geekdojo/geekdojo-brain#1195).
	// One literal per kind keeps the kind table's scan able to read each
	// Kind (jobs' TC-1001-16).
	guarded := func(kind string, do defDo) []jobs.WorkflowStep {
		return []jobs.WorkflowStep{c.defStep(kind, users, do), c.consoleStep(kind)}
	}
	// A change of membership or a deleted group also changes what the
	// group's apps receive, brought up to date after the consoles, so a
	// failure there never skips their refresh (F-1196-01).
	withApps := func(kind string, do defDo) []jobs.WorkflowStep {
		return append(guarded(kind, do), c.groupAppsStep(kind))
	}
	return []jobs.Workflow{
		{Kind: KindDefineGroup, OnTerminal: c.terminal, Steps: one(KindDefineGroup, c.defineGroup)},
		{Kind: KindDeleteGroup, OnTerminal: c.terminal, RecordedEvents: roleEvents, Steps: withApps(KindDeleteGroup, c.deleteGroup)},
		{Kind: KindSetGroups, OnTerminal: c.terminal, RecordedEvents: roleEvents, Steps: withApps(KindSetGroups, c.setGroups)},
		{Kind: KindSetGroupRole, OnTerminal: c.terminal, RecordedEvents: roleEvents, Steps: guarded(KindSetGroupRole, c.setGroupRole)},
		{Kind: KindSetGroupApps, OnTerminal: c.terminal,
			Steps: append(one(KindSetGroupApps, setGroupApps), c.groupAppsStep(KindSetGroupApps))},
		{Kind: KindDefineClaim, OnTerminal: c.terminal, Steps: one(KindDefineClaim, defineClaim)},
		{Kind: KindDeleteClaim, OnTerminal: c.terminal, Steps: one(KindDeleteClaim, c.deleteClaim)},
		{Kind: KindSetClaims, OnTerminal: c.terminal, Steps: one(KindSetClaims, c.setClaims)},
	}, nil
}

// defStep is kind's change step: the spec decoded, then do.
func (c *Changes) defStep(kind string, users DefinitionUsers, do defDo) jobs.WorkflowStep {
	return c.stepOf(kind, StepChange, func(sc *jobs.StepCtx) (map[string]any, error) {
		var spec defSpec
		if err := json.Unmarshal(sc.Spec, &spec); err != nil {
			return nil, failStep(StepChange, sentenceSpec, errors.New("the spec does not decode"))
		}
		return do(sc.Ctx, sc, users, spec)
	})
}

// lockedDef runs do under the one accounts lock.
func (c *Changes) lockedDef(do defDo) defDo {
	return func(ctx context.Context, sc *jobs.StepCtx, users DefinitionUsers, spec defSpec) (map[string]any, error) {
		c.d.Lock.Lock()
		defer c.d.Lock.Unlock()
		return do(ctx, sc, users, spec)
	}
}

// definitionWritten is a definition write's failure.
func definitionWritten(err error) error {
	if errors.Is(err, ErrNotKept) {
		return failStep(StepChange, sentenceNotKept, err)
	}
	return failStep(StepChange, sentenceDefinition, err)
}
