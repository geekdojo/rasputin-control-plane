package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Identity 11.5's custom roles (geekdojo/geekdojo-brain#1289;
// capabilities.md §4): adding, duplicating, editing and deleting a role,
// each one Job whose change step the guard decides and applies under the
// one accounts lock. Each write reads the role store back in the same
// transaction and swaps the table it read, so no request is decided on a
// table apart from the store.

// The role kinds.
const (
	KindDefineRole = "accounts.define_role"
	KindEditRole   = "accounts.edit_role"
	KindDeleteRole = "accounts.delete_role"
)

// StepSAMLSessions is an edit's step that ends its holders' sessions at
// outside servers that sign in over SAML: their assertions carry the roles
// they were given, so they sign in again.
const StepSAMLSessions = "saml_sessions"

// The role_effective cause of an edit, and the role steps' failure
// sentences (ERR-MESSAGE).
const (
	causeRoleEdit = "role_edit"

	sentenceRoleSave          = "Rasputin couldn't save this role. Try again."
	sentenceRoleSignInDeleted = "Rasputin deleted this role but couldn't remove it from the sign-in service. Try again."
	sentenceSAML              = "Rasputin changed this role but couldn't sign its holders out of outside servers. Sign them out from Accounts."
)

// The role specs. A role's own name and description travel in its spec, as
// a group's and a claim's do; no spec carries a person's name.
type (
	// RoleDefSpec is define_role's: the name and description, and either
	// the operations, [] for none, or the role to duplicate. Operations is
	// a pointer so a present empty set encodes as [] and is told from
	// none (F-1289-04).
	RoleDefSpec struct {
		Name        string             `json:"name"`
		Description string             `json:"description"`
		Operations  *[]authz.Operation `json:"operations,omitempty"`
		Source      string             `json:"source,omitempty"`
	}
	// RoleEditSpec is edit_role's: the role and its whole new name,
	// description and set of operations, [] for none.
	RoleEditSpec struct {
		RoleID      string            `json:"roleId"`
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Operations  []authz.Operation `json:"operations"`
	}
	// RoleIDSpec is delete_role's.
	RoleIDSpec struct {
		RoleID string `json:"roleId"`
	}
)

// RoleStore is the role store's writes (*RoleRecords): each returns the
// complete table read back in its transaction.
type RoleStore interface {
	Define(ctx context.Context, def authz.RoleDef) (*authz.RoleTable, error)
	Edit(ctx context.Context, def authz.RoleDef) (*authz.RoleTable, error)
	Delete(ctx context.Context, id string) (*authz.RoleTable, error)
}

// RoleJobUsers is the identity-service calls the role Jobs make (*Users):
// each custom role is a console client role of its id.
type RoleJobUsers interface {
	CreateConsoleClientRole(ctx context.Context, name string) error
	DeleteConsoleClientRole(ctx context.Context, name string) error
}

// SAMLSessions ends an account's SAML sessions (sessions.Ender).
type SAMLSessions interface {
	EndSAML(ctx context.Context, sub string) (int, error)
}

// RoleJobDeps are the role workflows' collaborators.
type RoleJobDeps struct {
	Store RoleStore
	Roles LoaderRoles
	Users RoleJobUsers
	SAML  SAMLSessions
}

// The job events each role workflow records (jobs.Workflow.RecordedEvents).
var (
	roleDefEvents  = []proto.JobEventType{audit.EventRoleDefinition}
	roleEditEvents = []proto.JobEventType{audit.EventRoleDefinition, audit.EventRoleEffective}
)

// RoleWorkflows are the role kinds' workflows, one literal per kind
// (jobs' TC-1001-16). It refuses a missing collaborator.
func (c *Changes) RoleWorkflows(d RoleJobDeps) ([]jobs.Workflow, error) {
	if d.Store == nil || d.Roles == nil || d.Users == nil || d.SAML == nil {
		return nil, errors.New("accounts: RoleWorkflows: a collaborator is nil")
	}
	return []jobs.Workflow{
		{Kind: KindDefineRole, OnTerminal: c.terminal, RecordedEvents: roleDefEvents,
			Steps: []jobs.WorkflowStep{c.stepOf(KindDefineRole, StepChange, c.defineRole(d))}},
		{Kind: KindEditRole, OnTerminal: c.terminal, RecordedEvents: roleEditEvents,
			Steps: []jobs.WorkflowStep{c.stepOf(KindEditRole, StepChange, c.editRole(d)), c.samlStep(d.SAML)}},
		{Kind: KindDeleteRole, OnTerminal: c.terminal, RecordedEvents: roleDefEvents,
			Steps: []jobs.WorkflowStep{c.stepOf(KindDeleteRole, StepChange, c.deleteRole(d))}},
	}, nil
}

// roleIDFor is the id a define job assigns: r- and the first 12 lowercase
// hex digits of the job id's SHA-256, the custom-role shape. A step run
// again assigns the same id, so a retry finds its own earlier write.
func roleIDFor(jobID string) string {
	sum := sha256.Sum256([]byte(jobID))
	return "r-" + hex.EncodeToString(sum[:])[:12]
}

// roleSpecOf decodes a role step's spec.
func roleSpecOf(raw json.RawMessage) (roleSpec, error) {
	var s roleSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return roleSpec{}, failStep(StepChange, sentenceSpec, errors.New("the spec does not decode"))
	}
	return s, nil
}

// defineRole is define_role's change: under the guard, the name no other
// role has, then the console client role (409 counts as there), the store
// and the table it read back. The Keycloak role goes first: one left by a
// failed store write is removed by the console-role integrity check with no
// alert.
func (c *Changes) defineRole(d RoleJobDeps) func(sc *jobs.StepCtx) (map[string]any, error) {
	return func(sc *jobs.StepCtx) (map[string]any, error) {
		s, err := roleSpecOf(sc.Spec)
		if err != nil {
			return nil, err
		}
		if r := roleTextRefusal(s.Name, s.Description); r != nil {
			return nil, refusal(StepChange, r.Code, r.Sentence)
		}
		id := roleIDFor(sc.JobID)
		ch := s.change(authz.OpDefineRole)
		ch.RoleID = id
		dec, err := c.decided(sc.Ctx, sc, ch, func(ctx context.Context, dec authz.Decision) error {
			if roleNameTaken(d.Roles.Current(), s.Name, id) {
				return refusal(StepChange, codeRoleNameTaken, sentenceRoleNameTaken)
			}
			if err := d.Users.CreateConsoleClientRole(ctx, id); err != nil {
				return failStep(StepChange, sentenceNotKept, fmt.Errorf("%w: %w", ErrNotKept, err))
			}
			t, err := d.Store.Define(ctx, authz.RoleDef{ID: id, Name: s.Name, Description: s.Description, Ops: refNumbers(dec.RoleAfter)})
			if err != nil {
				return roleStored(err)
			}
			return roleReplaced(d.Roles, t)
		})
		if err != nil {
			return nil, err
		}
		sc.Event(audit.EventRoleDefinition, audit.RoleDefinition{Role: id, Change: "define", Before: dec.RoleBefore, After: dec.RoleAfter})
		return map[string]any{"outcome": outcomeDefined, "roleId": id}, nil
	}
}

// editRole is edit_role's change: its fresh mark taken once, then, under
// the guard, the name no other role has, the store and the table it read
// back. It records the role's change, one role_effective event for each
// holder whose operations changed, and those holders' accounts, which
// saml_sessions reads. No console session is refreshed: a session's
// operations are read through the table at each request.
func (c *Changes) editRole(d RoleJobDeps) func(sc *jobs.StepCtx) (map[string]any, error) {
	return func(sc *jobs.StepCtx) (map[string]any, error) {
		s, err := roleSpecOf(sc.Spec)
		switch {
		case err != nil:
			return nil, err
		case s.RoleID == "" || s.Operations == nil:
			return nil, failStep(StepChange, sentenceSpec, &InvalidRequest{Cause: "spec"})
		}
		if r := roleTextRefusal(s.Name, s.Description); r != nil {
			return nil, refusal(StepChange, r.Code, r.Sentence)
		}
		ch := s.change(authz.OpEditRole)
		ch.Fresh = c.d.Fresh.Take(sc.JobID)
		dec, err := c.decided(sc.Ctx, sc, ch, func(ctx context.Context, _ authz.Decision) error {
			if roleNameTaken(d.Roles.Current(), s.Name, s.RoleID) {
				return refusal(StepChange, codeRoleNameTaken, sentenceRoleNameTaken)
			}
			t, err := d.Store.Edit(ctx, authz.RoleDef{ID: s.RoleID, Name: s.Name, Description: s.Description, Ops: ch.Ops})
			if err != nil {
				return roleStored(err)
			}
			return roleReplaced(d.Roles, t)
		})
		if err != nil {
			return nil, err
		}
		sc.Event(audit.EventRoleDefinition, audit.RoleDefinition{Role: s.RoleID, Change: "edit", Before: dec.RoleBefore, After: dec.RoleAfter})
		accounts := []string{}
		for _, e := range dec.Effects {
			if slices.Equal(e.OpsBefore, e.OpsAfter) {
				continue
			}
			sc.Event(audit.EventRoleEffective, audit.RoleEffective{Account: e.Sub, Before: nonNil(e.Before), After: nonNil(e.After),
				Cause: causeRoleEdit, RoleID: s.RoleID, OpsBefore: e.OpsBefore, OpsAfter: e.OpsAfter})
			accounts = append(accounts, e.Sub)
		}
		return map[string]any{"outcome": outcomeChanged, "roleId": s.RoleID, "accounts": accounts}, nil
	}
}

// samlStep is edit_role's saml_sessions step: every account its change
// step recorded has its SAML sessions ended. A failure is one WARN with
// its kind and how many accounts it failed for, never an account, and
// fails the step.
func (c *Changes) samlStep(saml SAMLSessions) jobs.WorkflowStep {
	return c.stepOf(KindEditRole, StepSAMLSessions, func(sc *jobs.StepCtx) (map[string]any, error) {
		var prior struct {
			Accounts []string `json:"accounts"`
		}
		if err := json.Unmarshal(sc.PriorResults[StepChange], &prior); err != nil {
			return nil, failStep(StepSAMLSessions, sentenceSAML, fmt.Errorf("the change step's accounts: %w", err))
		}
		ended, failed := 0, 0
		var errs error
		for _, sub := range prior.Accounts {
			n, err := saml.EndSAML(sc.Ctx, sub)
			if err != nil {
				failed++
				errs = errors.Join(errs, err)
				continue
			}
			ended += n
		}
		if errs != nil {
			jobs.LogStep(c.log, sc, slog.LevelWarn, StepSAMLSessions+": some holders' sessions at outside servers could not be ended",
				"event", KindEditRole+".saml_failed", "step", StepSAMLSessions, "err_kind", ErrKind(errs), "count", failed)
			return nil, failStep(StepSAMLSessions, sentenceSAML, errs)
		}
		return map[string]any{"outcome": outcomeEnded, "sessions": ended}, nil
	})
}

// deleteRole is delete_role's change: under the guard, which refuses a
// role anyone holds, the store and the table it read back, then the
// console client role (404 counts as gone). The store goes first: a
// console role left by a failed delete is removed by the integrity check,
// where a stored role with no console role would be put back with an
// alert. A role already gone from the store is a retry: only the console
// role is deleted.
func (c *Changes) deleteRole(d RoleJobDeps) func(sc *jobs.StepCtx) (map[string]any, error) {
	return func(sc *jobs.StepCtx) (map[string]any, error) {
		s, err := roleSpecOf(sc.Spec)
		switch {
		case err != nil:
			return nil, err
		case s.RoleID == "":
			return nil, failStep(StepChange, sentenceSpec, &InvalidRequest{Cause: "spec"})
		}
		outcome := outcomeRemoved
		dec, err := c.decided(sc.Ctx, sc, authz.RoleChange{Op: authz.OpDeleteRole, RoleID: s.RoleID}, func(ctx context.Context, _ authz.Decision) error {
			if d.Roles.Current().Has(s.RoleID) {
				t, err := d.Store.Delete(ctx, s.RoleID)
				if err != nil {
					return roleStored(err)
				}
				if err := roleReplaced(d.Roles, t); err != nil {
					return err
				}
			} else {
				outcome = outcomeAlreadyDeleted
			}
			if err := d.Users.DeleteConsoleClientRole(ctx, s.RoleID); err != nil {
				return failStep(StepChange, sentenceRoleSignInDeleted, fmt.Errorf("%w: %w", ErrNotKept, err))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if outcome == outcomeRemoved {
			sc.Event(audit.EventRoleDefinition, audit.RoleDefinition{Role: s.RoleID, Change: "delete", Before: dec.RoleBefore, After: dec.RoleAfter})
		}
		return map[string]any{"outcome": outcome, "roleId": s.RoleID}, nil
	}
}

// roleStored is a store write's failure: a name another role has, a role
// no longer stored, or any other.
func roleStored(err error) error {
	switch {
	case errors.Is(err, ErrRoleNameTaken):
		return refusal(StepChange, codeRoleNameTaken, sentenceRoleNameTaken)
	case errors.Is(err, ErrNoStoredRole):
		return refusal(StepChange, authz.CodeNoRole, "That role no longer exists.")
	}
	return failStep(StepChange, sentenceRoleSave, err)
}

// roleReplaced makes t the current table.
func roleReplaced(roles LoaderRoles, t *authz.RoleTable) error {
	if err := roles.Replace(t); err != nil {
		return failStep(StepChange, sentenceRoleSave, err)
	}
	return nil
}

// refNumbers is refs' operation numbers.
func refNumbers(refs []authz.OperationRef) []authz.Operation {
	out := make([]authz.Operation, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.No)
	}
	return out
}
