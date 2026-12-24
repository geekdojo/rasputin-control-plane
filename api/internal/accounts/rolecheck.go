package accounts

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// A custom role's own rules (geekdojo/geekdojo-brain#1289), checked when
// the request arrives by the same functions the role Jobs' steps run, so
// the editor shows the reason in place and nothing is submitted: the name
// and description, the vocabulary and the built-in roles
// (authz.RoleDefRefusal), the name no other role has, and, for a delete,
// the holders. The step checks again, under the one accounts lock.

// The role rules' codes and sentences (ERR-MESSAGE).
const (
	codeRoleName          = "role_name"
	codeRoleNameTaken     = "role_name_taken"
	codeRoleDescription   = "role_description"
	sentenceRoleName      = "A role name is 1 to 40 characters."
	sentenceRoleNameTaken = "Another role already has that name."
	sentenceRoleDesc      = "A role's description is one line of up to 255 characters."
)

// maxRoleName is the longest role name, in characters.
const maxRoleName = 40

// RoleHolderNames reads a role's holders and, for a reader of accounts,
// their names (RoleAccounts).
type RoleHolderNames interface {
	RoleHolders(ctx context.Context, id string) (authz.RoleHolding, error)
	HolderNames(ctx context.Context, h authz.RoleHolding) (people, groups []string, err error)
}

// roleSpec is every role spec's fields, as a step and the request check
// read them. Operations is nil when the spec carries none, and a present
// empty set otherwise (F-1289-04).
type roleSpec struct {
	RoleID      string             `json:"roleId"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Operations  *[]authz.Operation `json:"operations"`
	Source      string             `json:"source"`
}

// change is the guard's change for kind's spec: a present set of
// operations, empty included, is never nil.
func (s roleSpec) change(op authz.Op) authz.RoleChange {
	ch := authz.RoleChange{Op: op, RoleID: s.RoleID, Source: s.Source}
	if s.Operations != nil {
		ch.Ops = append([]authz.Operation{}, *s.Operations...)
	}
	return ch
}

// roleTextRefusal refuses a name that isn't 1 to 40 characters of valid
// UTF-8 with no control character, and a description that isn't empty or
// one line of up to 255 characters (F-1289-05).
func roleTextRefusal(name, description string) *authz.Refusal {
	n := utf8.RuneCountInString(name)
	switch {
	case !utf8.ValidString(name) || n < 1 || n > maxRoleName || strings.ContainsFunc(name, unicode.IsControl):
		return &authz.Refusal{Code: codeRoleName, Sentence: sentenceRoleName}
	case description != "" && !validText([]byte(description)):
		return &authz.Refusal{Code: codeRoleDescription, Sentence: sentenceRoleDesc}
	}
	return nil
}

// roleNameTaken reports whether a role of t other than except, a built-in
// role included, has name, compared without case.
func roleNameTaken(t *authz.RoleTable, name, except string) bool {
	for _, r := range t.Roles() {
		if r.ID != except && strings.EqualFold(r.Name, name) {
			return true
		}
	}
	return false
}

// roleOpOf is each role kind's guard op.
var roleOpOf = map[string]authz.Op{KindDefineRole: authz.OpDefineRole, KindEditRole: authz.OpEditRole, KindDeleteRole: authz.OpDeleteRole}

// checkRole checks kind's spec, the change's JSON spec, when kind is one of
// the role kinds, read through roles' current table, and answers nil for
// any other kind. A rule that refuses it is a *DefinitionRefused. A delete
// of a role anyone holds or waits for is refused role_held: naming them
// when by holds accounts.read (F-1289-08), and with no name, and no name
// read, otherwise; holders nil leaves that to the step. A failed read of
// the holders or their names is an error wrapping ErrIdentityUnavailable.
func checkRole(ctx context.Context, kind string, spec []byte, by authz.Submitter, roles authz.RoleTables, holders RoleHolderNames) error {
	op, ok := roleOpOf[kind]
	if !ok {
		return nil
	}
	var s roleSpec
	if err := json.Unmarshal(spec, &s); err != nil {
		return fmt.Errorf("accounts: the role's spec: %w", err)
	}
	t := tableOf(roles)
	refused := func(code, sentence string) error { return &DefinitionRefused{Code: code, Sentence: sentence} }
	if t.Degraded() {
		return refused(authz.CodeRolesUnavailable, authz.SentenceRolesUnavailable)
	}
	if op != authz.OpDeleteRole {
		if r := roleTextRefusal(s.Name, s.Description); r != nil {
			return refused(r.Code, r.Sentence)
		}
	}
	if r := authz.RoleDefRefusal(t, s.change(op)); r != nil {
		return refused(r.Code, r.Sentence)
	}
	switch {
	case op != authz.OpDeleteRole && roleNameTaken(t, s.Name, s.RoleID):
		return refused(codeRoleNameTaken, sentenceRoleNameTaken)
	case op != authz.OpDeleteRole || holders == nil:
		return nil
	}
	h, err := holders.RoleHolders(ctx, s.RoleID)
	switch {
	case err != nil:
		return fmt.Errorf("%w: role holders: %w", ErrIdentityUnavailable, err)
	case !h.Held():
		return nil
	case !by.Capabilities().HasOp(authz.OperationNamed("accounts.read")):
		return refused(authz.CodeRoleHeld, authz.SentenceRoleHeld)
	}
	people, groups, err := holders.HolderNames(ctx, h)
	if err != nil {
		return fmt.Errorf("%w: role holders' names: %w", ErrIdentityUnavailable, err)
	}
	return refused(authz.CodeRoleHeld, heldSentence(people, groups, len(h.Designated) > 0))
}

// heldSentence is role_held's sentence naming the people and groups that
// hold the role, and saying so when someone is waiting to be given it. With
// no name to give it is authz.SentenceRoleHeld.
func heldSentence(people, groups []string, waiting bool) string {
	names := append([]string{}, people...)
	for _, g := range groups {
		names = append(names, "the "+g+" group")
	}
	if len(names) == 0 {
		return authz.SentenceRoleHeld
	}
	verb, wait := "hold", ", or are waiting to be given it"
	if len(names) == 1 {
		verb, wait = "holds", ", or is waiting to be given it"
	}
	list := names[0]
	if len(names) > 1 {
		list = strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
	}
	s := list + " still " + verb + " this role"
	if waiting {
		s += wait
	}
	return s + ". Remove it from them first."
}
