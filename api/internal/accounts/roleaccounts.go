package accounts

import (
	"context"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// RoleAccounts is authz.RoleAccounts over Users: what the guard reads to
// decide a disable or a delete, and what the designated-role grant reads to
// decide C29. Facts carries the subject, the sign-in name, the console
// roles, the enabled state, a pending required action
// (geekdojo/geekdojo-brain#990), the app access and network grants the
// privileged levels are read from (geekdojo/geekdojo-brain#994), and the
// "require a second step" setting (geekdojo/geekdojo-brain#1167). With
// records (WithRecords) it also reads a role's holders
// (geekdojo/geekdojo-brain#1289).
type RoleAccounts struct {
	users        *Users
	designations HolderDesignations
	groupRecord  HolderGroupRecord
}

var _ authz.RoleAccounts = RoleAccounts{}

// NewRoleAccounts returns RoleAccounts over users.
func NewRoleAccounts(users *Users) (RoleAccounts, error) {
	if users == nil {
		return RoleAccounts{}, errors.New("accounts: NewRoleAccounts: users is nil")
	}
	return RoleAccounts{users: users}, nil
}

// Facts reads sub's facts, or authz.ErrNoAccount for an account that does
// not exist.
func (a RoleAccounts) Facts(ctx context.Context, sub string) (authz.AccountFacts, error) {
	if sub == "" {
		return authz.AccountFacts{}, authz.ErrNoAccount
	}
	p, err := a.users.Read(ctx, sub)
	if errors.Is(err, idclient.ErrNotFound) {
		return authz.AccountFacts{}, authz.ErrNoAccount
	}
	if err != nil {
		return authz.AccountFacts{}, err
	}
	roles, err := a.users.ConsoleRoles(ctx, sub)
	if err != nil {
		return authz.AccountFacts{}, fmt.Errorf("accounts: facts: %w", err)
	}
	return authz.AccountFacts{Sub: sub, Username: p.Username, Roles: roles, Enabled: p.Enabled,
		RequiredActionPending: len(p.RequiredActions) > 0, AppRole: string(p.AppRole), Network: p.Network,
		RequireMFA: p.RequireMFA}, nil
}

// RoleSources reads sub's own console roles (its direct mappings), its
// groups and each group's console roles, or authz.ErrNoAccount for an
// account that does not exist. A group gone between the two reads is
// skipped (geekdojo/geekdojo-brain#1194).
func (a RoleAccounts) RoleSources(ctx context.Context, sub string) (authz.Sources, error) {
	if sub == "" {
		return authz.Sources{}, authz.ErrNoAccount
	}
	held, cid, err := a.users.directConsoleRoles(ctx, sub)
	if errors.Is(err, idclient.ErrNotFound) {
		return authz.Sources{}, authz.ErrNoAccount
	}
	if err != nil {
		return authz.Sources{}, fmt.Errorf("accounts: role sources: %w", err)
	}
	var src authz.Sources
	for _, r := range held {
		if name, ok := r["name"].(string); ok {
			src.Own = append(src.Own, name)
		}
	}
	ids, err := a.users.GroupIDs(ctx, sub)
	if errors.Is(err, idclient.ErrNotFound) {
		return authz.Sources{}, authz.ErrNoAccount
	}
	if err != nil {
		return authz.Sources{}, fmt.Errorf("accounts: role sources: %w", err)
	}
	for _, id := range ids {
		roles, err := a.users.groupRolesOn(ctx, cid, id)
		switch {
		case errors.Is(err, authz.ErrNoGroup):
			continue
		case err != nil:
			return authz.Sources{}, fmt.Errorf("accounts: role sources: %w", err)
		}
		src.Groups = append(src.Groups, authz.GroupFacts{ID: id, Roles: roles})
	}
	return src, nil
}

// Group reads the group's console roles and its direct members' ids, or
// authz.ErrNoGroup for a group that does not exist.
func (a RoleAccounts) Group(ctx context.Context, id string) (authz.GroupFacts, error) {
	roles, err := a.users.GroupRoles(ctx, id)
	if err != nil {
		return authz.GroupFacts{}, err
	}
	members, err := a.users.GroupMembers(ctx, id)
	if err != nil {
		return authz.GroupFacts{}, err
	}
	return authz.GroupFacts{ID: id, Roles: roles, Members: members}, nil
}

// EnabledAdmins is the enabled administrators, each once.
func (a RoleAccounts) EnabledAdmins(ctx context.Context) ([]string, error) {
	return a.users.EnabledAdmins(ctx)
}
