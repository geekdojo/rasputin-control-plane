package accounts

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// Who holds a custom role (geekdojo/geekdojo-brain#1289): what an edit
// judges and a delete refuses on. The holders are read from four sources,
// none of them a copy of another: the accounts the role is mapped to
// directly, the groups carrying it at the identity service, the groups
// carrying it in the api's group record (which the integrity check would
// put back), and the designations naming it.

// HolderDesignations is the designations a role's holders are read from
// (*Designations).
type HolderDesignations interface {
	List(ctx context.Context) ([]Designation, error)
}

// HolderGroupRecord is the api's record of each group's roles
// (*GroupRoles).
type HolderGroupRecord interface {
	All(ctx context.Context) (map[string][]string, error)
}

// ErrNoHolderRecords is RoleHolders on a RoleAccounts built without
// records (WithRecords): the holders can't be read, so the change is
// refused.
var ErrNoHolderRecords = errors.New("accounts: role holders: no designations or group record")

// WithRecords is a copy of a that reads a role's holders from designations
// and groupRecord too.
func (a RoleAccounts) WithRecords(designations HolderDesignations, groupRecord HolderGroupRecord) RoleAccounts {
	a.designations, a.groupRecord = designations, groupRecord
	return a
}

// RoleHolders is every holder of the role id: the accounts whose own roles
// hold it (Users.OwnRolesByAccount), each group carrying it at the
// identity service or in the group record, with its direct members, and
// each designation naming it. Any read that fails, or a RoleAccounts with
// no records, is an error, never an empty holding (ERR-CLOSED).
func (a RoleAccounts) RoleHolders(ctx context.Context, id string) (authz.RoleHolding, error) {
	if a.designations == nil || a.groupRecord == nil {
		return authz.RoleHolding{}, ErrNoHolderRecords
	}
	own, err := a.users.OwnRolesByAccount(ctx)
	if err != nil {
		return authz.RoleHolding{}, fmt.Errorf("accounts: role holders: %w", err)
	}
	var h authz.RoleHolding
	for sub, roles := range own {
		if slices.Contains(roles, id) {
			h.Direct = append(h.Direct, sub)
		}
	}
	slices.Sort(h.Direct)
	groups, err := a.users.RoleGroups(ctx)
	if err != nil {
		return authz.RoleHolding{}, fmt.Errorf("accounts: role holders: %w", err)
	}
	carrying := map[string][]string{}
	for _, g := range groups {
		if slices.Contains(g.Roles, id) {
			carrying[g.ID] = g.Roles
		}
	}
	recorded, err := a.groupRecord.All(ctx)
	if err != nil {
		return authz.RoleHolding{}, fmt.Errorf("accounts: role holders: %w", err)
	}
	for gid, roles := range recorded {
		if _, ok := carrying[gid]; !ok && slices.Contains(roles, id) {
			carrying[gid] = roles
		}
	}
	for _, gid := range slices.Sorted(maps.Keys(carrying)) {
		members, err := a.users.GroupMembers(ctx, gid)
		if err != nil {
			return authz.RoleHolding{}, fmt.Errorf("accounts: role holders: %w", err)
		}
		h.Groups = append(h.Groups, authz.GroupFacts{ID: gid, Roles: carrying[gid], Members: members})
	}
	ds, err := a.designations.List(ctx)
	if err != nil {
		return authz.RoleHolding{}, fmt.Errorf("accounts: role holders: %w", err)
	}
	for _, d := range ds {
		if slices.Contains(d.Roles, id) {
			if h.Designated == nil {
				h.Designated = map[string][]string{}
			}
			h.Designated[d.Sub] = slices.Clone(d.Roles)
		}
	}
	return h, nil
}

// HolderNames is the names of h's holders, for the refusal of a delete
// that only a reader of accounts sees: each account holding the role or
// waiting for it, by display name or else sign-in name, and each group by
// its name, each once, people in name order. An account or a group gone
// since h was read is left out.
func (a RoleAccounts) HolderNames(ctx context.Context, h authz.RoleHolding) (people, groups []string, err error) {
	subs := slices.Clone(h.Direct)
	for sub := range h.Designated {
		subs = append(subs, sub)
	}
	for _, sub := range authz.RoleSet(subs) {
		p, err := a.users.Read(ctx, sub)
		switch {
		case errors.Is(err, idclient.ErrNotFound):
			continue
		case err != nil:
			return nil, nil, fmt.Errorf("accounts: role holders' names: %w", err)
		}
		name := p.DisplayName
		if name == "" {
			name = p.Username
		}
		if name != "" {
			people = append(people, name)
		}
	}
	slices.SortFunc(people, func(x, y string) int { return strings.Compare(strings.ToLower(x), strings.ToLower(y)) })
	if len(h.Groups) == 0 {
		return people, nil, nil
	}
	all, err := a.users.Groups(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("accounts: role holders' names: %w", err)
	}
	for _, g := range h.Groups {
		if i := slices.IndexFunc(all, func(x Group) bool { return x.ID == g.ID }); i >= 0 && all[i].Name != "" {
			groups = append(groups, all[i].Name)
		}
	}
	return people, groups, nil
}
