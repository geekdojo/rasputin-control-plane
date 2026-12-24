package accounts

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// Deleting a group that has members is confirmed by the server on every
// path (geekdojo/geekdojo-brain#1021; ui.md §2.2-2.3): the consequence
// sentence says how many people the group holds, and the token is bound to
// who they are, so a change of membership asks again.

// GroupMembersReader reads a group's members (*Users).
type GroupMembersReader interface {
	GroupMembers(ctx context.Context, id string) ([]string, error)
}

// groupSentence is the consequence of deleting a group of n members
// (ERR-MESSAGE: one person, n people).
func groupSentence(n int) string {
	if n == 1 {
		return "1 person is in this group. Deleting it takes them out of it."
	}
	return strconv.Itoa(n) + " people are in this group. Deleting it takes them out of it."
}

// confirmGroup decides delete_group's acknowledgement: none for a group
// with no members or one already gone; otherwise groupSentence and a token
// over the group and its members' ids, unless token is that token. A failed
// read, or no reader, is an error wrapping ErrIdentityUnavailable
// (ERR-CLOSED).
func (a *Acks) confirmGroup(ctx context.Context, spec []byte, token string) (*Confirmation, error) {
	var s struct {
		GroupID string `json:"groupId"`
	}
	if err := json.Unmarshal(spec, &s); err != nil {
		return nil, fmt.Errorf("accounts: acknowledgement: the spec: %w", err)
	}
	if a.d.Groups == nil {
		return nil, fmt.Errorf("%w: acknowledgement: no reader of a group's members", ErrIdentityUnavailable)
	}
	members, err := a.d.Groups.GroupMembers(ctx, s.GroupID)
	if err != nil {
		return nil, fmt.Errorf("%w: acknowledgement: %w", ErrIdentityUnavailable, err)
	}
	if len(members) == 0 {
		return nil, nil
	}
	ids := slices.Sorted(slices.Values(members))
	want := stateToken(append([]string{KindDeleteGroup, s.GroupID}, ids...)...)
	if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
		return nil, nil
	}
	return &Confirmation{Sentence: groupSentence(len(ids)), Token: want}, nil
}

// GroupMembers is the ids of the group's direct members; none for a group
// that doesn't exist. A full page is an error, never a short list.
func (u *Users) GroupMembers(ctx context.Context, id string) ([]string, error) {
	ms, err := u.groupMemberAccounts(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out, nil
}

// groupMemberAccounts is the group's direct members, each with its id,
// sign-in name and enabled state (the full representation, register row
// T300); none for a group that doesn't exist. A full page, or a member with
// no id, is an error, never a short list.
func (u *Users) groupMemberAccounts(ctx context.Context, id string) ([]Account, error) {
	if id == "" {
		return nil, errors.New("accounts: no group id")
	}
	var ms []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Enabled  bool   `json:"enabled"`
	}
	path := u.realmPath() + "/groups/" + url.PathEscape(id) + "/members?briefRepresentation=false&first=0&max=" + strconv.Itoa(groupPage)
	_, err := u.d.Admin.Admin(ctx, http.MethodGet, path, nil, &ms)
	switch {
	case errors.Is(err, idclient.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("accounts: read the group's members: %w", err)
	case len(ms) >= groupPage:
		return nil, fmt.Errorf("accounts: the group's members fill a page of %d", groupPage)
	}
	out := make([]Account, 0, len(ms))
	for _, m := range ms {
		if m.ID == "" {
			return nil, errors.New("accounts: a group member has no id")
		}
		out = append(out, Account{ID: m.ID, Username: m.Username, Enabled: m.Enabled})
	}
	return out, nil
}

// GroupRolesReader reads a group's console roles (*Users). A group that
// doesn't exist is authz.ErrNoGroup.
type GroupRolesReader interface {
	GroupRoles(ctx context.Context, id string) ([]string, error)
}

// confirmGroupApps decides set_group_apps' acknowledgement
// (geekdojo/geekdojo-brain#1196; identity-authz.md §3.5.4): none unless the
// spec adds a client the record doesn't list for the group and the group
// carries a privileged role, one whose operations, read through the role
// table, hold a privileged operation (geekdojo/geekdojo-brain#1288, row
// A14), since some apps give administrator rights from group names;
// otherwise groupAppsSentence and a token over the group, its privileged
// role IDs and the added clients, unless token is that token. A group
// already gone needs none: the step refuses it. A failed read, or no
// reader, is an error wrapping ErrIdentityUnavailable, and so is a role the
// table doesn't know while the table is missing or degraded, since it can't
// vouch for that role (ERR-CLOSED). Under a complete table a role it lacks
// gives nothing, so it counts as not privileged.
func (a *Acks) confirmGroupApps(ctx context.Context, spec []byte, token string) (*Confirmation, error) {
	var s struct {
		GroupID string   `json:"groupId"`
		Clients []string `json:"clients"`
	}
	if err := json.Unmarshal(spec, &s); err != nil {
		return nil, fmt.Errorf("accounts: acknowledgement: the spec: %w", err)
	}
	if a.d.GroupAppRows == nil {
		return nil, fmt.Errorf("%w: acknowledgement: no reader of the groups' apps", ErrIdentityUnavailable)
	}
	rows, err := a.d.GroupAppRows.All(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: acknowledgement: %w", ErrIdentityUnavailable, err)
	}
	var added []string
	for _, c := range slices.Compact(slices.Sorted(slices.Values(s.Clients))) {
		if !slices.Contains(rows[s.GroupID], c) {
			added = append(added, c)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	if a.d.GroupRoles == nil {
		return nil, fmt.Errorf("%w: acknowledgement: no reader of a group's roles", ErrIdentityUnavailable)
	}
	roles, err := a.d.GroupRoles.GroupRoles(ctx, s.GroupID)
	switch {
	case errors.Is(err, authz.ErrNoGroup):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("%w: acknowledgement: %w", ErrIdentityUnavailable, err)
	}
	t := a.table()
	var privileged []string
	for _, r := range authz.RoleSet(roles) {
		if !t.Has(r) && (t == nil || t.Degraded()) {
			return nil, fmt.Errorf("%w: acknowledgement: the role table can't vouch for the group's roles", ErrIdentityUnavailable)
		}
		if t.Gives([]string{r}).Privileged() {
			privileged = append(privileged, r)
		}
	}
	if len(privileged) == 0 {
		return nil, nil
	}
	want := stateToken(append(append([]string{KindSetGroupApps, s.GroupID}, privileged...), added...)...)
	if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
		return nil, nil
	}
	return &Confirmation{Sentence: groupAppsSentence(t, privileged, len(added)), Token: want}, nil
}

// groupAppsSentence is the consequence of adding n apps to a group carrying
// the privileged roles (ERR-MESSAGE: one role or app, or several), each
// named by its display name in t's order: the built-in roles first, then
// the custom roles by name (RoleTable.Roles).
func groupAppsSentence(t *authz.RoleTable, roles []string, n int) string {
	titles := make([]string, 0, len(roles))
	for _, v := range t.Roles() {
		if slices.Contains(roles, v.ID) {
			titles = append(titles, v.Name)
		}
	}
	role := "role"
	if len(titles) > 1 {
		role = "roles"
	}
	apps := "This app"
	if n > 1 {
		apps = "These apps"
	}
	return "People in this group get the " + JoinNames(titles) + " " + role + " in Rasputin. " + apps +
		" will also receive the group's name. Some apps give administrator rights from group names."
}
