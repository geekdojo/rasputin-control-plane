package accounts

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The Accounts page's groups read (GET /api/accounts/groups,
// geekdojo/geekdojo-brain#1197): each group with the console roles it
// carries and the apps that receive it, and every app a group can be asked
// to list, with its one shape (#1196's source, so the page and the request
// check never disagree).

// GroupRow is one group as the groups read returns it. Clients is the apps
// that receive it, the rows that count (countedGroupApps), absent when none.
// Operations is what its roles give, read through the role table, never
// nil and never a self operation (geekdojo/geekdojo-brain#1288).
type GroupRow struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Roles      []string             `json:"roles,omitempty"`
	Clients    []string             `json:"clients,omitempty"`
	Operations []authz.OperationRef `json:"operations"`
}

// GroupAppRow is one app a group can be asked to list.
type GroupAppRow struct {
	ClientID string   `json:"clientId"`
	Name     string   `json:"name"`
	Shape    AppShape `json:"shape"`
}

// GroupsPage is the groups read's body. Neither list is ever nil.
type GroupsPage struct {
	Groups []GroupRow    `json:"groups"`
	Apps   []GroupAppRow `json:"apps"`
}

// GroupLister lists the groups with their console roles (*Directory).
type GroupLister interface {
	Groups(ctx context.Context) ([]Group, error)
}

// GroupsViewDeps are a GroupsView's collaborators.
type GroupsViewDeps struct {
	Groups GroupLister
	Record GroupAppReader
	Apps   GroupAppSource
	// Roles is the current role table, through which each group's
	// operations are read (geekdojo/geekdojo-brain#1288). Optional: nil
	// reads the built-in roles only, as For does over no table.
	Roles authz.RoleTables
}

// GroupsView is the groups read.
type GroupsView struct{ d GroupsViewDeps }

// NewGroupsView checks d and returns a GroupsView. It does no I/O.
func NewGroupsView(d GroupsViewDeps) (*GroupsView, error) {
	if d.Groups == nil || d.Record == nil || d.Apps == nil {
		return nil, errors.New("accounts: NewGroupsView: a collaborator is nil")
	}
	return &GroupsView{d: d}, nil
}

// Page is every group with its roles and the apps that receive it, and the
// apps the source lists, sorted by name then client id. Any read that fails,
// or a source that fails its check, is a *ReadError (groups, group_apps or
// group_app_source) and no page, never one with empty clients (ERR-CLOSED).
func (v *GroupsView) Page(ctx context.Context) (GroupsPage, error) {
	groups, err := v.d.Groups.Groups(ctx)
	if err != nil {
		return GroupsPage{}, readErr("groups", err)
	}
	rows, err := v.d.Record.All(ctx)
	if err != nil {
		return GroupsPage{}, readErr("group_apps", err)
	}
	apps, err := groupAppsOf(ctx, v.d.Apps)
	if err != nil {
		return GroupsPage{}, readErr("group_app_source", err)
	}
	counted := countedGroupApps(groups, rows, apps)
	t := tableOf(v.d.Roles)
	out := GroupsPage{Groups: make([]GroupRow, 0, len(groups)), Apps: make([]GroupAppRow, 0, len(apps))}
	for _, g := range groups {
		out.Groups = append(out.Groups, GroupRow{ID: g.ID, Name: g.Name, Roles: g.Roles, Clients: counted[g.ID],
			Operations: t.Gives(g.Roles).Operations()})
	}
	for _, a := range apps {
		out.Apps = append(out.Apps, GroupAppRow(a))
	}
	slices.SortFunc(out.Apps, func(a, b GroupAppRow) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ClientID, b.ClientID))
	})
	return out, nil
}
