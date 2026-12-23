package accounts

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// The apps a group can list (geekdojo/geekdojo-brain#1196; identity-authz.md
// §3.5.4). Every app receives exactly one shape (Bryce, 2026-12-21): the
// names of groups, or a role Rasputin computes. A group may list an app of
// the groups shape, the same way for Rasputin's console, a catalog app and
// an outside app; an app of the role shape, Rasputin's console among them,
// is refused with a sentence naming it. Only an app a source lists can be
// chosen, so the mesh, account, reset and admin clients and the identity
// service's own clients never can.

// AppShape is what an app receives from Rasputin.
type AppShape string

// The two shapes.
const (
	// ShapeGroups is an app that takes the names of the person's groups.
	ShapeGroups AppShape = "groups"
	// ShapeRole is an app that takes a role Rasputin computes.
	ShapeRole AppShape = "role"
)

// GroupApp is one app a group-app source lists: its sign-in client's id,
// its display name and its shape.
type GroupApp struct {
	ClientID string
	Name     string
	Shape    AppShape
}

// GroupAppSource lists the apps a group can be asked to list.
type GroupAppSource interface {
	GroupApps(ctx context.Context) ([]GroupApp, error)
}

// StaticGroupApps is a fixed list of apps.
type StaticGroupApps []GroupApp

// GroupApps is the list.
func (s StaticGroupApps) GroupApps(context.Context) ([]GroupApp, error) { return slices.Clone(s), nil }

// NoOutsideApps is the outside apps' source before Identity 7.6 lists them
// (geekdojo/geekdojo-brain#1032): none. It follows NoClaimApps' precedent.
type NoOutsideApps struct{}

// GroupApps lists no app.
func (NoOutsideApps) GroupApps(context.Context) ([]GroupApp, error) { return nil, nil }

// GroupAppSources joins its sources, in order. A source that fails fails
// the whole read.
type GroupAppSources []GroupAppSource

// GroupApps is every source's apps, in order.
func (s GroupAppSources) GroupApps(ctx context.Context) ([]GroupApp, error) {
	var out []GroupApp
	for _, src := range s {
		apps, err := src.GroupApps(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, apps...)
	}
	return out, nil
}

// groupAppsOf is src's apps by client id, none for a nil src. A list that
// names a client twice, or holds an app with no client id, no name or a
// shape other than the two, is an error, never a guess (ERR-CLOSED): the
// zero shape counts as unknown, so a source that forgets it fails closed.
func groupAppsOf(ctx context.Context, src GroupAppSource) (map[string]GroupApp, error) {
	out := map[string]GroupApp{}
	if src == nil {
		return out, nil
	}
	apps, err := src.GroupApps(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		switch {
		case a.ClientID == "" || a.Name == "":
			return nil, errors.New("accounts: a group app has no client id or no name")
		case a.Shape != ShapeGroups && a.Shape != ShapeRole:
			return nil, fmt.Errorf("accounts: the group app %s has no known shape", a.ClientID)
		}
		if _, dup := out[a.ClientID]; dup {
			return nil, fmt.Errorf("accounts: the group app %s is listed twice", a.ClientID)
		}
		out[a.ClientID] = a
	}
	return out, nil
}

// The refusals of a chosen app and their sentences (ERR-MESSAGE). The
// takes-role and claim-taken sentences name the app: fmt templates over its
// display name.
const (
	codeGroupAppUnknown    = "group_app_unknown"
	codeGroupAppTakesRole  = "group_app_takes_role"
	codeGroupAppClaimTaken = "group_app_claim_taken"

	sentenceGroupAppUnknown = "One of the chosen apps can't receive groups, so nothing was changed."
	// sentenceGroupAppTakesRole is true for Rasputin's console and for a
	// role-shaped catalog app alike (F-1196-17).
	sentenceGroupAppTakesRole  = "%s gets access from a role, not from group names, so it can't be chosen for a group. Nothing was changed."
	sentenceGroupAppClaimTaken = "%s already receives something else as groups, so it can't also receive group names. Nothing was changed."
	sentenceGroupGone          = "That group no longer exists."
	sentenceGroupAppsRecord    = "Rasputin couldn't record which apps receive this group, so what they receive hasn't changed. Try again."
	sentenceGroupAppsSync      = "Rasputin made this change but couldn't update what the group's apps receive. Try again."
)

// groupAppRefusal is the one check of a group's chosen apps, which the step
// and the request-time check share: each client must be one apps lists
// (group_app_unknown) and of the groups shape (group_app_takes_role, naming
// the app). The first client that fails decides; nil when none does.
func groupAppRefusal(clients []string, apps map[string]GroupApp) *authz.Refusal {
	for _, c := range clients {
		a, ok := apps[c]
		switch {
		case !ok:
			return &authz.Refusal{Code: codeGroupAppUnknown, Sentence: sentenceGroupAppUnknown}
		case a.Shape != ShapeGroups:
			return &authz.Refusal{Code: codeGroupAppTakesRole, Sentence: fmt.Sprintf(sentenceGroupAppTakesRole, a.Name)}
		}
	}
	return nil
}

// groupsAttr is the user attribute holding, for the client clientID, the
// names of the person's groups that list it: flows' one definition, which a
// groups-shaped app client's render reads too (geekdojo/geekdojo-brain#1205).
func groupsAttr(clientID string) string { return flows.GroupsAttr(clientID) }

// countedGroupApps is the one rule of which record rows count, which the
// sync (wantGroupsAttrs) and the groups read (GroupsView) share
// (geekdojo/geekdojo-brain#1197): a row (group, client) counts when its
// group is one of groups and apps lists its client as groups-shaped. Rows of
// a gone group, of a client no longer listed, or of one listed as
// role-shaped count for nothing (ERR-CLOSED). It is each such group's
// clients, by group id, sorted with no repeat; a group with none is absent.
func countedGroupApps(groups []Group, rows map[string][]string, apps map[string]GroupApp) map[string][]string {
	exists := map[string]bool{}
	for _, g := range groups {
		exists[g.ID] = true
	}
	out := map[string][]string{}
	for gid, clients := range rows {
		if !exists[gid] {
			continue
		}
		for _, c := range clients {
			if a, ok := apps[c]; ok && a.Shape == ShapeGroups {
				out[gid] = append(out[gid], c)
			}
		}
	}
	for gid, cs := range out {
		out[gid] = slices.Compact(slices.Sorted(slices.Values(cs)))
	}
	return out
}

// wantGroupsAttrs is what each account's rasputin_groups_* attributes must
// hold: for each row (group, client) that counts (countedGroupApps), the
// group's name in each of its members' attribute for that client, sorted,
// so an app that leaves the groups shape stops receiving them (ERR-CLOSED).
// members is each group's direct members, by group id.
func wantGroupsAttrs(groups []Group, members map[string][]string, rows map[string][]string, apps map[string]GroupApp) map[string]map[string][]string {
	names := map[string]string{}
	for _, g := range groups {
		names[g.ID] = g.Name
	}
	out := map[string]map[string][]string{}
	for gid, clients := range countedGroupApps(groups, rows, apps) {
		name := names[gid]
		for _, c := range clients {
			attr := groupsAttr(c)
			for _, sub := range members[gid] {
				if out[sub] == nil {
					out[sub] = map[string][]string{}
				}
				out[sub][attr] = append(out[sub][attr], name)
			}
		}
	}
	for _, attrs := range out {
		for attr, vs := range attrs {
			attrs[attr] = slices.Compact(slices.Sorted(slices.Values(vs)))
		}
	}
	return out
}
