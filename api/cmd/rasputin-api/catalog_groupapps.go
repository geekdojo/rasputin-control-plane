package main

import (
	"context"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The catalog apps a group can list (geekdojo/geekdojo-brain#1205): each app
// whose client the identity service holds, by the claim shape its tile
// declares. The adapter lives here, the composition root, so neither apps
// nor accounts imports the other.

// shapedApps lists the catalog apps whose tiles declare a claim shape
// (*apps.SSOClients).
type shapedApps interface {
	ShapedApps(ctx context.Context) ([]apps.ShapedApp, error)
}

// catalogGroupApps is the catalog apps as an accounts.GroupAppSource.
type catalogGroupApps struct{ tiles shapedApps }

var _ accounts.GroupAppSource = catalogGroupApps{}

// GroupApps is every shaped catalog app with its shape. A lister error is
// returned, and so is a shape other than the two, never guessed
// (ERR-CLOSED): either fails the whole group-app read.
func (c catalogGroupApps) GroupApps(ctx context.Context) ([]accounts.GroupApp, error) {
	listed, err := c.tiles.ShapedApps(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]accounts.GroupApp, 0, len(listed))
	for _, a := range listed {
		var shape accounts.AppShape
		switch a.Shape {
		case tileschema.SSOClaimShapeGroups:
			shape = accounts.ShapeGroups
		case tileschema.SSOClaimShapeRole:
			shape = accounts.ShapeRole
		default:
			return nil, fmt.Errorf("catalog group apps: the app %s declares the unknown claim shape %q", a.ClientID, a.Shape)
		}
		out = append(out, accounts.GroupApp{ClientID: a.ClientID, Name: a.Name, Shape: shape})
	}
	return out, nil
}
