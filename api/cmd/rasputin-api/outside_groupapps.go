package main

import (
	"context"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
)

// outsideGroupApps is the outside servers as a group-app source
// (geekdojo/geekdojo-brain#1032): each ready one, by its shape. A row fault
// is left out; a store read error fails the read.
type outsideGroupApps struct{ svc *outside.Service }

func (o outsideGroupApps) GroupApps(ctx context.Context) ([]accounts.GroupApp, error) {
	list, err := o.svc.GroupApps(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]accounts.GroupApp, 0, len(list))
	for _, a := range list {
		shape := accounts.ShapeRole
		if a.Groups {
			shape = accounts.ShapeGroups
		}
		out = append(out, accounts.GroupApp{ClientID: a.ClientID, Name: a.Name, Shape: shape})
	}
	return out, nil
}
