package ghapp

import (
	"errors"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
)

// ErrTileNotGranted: Deps.Grants does not grant the catalog tile a setup
// discovery (GrantsTile), so DiscoverForTile made no GitHub call
// (geekdojo/geekdojo-brain#1233). It is its own error, not ErrNotGranted,
// because no app exists yet: the owner reads that this control plane has not
// recorded a runner-pool version of the tile, never that no app has the ID.
var ErrTileNotGranted = errors.New("ghapp: the catalog tile is not granted a GitHub App discovery")

// ErrTileGrantUnchecked: Deps.Grants could not check whether the catalog tile
// is granted (GrantsTile returned an error), so DiscoverForTile failed closed
// with no GitHub call (geekdojo/geekdojo-brain#1233). It is its own error,
// not ErrTileNotGranted: the tile may well be recorded, and the owner reads
// that the check failed, never that the tile was not recorded.
var ErrTileGrantUnchecked = errors.New("ghapp: the catalog tile's GitHub App discovery grant could not be checked")

// TileGrants is the switch that keeps GitHub tokens off until a tile is
// granted them (geekdojo/geekdojo-brain#1223). Its zero value grants nothing.
// A grant is by catalog tile, read from the app row's SourceTile, so a custom
// app is never granted. NewTileGrants is the only way to grant a tile; the
// composition root's list is a change in an api release, never a setting.
type TileGrants struct {
	tiles map[string]bool
}

// NewTileGrants grants tiles GitHub tokens. The empty tile ID is never
// granted.
func NewTileGrants(tiles []string) TileGrants {
	g := TileGrants{tiles: map[string]bool{}}
	for _, t := range tiles {
		if t != "" {
			g.tiles[t] = true
		}
	}
	return g
}

// Granted reports whether app is granted GitHub tokens: whether its tile is
// (GrantsTile).
func (g TileGrants) Granted(app *apps.App) bool {
	if app == nil {
		return false
	}
	ok, err := g.GrantsTile(app.SourceTile)
	return err == nil && ok
}

// GrantsTile reports whether tile id is granted, so the tile's setup may
// discover a GitHub App before any app of it exists
// (geekdojo/geekdojo-brain#1233). The empty ID is never granted. The list
// is in memory, so it never returns an error.
func (g TileGrants) GrantsTile(id string) (bool, error) {
	return id != "" && g.tiles[id], nil
}
