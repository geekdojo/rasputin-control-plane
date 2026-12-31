package ghapp

import "github.com/geekdojo/rasputin-control-plane/api/internal/apps"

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

// Granted reports whether app is granted GitHub tokens.
func (g TileGrants) Granted(app *apps.App) bool {
	return app != nil && app.SourceTile != "" && g.tiles[app.SourceTile]
}
