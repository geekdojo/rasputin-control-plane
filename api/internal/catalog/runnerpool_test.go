package catalog

import (
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/catalog/floor"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// TC-1227-17 (geekdojo/geekdojo-brain#1227): the real embedded tiles and the
// real floor still load, and no tile that does not list tile.runner-pool
// carries a runner-pool binding. Scoped to tiles without the capability
// (F-1227-01), so it stays true once a real runner-pool tile reaches the floor.
func TestNoUnrelatedTileCarriesARunnerPool(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("embedded catalog failed to load: %v", err)
	}
	b, err := floor.Load()
	if err != nil {
		t.Fatalf("embedded floor failed to load: %v", err)
	}
	tiles := c.All()
	for _, bt := range b.Tiles {
		tiles = append(tiles, bt.Tile)
	}
	if len(tiles) == 0 {
		t.Fatal("no tiles were loaded, so nothing was checked")
	}
	for _, tile := range tiles {
		if !slices.Contains(tile.Requires, tileschema.CapabilityRunnerPool) && tile.RunnerPool != nil {
			t.Errorf("tile %q does not list %q but carries a runner-pool binding %+v",
				tile.ID, tileschema.CapabilityRunnerPool, tile.RunnerPool)
		}
	}
	t.Logf("checked %d embedded and %d floor tiles", len(c.All()), len(b.Tiles))
}
