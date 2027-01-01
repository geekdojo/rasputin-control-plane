package runnerpools

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
)

// geekdojo/geekdojo-brain#1228, fix thread: which apps the runner pool could
// ever have given a relay socket, so their delete removes it.

// TC-1228-50: TileRecorded is false on an empty table, true for a tile with
// any recorded version, false for another tile, and an error naming the
// store, never true, on a closed database.
func TestStore_TC1228_50_TileRecorded(t *testing.T) {
	ctx := context.Background()
	s, err := OpenStore(ctx, filepath.Join(t.TempDir(), "rasputin.db"), time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.TileRecorded(ctx, "T"); ok || err != nil {
		t.Errorf("TC-1228-50 empty table: %v, %v; want false, nil", ok, err)
	}
	rp := poolTile("T", "v1", "1").Tile.RunnerPool
	if err := s.RecordRunnerPoolVersions(ctx, []catalogsync.RunnerPoolVersion{
		{TileID: "T", Compose: "services: {a: {}}\n", CatalogVersion: 1, RunnerPool: *rp},
		{TileID: "T", Compose: "services: {b: {}}\n", CatalogVersion: 2, RunnerPool: *rp},
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.TileRecorded(ctx, "T"); !ok || err != nil {
		t.Errorf("TC-1228-50 recorded T: %v, %v; want true, nil", ok, err)
	}
	if ok, err := s.TileRecorded(ctx, "U"); ok || err != nil {
		t.Errorf("TC-1228-50 unrecorded U: %v, %v; want false, nil", ok, err)
	}
	_ = s.Close()
	if ok, err := s.TileRecorded(ctx, "T"); ok || err == nil || !strings.Contains(err.Error(), "runnerpools") {
		t.Errorf("TC-1228-50 closed database: %v, %v; want false and an error naming the store", ok, err)
	}
}

// spyBindings counts TileRecorded calls over a real store, or fails them, or
// blocks them until their context ends.
type spyBindings struct {
	BindingReader
	fail, block bool
	calls       atomic.Int32
}

func (s *spyBindings) TileRecorded(ctx context.Context, tileID string) (bool, error) {
	s.calls.Add(1)
	switch {
	case s.block:
		<-ctx.Done()
		return false, ctx.Err()
	case s.fail:
		return failingBindings{}.TileRecorded(ctx, tileID)
	}
	return s.BindingReader.TileRecorded(ctx, tileID)
}

// TC-1228-51: Held is true for any app of a tile with a recorded version,
// whatever its compose and whatever the catalog now says; false, with no
// store read, for nil and a custom app; false for an unrecorded or only
// pending tile; it never reads Pending; and a store that fails or blocks
// past the bound is held, with one WARN and no ERROR (F-1228-36).
func TestGrant_TC1228_51_Held(t *testing.T) {
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	t5, _ := h.bundleTile(poolTileT)
	edited := h.installCompose(poolTileT, t5.Compose+"# edited\n", 0)
	other := h.installCompose("other-tile", t5.Compose, 5)

	// A later catalog drops T.
	applyCatalog(t, h.cat, catalogOf(6, ordinaryTile("ordinary")))
	// Tile P's only version is pending: its record write fails, and keeps
	// failing, so no later fact records it.
	failInserts(t, h.store)
	applyCatalog(t, h.cat, catalogOf(7, poolTile("tile-p", "p", "7"), ordinaryTile("ordinary")))
	pBundle, _ := h.bundleTile("tile-p")
	pendingApp := h.installCompose("tile-p", pBundle.Compose, 7)
	if len(h.cat.PendingVersions("tile-p")) == 0 {
		t.Fatal("tile-p has no pending version")
	}

	var pendingCalls atomic.Int32
	pending := func(tile string) []catalogsync.RunnerPoolVersion {
		pendingCalls.Add(1)
		return h.cat.PendingVersions(tile)
	}
	spy := &spyBindings{BindingReader: h.store}
	g, err := NewGrant(GrantDeps{Bindings: spy, Pending: pending, Log: h.log.logger()})
	if err != nil {
		t.Fatal(err)
	}
	for label, a := range map[string]*apps.App{"nil": nil, "a custom app": h.installCompose("", t5.Compose, 0)} {
		if g.Held(a) {
			t.Errorf("TC-1228-51 %s is held", label)
		}
	}
	if n := spy.calls.Load(); n != 0 {
		t.Errorf("TC-1228-51 %d store reads for nil and a custom app, want 0", n)
	}
	for label, c := range map[string]struct {
		app  *apps.App
		want bool
	}{
		"an app of T at H1, after a catalog dropped T": {app, true},
		"an app of T at an edited hash, version 0":     {edited, true},
		"an app of U, which has no row":                {other, false},
		"an app of P, whose only version is pending":   {pendingApp, false},
	} {
		if got := g.Held(c.app); got != c.want {
			t.Errorf("TC-1228-51 %s: Held = %v, want %v", label, got, c.want)
		}
	}
	if n := pendingCalls.Load(); n != 0 {
		t.Errorf("TC-1228-51 Held read Pending %d times", n)
	}

	for name, s := range map[string]*spyBindings{"a store error": {fail: true}, "a store past the bound": {block: true}} {
		t.Run(name, func(t *testing.T) {
			log := newLogRec()
			g, err := NewGrant(GrantDeps{Bindings: s, Pending: pending, Log: log.logger()})
			if err != nil {
				t.Fatal(err)
			}
			g.bound = 50 * time.Millisecond
			if !g.Held(app) {
				t.Error("TC-1228-51 a failed read is not held")
			}
			recs := log.events("runnerpools.held_check_failed")
			if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
				t.Fatalf("TC-1228-51 held_check_failed records %d (want one, at WARN): %s", len(recs), log.text())
			}
			a := attrsOf(recs[0])
			if a["component"] != "runnerpools" || a["app_id"] != app.ID || a["tile_id"] != poolTileT || a["err"] == "" {
				t.Errorf("TC-1228-51 fields %v", a)
			}
			if strings.Contains(log.text(), "ERROR") {
				t.Errorf("TC-1228-51 an ERROR was logged: %s", log.text())
			}
		})
	}
}
