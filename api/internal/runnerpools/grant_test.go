package runnerpools

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// TC-1228-01: Check grants an app of T at a recorded compose with that
// version's binding, unchanged by anything the catalog in effect later says
// about T, and refuses every other app with ErrNotRunnerPool and a reason.
// A store error is not granted and is logged at ERROR.
func TestGrant_TC1228_01_Check(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	t5, _ := h.bundleTile(poolTileT)
	want := Binding{ComposeSHA256: apps.ComposeHash(t5.Compose), CatalogVersion: 5, Worker: worker("5")}

	check := func(label string) {
		t.Helper()
		b, err := h.grant.Check(ctx, app)
		if err != nil || b.ComposeSHA256 != want.ComposeSHA256 || b.CatalogVersion != want.CatalogVersion || b.Worker.Image != want.Worker.Image {
			t.Errorf("TC-1228-01 %s: Check = %+v, %v; want %+v", label, b, err, want)
		}
	}
	check("as installed")
	newer := poolTile(poolTileT, "v6", "6")
	applyCatalog(t, h.cat, catalogOf(6, newer))
	check("after T moves to a newer compose")
	applyCatalog(t, h.cat, catalogOf(7, ordinaryTile("ordinary")))
	check("after T is dropped")
	preview := poolTile(poolTileT, "v8", "8")
	preview.Tile.Status = tileschema.StatusPreview
	applyCatalog(t, h.cat, catalogOf(8, preview))
	check("after T is preview")
	blockless := ordinaryTile(poolTileT)
	applyCatalog(t, h.cat, catalogOf(9, blockless))
	check("after T has no block")

	refused := map[string]*apps.App{
		"a custom app holding H1":          h.installCompose("", t5.Compose, 0),
		"an app of T at catalog version 0": h.installCompose(poolTileT, t5.Compose, 0),
		"an app of U sharing T's compose":  h.installCompose("other-tile", t5.Compose, 5),
		"an app of T at a block-less hash": h.installCompose(poolTileT, blockless.Compose, 9),
		"an app of T at a preview hash":    h.installCompose(poolTileT, preview.Compose, 8),
		"an app of T at a hand-edited one": h.installCompose(poolTileT, t5.Compose+"# edited\n", 5),
	}
	for label, a := range refused {
		_, err := h.grant.Check(ctx, a)
		var gr *GrantRefusal
		if !errors.Is(err, ErrNotRunnerPool) || !errors.As(err, &gr) || !strings.HasSuffix(gr.Reason, ".") {
			t.Errorf("TC-1228-01 %s: Check = %v, want ErrNotRunnerPool with a sentence", label, err)
		}
		if h.grant.Granted(a) {
			t.Errorf("TC-1228-01 %s: Granted is true", label)
		}
	}

	// A store error: not granted, one ERROR record.
	broken, err := NewGrant(GrantDeps{Bindings: failingBindings{}, Pending: h.cat.PendingVersions, Log: h.log.logger()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broken.Check(ctx, app); err == nil || errors.Is(err, ErrNotRunnerPool) {
		t.Errorf("TC-1228-01 a store error: Check = %v, want the store error", err)
	}
	if broken.Granted(app) {
		t.Error("TC-1228-01 a store error granted the app")
	}
	recs := h.log.events("runnerpools.grant_failed")
	if len(recs) != 2 || recs[0].Level != slog.LevelError {
		t.Errorf("TC-1228-01 %d grant_failed records (want one per Check, at ERROR)", len(recs))
	}
}

type failingBindings struct{}

func (failingBindings) Binding(context.Context, string, string) (Binding, bool, error) {
	return Binding{}, false, errors.New("disk I/O error")
}

func (failingBindings) TileRecorded(context.Context, string) (bool, error) {
	return false, errors.New("disk I/O error")
}

// NewGrant refuses a nil dependency.
func TestGrant_NewRefusesNil(t *testing.T) {
	pending := func(string) []catalogsync.RunnerPoolVersion { return nil }
	log := slog.New(slog.DiscardHandler)
	for name, d := range map[string]GrantDeps{
		"bindings": {Pending: pending, Log: log},
		"pending":  {Bindings: failingBindings{}, Log: log},
		"log":      {Bindings: failingBindings{}, Pending: pending},
	} {
		if _, err := NewGrant(d); err == nil {
			t.Errorf("NewGrant with no %s: no error", name)
		}
	}
}

// F-1228-28: a pending version refuses with its own sentence, which names the
// version, the three facts that save the record again, and that the pool
// turns on at the app's next deploy.
func TestGrant_PendingReason(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, catalogOf(5, ordinaryTile("ordinary")))
	failInserts(t, h.store)
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))
	app := h.install(poolTileT)
	_, err := h.grant.Check(ctx, app)
	var gr *GrantRefusal
	if !errors.Is(err, ErrRecordPending) || !errors.As(err, &gr) {
		t.Fatalf("Check = %v, want ErrRecordPending", err)
	}
	for _, want := range []string{"catalog v6", "when the control plane restarts", "when a newer catalog is put into effect", "when you deploy this app", "the pool turns on at this app's next deploy"} {
		if !strings.Contains(gr.Reason, want) {
			t.Errorf("the pending reason %q does not say %q", gr.Reason, want)
		}
	}
	if gr.Reason == reasonNotRecorded {
		t.Error("the pending reason is the upgrade sentence")
	}
}
