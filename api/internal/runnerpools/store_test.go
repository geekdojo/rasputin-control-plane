package runnerpools

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/proto"
	_ "modernc.org/sqlite"
)

// failInserts makes every INSERT into runner_pool_bindings abort, as a full
// or failing disk would, while the database still opens and reads.
func failInserts(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.db.Exec(`CREATE TRIGGER fail_bindings BEFORE INSERT ON runner_pool_bindings
        BEGIN SELECT RAISE(ABORT, 'injected write failure'); END`); err != nil {
		t.Fatal(err)
	}
}

func dropFailInserts(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.db.Exec(`DROP TRIGGER fail_bindings`); err != nil {
		t.Fatal(err)
	}
}

func columns(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

// TC-1228-27: (a) a rasputin.db with origin/main's tables and no pool tables
// opens and gains the three; (b) the settings and the bindings survive a
// close and reopen; (c) the database opens under origin/main's stores; (d)
// the columns hold only IDs, the architecture, integers, the reach JSON,
// tile IDs, compose hashes, the block JSON and timestamps.
func TestStore_TC1228_27_Persistence(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	// origin/main's stores write their tables first.
	a, err := apps.OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	probe, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(columns(t, probe, "runner_pools")); n != 0 {
		t.Fatalf("a pre-change database already has runner_pools")
	}
	_ = probe.Close()

	h := &harness{t: t, dbPath: path, stateD: t.TempDir(), log: newLogRec()}
	h.open(standardFloor())
	want := map[string][]string{
		"runner_pool_bindings": {"tile_id", "compose_sha256", "catalog_version", "runner_pool", "recorded_at"},
		"runner_pools":         {"pool_id", "app_id", "arch", "generation", "max_running", "reach", "created_at", "updated_at"},
		"runner_pool_members":  {"pool_id", "node_id", "added_at"},
	}
	for table, cols := range want {
		if got := columns(t, h.store.db, table); !slices.Equal(got, cols) {
			t.Errorf("TC-1228-27 (a)(d) %s columns = %v, want %v", table, got, cols)
		}
	}
	app := h.install(poolTileT)
	h.pool(app, 3)
	reach := DefaultReach()
	reach.Mesh, reach.MeshEntries = true, []string{"100.64.0.0/24:22"}
	if _, err := h.svc.SetReach(ctx, app.ID, reach, false); err != nil {
		t.Fatal(err)
	}
	before, _, _ := h.store.Pool(ctx, app.ID)
	bindBefore, _, _ := h.store.Binding(ctx, poolTileT, app.ComposeSHA256)
	_ = h.store.Close()

	again, err := OpenStore(ctx, path, time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	after, ok, err := again.Pool(ctx, app.ID)
	if err != nil || !ok || !reflect.DeepEqual(after, before) || after.Arch != "arm64" || after.MaxRunning != 3 {
		t.Errorf("TC-1228-27 (b) after reopen: %+v, %v, %v; want %+v", after, ok, err, before)
	}
	if b, ok, _ := again.Binding(ctx, poolTileT, app.ComposeSHA256); !ok || !reflect.DeepEqual(b, bindBefore) {
		t.Errorf("TC-1228-27 (b) binding after reopen: %+v, %v; want %+v", b, ok, bindBefore)
	}
	// (c) origin/main's stores open the database this change wrote.
	if s, err := apps.OpenStore(ctx, path); err != nil {
		t.Errorf("TC-1228-27 (c) apps.OpenStore: %v", err)
	} else {
		_ = s.Close()
	}
	if s, err := inventory.OpenStore(ctx, path); err != nil {
		t.Errorf("TC-1228-27 (c) inventory.OpenStore: %v", err)
	} else {
		_ = s.Close()
	}
}

// TC-1228-35 (the store half): the recorded hash is the one the install
// handler stores for an app of T; a second record of the same (T, hash)
// keeps the first version and block; and the only INSERT into
// runner_pool_bindings in the api is RecordRunnerPoolVersions.
func TestStore_TC1228_35_RecordedHashAndFirstVersionKept(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	b, ok, err := h.store.Binding(ctx, poolTileT, app.ComposeSHA256)
	if err != nil || !ok || b.CatalogVersion != 5 {
		t.Fatalf("TC-1228-35 the installed app's hash %s has no v5 row: %+v, %v, %v", app.ComposeSHA256, b, ok, err)
	}
	if app.ComposeSHA256 == apps.ComposeHash("") {
		t.Fatal("TC-1228-35 the installed app's hash is the empty compose's")
	}
	t5, _ := h.bundleTile(poolTileT)
	again := catalogsync.RunnerPoolVersion{TileID: poolTileT, Compose: t5.Compose, CatalogVersion: 6, RunnerPool: *poolTile(poolTileT, "x", "9").Tile.RunnerPool}
	if err := h.store.RecordRunnerPoolVersions(ctx, []catalogsync.RunnerPoolVersion{again}); err != nil {
		t.Fatal(err)
	}
	if b2, _, _ := h.store.Binding(ctx, poolTileT, app.ComposeSHA256); !reflect.DeepEqual(b2, b) {
		t.Errorf("TC-1228-35 a second record changed the row: %+v, want %+v", b2, b)
	}
	if n := h.bindingCount(); n != 1 {
		t.Errorf("TC-1228-35 %d rows, want 1", n)
	}

	// The only INSERT into runner_pool_bindings in the api's code.
	var writers []string
	root := filepath.Join("..", "..")
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "INSERT") && strings.Contains(line, "runner_pool_bindings") {
				writers = append(writers, filepath.ToSlash(p))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(writers, []string{"../../internal/runnerpools/store.go"}) {
		t.Errorf("TC-1228-35 INSERTs into runner_pool_bindings: %v, want store.go's one", writers)
	}
}

// TC-1228-28 (recording): a new row is logged once at INFO with tile_id,
// compose_sha256 and catalog_version; a re-record logs nothing new; a failed
// write is logged once at ERROR per fact, with catalog_versions and err.
func TestStore_TC1228_28_RecordingLogs(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	recs := h.log.events("runnerpools.binding_recorded")
	if len(recs) != 1 || recs[0].Level != slog.LevelInfo {
		t.Fatalf("TC-1228-28 %d binding_recorded records, want one at INFO", len(recs))
	}
	t5, _ := h.bundleTile(poolTileT)
	a := attrsOf(recs[0])
	if a["tile_id"] != poolTileT || a["compose_sha256"] != apps.ComposeHash(t5.Compose) || a["catalog_version"] != "5" {
		t.Errorf("TC-1228-28 binding_recorded attrs %v", a)
	}
	// A fresh New over the same state (a restart) re-records nothing new.
	if _, err := catalogsync.New(h.stateD, acceptAll{}, standardFloor(), h.store); err != nil {
		t.Fatal(err)
	}
	if n := len(h.log.events("runnerpools.binding_recorded")); n != 1 {
		t.Errorf("TC-1228-28 a re-record logged %d binding_recorded records, want still 1", n)
	}

	failInserts(t, h.store)
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))
	fails := h.log.events("runnerpools.record_failed")
	if len(fails) != 1 || fails[0].Level != slog.LevelError {
		t.Fatalf("TC-1228-28 %d record_failed records after one Apply, want one at ERROR", len(fails))
	}
	if a := attrsOf(fails[0]); a["catalog_versions"] != "6" || !strings.Contains(a["err"], "injected write failure") {
		t.Errorf("TC-1228-28 record_failed attrs %v", a)
	}
	// The deploy fact: one more ERROR.
	h.cat.RetryPending(ctx, poolTileT)
	if n := len(h.log.events("runnerpools.record_failed")); n != 2 {
		t.Errorf("TC-1228-28 %d record_failed records after a deploy retry, want 2", n)
	}
	// A deploy of a tile with nothing pending tries nothing.
	h.cat.RetryPending(ctx, "ordinary")
	if n := len(h.log.events("runnerpools.record_failed")); n != 2 {
		t.Errorf("TC-1228-28 a retry of a tile with nothing pending logged; %d records", n)
	}
}

// TC-1228-42 (the runnerpools half): a real Store whose INSERT aborts. The
// api starts, the catalog goes into effect, an app without the pool is
// unaffected, only the pending coordinator is refused, with the pending
// reason, nothing retries on a timer, and each fact records the pending
// versions.
func TestStore_TC1228_42_FailedRecordNeverStopsTheAPI(t *testing.T) {
	ctx := context.Background()
	floor := standardFloor()
	// setUp builds the state of (d): v5 and v6 pending, a T coordinator and
	// an ordinary app installed from v6.
	setUp := func(t *testing.T) (*harness, *apps.App, *apps.App) {
		h := &harness{t: t, dbPath: filepath.Join(t.TempDir(), "rasputin.db"), stateD: t.TempDir(), log: newLogRec()}
		// The trigger is in place before the first New: open the store,
		// add it, then build everything over that store.
		s, err := OpenStore(ctx, h.dbPath, time.Now, h.log.logger())
		if err != nil {
			t.Fatal(err)
		}
		failInserts(t, s)
		_ = s.Close()
		h.open(floor) // (a) New returns a store and no error.
		if v := h.cat.Current().Version; v != 5 {
			t.Fatalf("TC-1228-42 (a) v%d in effect, want 5", v)
		}
		fails := h.log.events("runnerpools.record_failed")
		if len(fails) != 1 || attrsOf(fails[0])["catalog_versions"] != "5" {
			t.Fatalf("TC-1228-42 (a) %d record_failed records, want one naming v5", len(fails))
		}
		v6 := catalogOf(6, poolTile(poolTileT, "v6", "6"), ordinaryTile("ordinary"))
		applyCatalog(t, h.cat, v6) // (b)
		return h, h.install(poolTileT), h.install("ordinary")
	}

	t.Run("(a)-(e)", func(t *testing.T) {
		h, coord, ordinary := setUp(t)
		if v := h.cat.Current().Version; v != 6 {
			t.Errorf("TC-1228-42 (b) v%d in effect, want 6", v)
		}
		if _, _, note := h.cat.State(); note != "" {
			t.Errorf("TC-1228-42 (b) State() note %q, want none", note)
		}
		pending, err := os.ReadFile(filepath.Join(h.stateD, "catalog", "runner-pool-pending"))
		if err != nil || string(pending) != "5\n6\n" {
			t.Errorf("TC-1228-42 (b) pending file %q, %v; want 5 and 6", pending, err)
		}
		fails := h.log.events("runnerpools.record_failed")
		if len(fails) != 2 || !strings.Contains(attrsOf(fails[1])["catalog_versions"], "6") {
			t.Errorf("TC-1228-42 (b) %d record_failed records, want a second naming v6", len(fails))
		}
		// (c) the ordinary app is not granted and its grant is untouched.
		identity, err := apps.NewAppIdentity(nil, noIssuer{})
		if err != nil {
			t.Fatal(err)
		}
		identity, err = identity.WithGrant(h.grant.Granted, h.grant.Held, h.cat.RetryPending)
		if err != nil {
			t.Fatal(err)
		}
		if identity.Granted(ordinary) {
			t.Error("TC-1228-42 (c) the ordinary app is granted, so its push would carry Relay")
		}
		// (d) only the coordinator's pool operations are refused, with the
		// pending reason.
		_, err = h.grant.Check(ctx, coord)
		var gr *GrantRefusal
		if !errors.Is(err, ErrRecordPending) || !errors.As(err, &gr) || gr.Reason == reasonNotRecorded {
			t.Fatalf("TC-1228-42 (d) Check = %v, want ErrRecordPending with its own reason", err)
		}
	})

	t.Run("(d) refusals", func(t *testing.T) {
		h, coord, _ := setUp(t)
		if _, err := h.svc.SetMembers(ctx, coord.ID, "arm64", []string{armNodeA}); err == nil {
			t.Error("TC-1228-42 (d) set_members created a pool for a pending coordinator")
		}
		if h.poolCount() != 0 {
			t.Error("TC-1228-42 (d) a pool row was created")
		}
		if h.grant.Granted(coord) {
			t.Error("TC-1228-42 (d) the pending coordinator is granted")
		}
		// (e) no timer: re-fetches of v6 make no recorder call.
		before := len(h.log.events("runnerpools.record_failed"))
		for range 3 {
			_ = applyCatalogErr(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6"), ordinaryTile("ordinary")))
		}
		if n := len(h.log.events("runnerpools.record_failed")); n != before {
			t.Errorf("TC-1228-42 (e) re-fetches of v6 logged %d more failures", n-before)
		}
	})

	// (f) facts try again, each from (d), with the trigger dropped.
	facts := map[string]func(t *testing.T, h *harness){
		"a deploy of the coordinator": func(t *testing.T, h *harness) { h.cat.RetryPending(ctx, poolTileT) },
		"an Apply of v7": func(t *testing.T, h *harness) {
			applyCatalog(t, h.cat, catalogOf(7, poolTile(poolTileT, "v7", "7"), ordinaryTile("ordinary")))
		},
		"an api restart": func(t *testing.T, h *harness) {
			cs, err := catalogsync.New(h.stateD, acceptAll{}, floor, h.store)
			if err != nil {
				t.Fatal(err)
			}
			h.cat = cs
			if h.grant, err = NewGrant(GrantDeps{Bindings: h.store, Pending: cs.PendingVersions, Log: h.log.logger()}); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, fact := range facts {
		t.Run("(f) "+name, func(t *testing.T) {
			h, coord, _ := setUp(t)
			dropFailInserts(t, h.store)
			fact(t, h)
			b, ok, err := h.store.Binding(ctx, poolTileT, coord.ComposeSHA256)
			if err != nil || !ok || b.CatalogVersion != 6 || b.Worker.Image != worker("6").Image {
				t.Errorf("TC-1228-42 (f) (T, H6) = %+v, %v, %v; want v6's row", b, ok, err)
			}
			if p := h.cat.PendingVersions(poolTileT); len(p) != 0 {
				t.Errorf("TC-1228-42 (f) still pending: %v", p)
			}
			if _, err := os.Stat(filepath.Join(h.stateD, "catalog", "runner-pool-pending")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("TC-1228-42 (f) the pending file is still there: %v", err)
			}
			if name == "an Apply of v7" {
				h7 := apps.ComposeHash(poolTile(poolTileT, "v7", "7").Compose)
				if b, ok, _ := h.store.Binding(ctx, poolTileT, h7); !ok || b.CatalogVersion != 7 {
					t.Errorf("TC-1228-42 (f) (T, H7) = %+v, %v; want v7's row", b, ok)
				}
			}
			if got, err := h.grant.Check(ctx, coord); err != nil || got.CatalogVersion != 6 {
				t.Errorf("TC-1228-42 (f) the coordinator: %+v, %v; want granted with v6's binding", got, err)
			}
		})
	}
}

// noIssuer is an identity issuer for a test that only reads Granted.
type noIssuer struct{}

func (noIssuer) Issue(context.Context, *apps.App) error  { return nil }
func (noIssuer) Revoke(context.Context, *apps.App) error { return nil }

// OpenStore refuses a nil clock or logger.
func TestStore_OpenRefusesNil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rasputin.db")
	if _, err := OpenStore(context.Background(), path, nil, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("OpenStore with no clock: no error")
	}
	if _, err := OpenStore(context.Background(), path, time.Now, nil); err == nil {
		t.Error("OpenStore with no logger: no error")
	}
}

// A new pool's reach reads back as the default, lists empty, never null.
func TestStore_DefaultReach(t *testing.T) {
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	p := h.pool(app, 0)
	if !reflect.DeepEqual(p.Reach, DefaultReach()) || p.Reach.EgressMode != proto.RunnerEgressGitHub || p.Generation != 1 {
		t.Errorf("a new pool = %+v, want the default reach at generation 1", p)
	}
}
