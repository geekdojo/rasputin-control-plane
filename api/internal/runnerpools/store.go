package runnerpools

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// schema is the pool settings and the recorded runner-pool versions, in
// rasputin.db. Nothing here is secret: IDs, an architecture, integers, the
// reach's JSON, tile IDs, compose hashes, the signed RunnerPool block's JSON
// and timestamps (Unix seconds).
//
// runner_pool_bindings holds one row per (tile, compose hash) a catalog this
// control plane put into effect carried as an Available runner-pool tile:
// the first catalog version it was seen in and that version's block. A row
// is a fact about a signed catalog, never a claim an app makes, and the only
// INSERT is RecordRunnerPoolVersions, whose one caller is catalogsync.
const schema = `
CREATE TABLE IF NOT EXISTS runner_pool_bindings (
    tile_id         TEXT    NOT NULL,
    compose_sha256  TEXT    NOT NULL,
    catalog_version INTEGER NOT NULL,
    runner_pool     TEXT    NOT NULL,
    recorded_at     INTEGER NOT NULL,
    PRIMARY KEY (tile_id, compose_sha256)
);
CREATE TABLE IF NOT EXISTS runner_pools (
    pool_id     TEXT    PRIMARY KEY,
    app_id      TEXT    NOT NULL UNIQUE,
    arch        TEXT    NOT NULL,
    generation  INTEGER NOT NULL,
    max_running INTEGER NOT NULL DEFAULT 0,
    reach       TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS runner_pool_members (
    pool_id  TEXT    NOT NULL,
    node_id  TEXT    NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (pool_id, node_id)
);
`

// The store's refusals.
var (
	// ErrNoPool: the app has no pool yet.
	ErrNoPool = errors.New("runnerpools: the app has no runner pool")
	// ErrArchFixed: SetMembers named another architecture than the pool's.
	ErrArchFixed = errors.New("runnerpools: the pool's architecture is fixed")
)

// Pool is one app's pool settings.
type Pool struct {
	ID         string
	AppID      string
	Arch       string
	Generation uint64
	MaxRunning int
	Reach      proto.RunnerWorkerReach
	Members    []string
}

// DefaultReach is a new pool's reach: every switch off, no entries, and the
// github egress mode.
func DefaultReach() proto.RunnerWorkerReach {
	return proto.RunnerWorkerReach{HomeEntries: []string{}, MeshEntries: []string{}, EgressEntries: []string{}, EgressMode: proto.RunnerEgressGitHub}
}

// Store is the pool settings and the recorded runner-pool versions.
type Store struct {
	db  *sql.DB
	now func() time.Time
	log *slog.Logger
}

var _ catalogsync.BindingRecorder = (*Store)(nil)

// OpenStore opens dbPath and creates the tables when they are missing. now is
// the recorded rows' clock; log receives the recording records.
func OpenStore(ctx context.Context, dbPath string, now func() time.Time, log *slog.Logger) (*Store, error) {
	if now == nil || log == nil {
		return nil, errors.New("runnerpools: OpenStore: now and log are required")
	}
	db, err := dbutil.Open(ctx, dbPath, schema, "runnerpools")
	if err != nil {
		return nil, err
	}
	return &Store{db: db, now: now, log: log}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// RecordRunnerPoolVersions records vs in one transaction: each (tile, compose
// hash) not recorded yet, with its catalog version and block. A row already
// there keeps its first version and block. Each new row is logged at INFO;
// a failure is logged once at ERROR, with the catalog versions and the
// cause, and returned, so catalogsync keeps the versions pending.
func (s *Store) RecordRunnerPoolVersions(ctx context.Context, vs []catalogsync.RunnerPoolVersion) error {
	added, err := s.record(ctx, vs)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "runner-pool versions could not be recorded; their pools stay off until a later fact records them",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.record_failed"),
			slog.String("catalog_versions", catalogVersions(vs)),
			slog.String("err", err.Error()))
		return err
	}
	for _, v := range added {
		s.log.LogAttrs(ctx, slog.LevelInfo, "runner-pool version recorded",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.binding_recorded"),
			slog.String("tile_id", v.TileID),
			slog.String("compose_sha256", apps.ComposeHash(v.Compose)),
			slog.Int("catalog_version", v.CatalogVersion))
	}
	return nil
}

func (s *Store) record(ctx context.Context, vs []catalogsync.RunnerPoolVersion) ([]catalogsync.RunnerPoolVersion, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: record: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var added []catalogsync.RunnerPoolVersion
	now := s.now().Unix()
	for _, v := range vs {
		block, err := json.Marshal(v.RunnerPool)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: record %s: %w", v.TileID, err)
		}
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO runner_pool_bindings
            (tile_id, compose_sha256, catalog_version, runner_pool, recorded_at) VALUES (?, ?, ?, ?, ?)`,
			v.TileID, apps.ComposeHash(v.Compose), v.CatalogVersion, string(block), now)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: record %s v%d: %w", v.TileID, v.CatalogVersion, err)
		}
		if n, err := res.RowsAffected(); err == nil && n == 1 {
			added = append(added, v)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("runnerpools: record: %w", err)
	}
	return added, nil
}

// catalogVersions is vs' distinct catalog versions, ascending, comma-separated.
func catalogVersions(vs []catalogsync.RunnerPoolVersion) string {
	var ns []int
	for _, v := range vs {
		if !slices.Contains(ns, v.CatalogVersion) {
			ns = append(ns, v.CatalogVersion)
		}
	}
	slices.Sort(ns)
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = strconv.Itoa(n)
	}
	return strings.Join(out, ",")
}

// Binding is the recorded version at (tileID, hash); ok is false when there
// is none.
func (s *Store) Binding(ctx context.Context, tileID, hash string) (Binding, bool, error) {
	var version int
	var block string
	err := s.db.QueryRowContext(ctx, `SELECT catalog_version, runner_pool FROM runner_pool_bindings
        WHERE tile_id = ? AND compose_sha256 = ?`, tileID, hash).Scan(&version, &block)
	if errors.Is(err, sql.ErrNoRows) {
		return Binding{}, false, nil
	}
	if err != nil {
		return Binding{}, false, fmt.Errorf("runnerpools: read binding: %w", err)
	}
	var rp tileschema.RunnerPool
	if err := json.Unmarshal([]byte(block), &rp); err != nil {
		return Binding{}, false, fmt.Errorf("runnerpools: read binding %s: %w", tileID, err)
	}
	return Binding{ComposeSHA256: hash, CatalogVersion: version, Worker: rp.Worker}, true, nil
}

// TileRecorded reports whether tileID has any recorded runner-pool version.
// Records are never deleted, so once true it stays true: a tile withdrawn
// from the catalog, or an app whose compose was edited, is still recorded.
func (s *Store) TileRecorded(ctx context.Context, tileID string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM runner_pool_bindings WHERE tile_id = ? LIMIT 1`, tileID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("runnerpools: read whether tile %s is recorded: %w", tileID, err)
	}
	return true, nil
}

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Pool is appID's pool; ok is false when it has none.
func (s *Store) Pool(ctx context.Context, appID string) (Pool, bool, error) {
	p, ok, err := readPool(ctx, s.db, poolByAppID, appID)
	if err != nil {
		return Pool{}, false, fmt.Errorf("runnerpools: read the pool of %s: %w", appID, err)
	}
	return p, ok, nil
}

// The two pool lookups, each a complete literal statement (SEC-INPUT).
const (
	poolByAppID  = `SELECT pool_id, app_id, arch, generation, max_running, reach FROM runner_pools WHERE app_id = ?`
	poolByPoolID = `SELECT pool_id, app_id, arch, generation, max_running, reach FROM runner_pools WHERE pool_id = ?`
)

// readPool reads the pool query (poolByAppID or poolByPoolID) finds for arg.
func readPool(ctx context.Context, q querier, query, arg string) (Pool, bool, error) {
	var p Pool
	var reach string
	err := q.QueryRowContext(ctx, query, arg).
		Scan(&p.ID, &p.AppID, &p.Arch, &p.Generation, &p.MaxRunning, &reach)
	if errors.Is(err, sql.ErrNoRows) {
		return Pool{}, false, nil
	}
	if err != nil {
		return Pool{}, false, err
	}
	if err := json.Unmarshal([]byte(reach), &p.Reach); err != nil {
		return Pool{}, false, fmt.Errorf("the pool's reach: %w", err)
	}
	p.Reach = normalReach(p.Reach)
	rows, err := q.QueryContext(ctx, `SELECT node_id FROM runner_pool_members WHERE pool_id = ? ORDER BY node_id`, p.ID)
	if err != nil {
		return Pool{}, false, err
	}
	defer func() { _ = rows.Close() }()
	p.Members = []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return Pool{}, false, err
		}
		p.Members = append(p.Members, n)
	}
	return p, true, rows.Err()
}

// normalReach gives r's nil lists as empty ones, so a reach reads the same
// whether it was stored with none or with an empty list.
func normalReach(r proto.RunnerWorkerReach) proto.RunnerWorkerReach {
	for _, l := range []*[]string{&r.HomeEntries, &r.MeshEntries, &r.EgressEntries} {
		if *l == nil {
			*l = []string{}
		}
	}
	return r
}

// SetMembers replaces appID's members, adding 1 to the generation in the same
// transaction. An app with no pool gets one, as newPoolID with arch at
// generation 1 and the default reach and limit: the only way a pool is
// created. An existing pool's arch never changes (ErrArchFixed).
func (s *Store) SetMembers(ctx context.Context, appID, newPoolID, arch string, members []string, now time.Time) (Pool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Pool{}, fmt.Errorf("runnerpools: set members: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	p, ok, err := readPool(ctx, tx, poolByAppID, appID)
	if err != nil {
		return Pool{}, fmt.Errorf("runnerpools: set members: %w", err)
	}
	at := now.Unix()
	switch {
	case !ok:
		reach, _ := json.Marshal(DefaultReach())
		if _, err := tx.ExecContext(ctx, `INSERT INTO runner_pools (pool_id, app_id, arch, generation, max_running, reach, created_at, updated_at)
            VALUES (?, ?, ?, 1, 0, ?, ?, ?)`, newPoolID, appID, arch, string(reach), at, at); err != nil {
			return Pool{}, fmt.Errorf("runnerpools: create the pool of %s: %w", appID, err)
		}
		p = Pool{ID: newPoolID, AppID: appID, Arch: arch, Generation: 1, Reach: DefaultReach()}
	case p.Arch != arch:
		return Pool{}, ErrArchFixed
	default:
		if _, err := tx.ExecContext(ctx, `UPDATE runner_pools SET generation = generation + 1, updated_at = ? WHERE pool_id = ?`, at, p.ID); err != nil {
			return Pool{}, fmt.Errorf("runnerpools: set members: %w", err)
		}
		p.Generation++
		if _, err := tx.ExecContext(ctx, `DELETE FROM runner_pool_members WHERE pool_id = ?`, p.ID); err != nil {
			return Pool{}, fmt.Errorf("runnerpools: set members: %w", err)
		}
	}
	for _, n := range members {
		if _, err := tx.ExecContext(ctx, `INSERT INTO runner_pool_members (pool_id, node_id, added_at) VALUES (?, ?, ?)`, p.ID, n, at); err != nil {
			return Pool{}, fmt.Errorf("runnerpools: set members: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return Pool{}, fmt.Errorf("runnerpools: set members: %w", err)
	}
	p.Members = slices.Sorted(slices.Values(members))
	if p.Members == nil {
		p.Members = []string{}
	}
	return p, nil
}

// SetReach replaces appID's reach, adding 1 to the generation in the same
// statement, and returns the new generation. ErrNoPool when it has none.
func (s *Store) SetReach(ctx context.Context, appID string, reach proto.RunnerWorkerReach, now time.Time) (uint64, error) {
	b, err := json.Marshal(normalReach(reach))
	if err != nil {
		return 0, fmt.Errorf("runnerpools: set reach: %w", err)
	}
	return s.update(ctx, appID, `UPDATE runner_pools SET reach = ?, generation = generation + 1, updated_at = ?
        WHERE app_id = ? RETURNING generation`, string(b), now)
}

// SetMaxRunning replaces appID's running-job limit, adding 1 to the
// generation in the same statement, and returns the new generation.
// ErrNoPool when it has none.
func (s *Store) SetMaxRunning(ctx context.Context, appID string, n int, now time.Time) (uint64, error) {
	return s.update(ctx, appID, `UPDATE runner_pools SET max_running = ?, generation = generation + 1, updated_at = ?
        WHERE app_id = ? RETURNING generation`, n, now)
}

// update runs stmt, a complete literal UPDATE whose placeholders are the new
// value, the time and appID, in that order, and returns the new generation.
func (s *Store) update(ctx context.Context, appID, stmt string, v any, now time.Time) (uint64, error) {
	var gen uint64
	err := s.db.QueryRowContext(ctx, stmt, v, now.Unix(), appID).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNoPool
	}
	if err != nil {
		return 0, fmt.Errorf("runnerpools: update the pool of %s: %w", appID, err)
	}
	return gen, nil
}

// Snapshot is poolID's settings, read in one read transaction. Binding is
// left for the service, which adds the checked one.
func (s *Store) Snapshot(ctx context.Context, poolID string) (Settings, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Settings{}, fmt.Errorf("runnerpools: snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	p, ok, err := readPool(ctx, tx, poolByPoolID, poolID)
	if err != nil {
		return Settings{}, fmt.Errorf("runnerpools: snapshot: %w", err)
	}
	if !ok {
		return Settings{}, ErrNoPool
	}
	return Settings{PoolID: p.ID, Arch: p.Arch, Generation: p.Generation, Members: p.Members, Reach: p.Reach, Limit: p.MaxRunning}, nil
}
