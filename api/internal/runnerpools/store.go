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
	"sync"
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
// runner_pool_reservations is the reservation ledger
// (geekdojo/geekdojo-brain#1229): one row per attempt, from Reserve until the
// row is deleted. Only a row with node_clean = 0 holds its board, and the
// partial unique index allows one such row per board across every pool; a
// freed row is kept until GitHub stops counting its runner, and still counts
// against the pool's limit. runner_pool_node_generations is each board's
// last node generation, and runner_pool_ledger_seq the one sequence number
// every row change bumps. The admission is the worker admission's JSON,
// which carries the pool's reach entries but no secret.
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
CREATE TABLE IF NOT EXISTS runner_pool_reservations (
    attempt_id      TEXT    PRIMARY KEY,
    pool_id         TEXT    NOT NULL,
    app_id          TEXT    NOT NULL,
    node_id         TEXT    NOT NULL,
    target_key      TEXT    NOT NULL,
    phase           TEXT    NOT NULL,
    refusal_code    TEXT    NOT NULL DEFAULT '',
    correlation_id  TEXT    NOT NULL DEFAULT '',
    node_clean      INTEGER NOT NULL DEFAULT 0,
    cleanup_job_id  TEXT    NOT NULL DEFAULT '',
    stop_requested  INTEGER NOT NULL DEFAULT 0,
    generation      INTEGER NOT NULL,
    node_generation INTEGER NOT NULL,
    compose_sha256  TEXT    NOT NULL,
    admission       TEXT    NOT NULL,
    job_id          TEXT    NOT NULL DEFAULT '',
    runner_id       INTEGER NOT NULL DEFAULT 0,
    scale_set_id    INTEGER NOT NULL DEFAULT 0,
    exit_code       INTEGER,
    oom_killed      INTEGER NOT NULL DEFAULT 0,
    refusal_reason  TEXT    NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS runner_pool_reservations_one_unfreed
    ON runner_pool_reservations (node_id) WHERE node_clean = 0;
CREATE INDEX IF NOT EXISTS runner_pool_reservations_by_pool ON runner_pool_reservations (pool_id);
CREATE TABLE IF NOT EXISTS runner_pool_node_generations (
    node_id    TEXT    PRIMARY KEY,
    generation INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS runner_pool_ledger_seq (
    id  INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL
);
INSERT OR IGNORE INTO runner_pool_ledger_seq (id, seq) VALUES (1, 0);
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

// Store is the pool settings, the recorded runner-pool versions and the
// reservation ledger's tables. note is the ledger's change notifier.
type Store struct {
	db   *sql.DB
	now  func() time.Time
	log  *slog.Logger
	note *notifier
}

// notifier is the ledger's change notifier: changed is a channel closed at
// the next signal, so a waiter that takes it before reading its facts never
// misses a change made after that read.
type notifier struct {
	mu sync.Mutex
	ch chan struct{}
}

func newNotifier() *notifier { return &notifier{ch: make(chan struct{})} }

func (n *notifier) changed() <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ch
}

func (n *notifier) signal() {
	n.mu.Lock()
	defer n.mu.Unlock()
	close(n.ch)
	n.ch = make(chan struct{})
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
	return &Store{db: db, now: now, log: log, note: newNotifier()}, nil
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

// PoolRef is one pool as "what runs here" names it: its ID, its app and its
// boards.
type PoolRef struct {
	PoolID  string
	AppID   string
	Members []string
}

// Pools is every pool, with its members, in pool ID order.
func (s *Store) Pools(ctx context.Context) ([]PoolRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.pool_id, p.app_id, m.node_id FROM runner_pools p
        LEFT JOIN runner_pool_members m ON m.pool_id = p.pool_id ORDER BY p.pool_id, m.node_id`)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: list pools: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []PoolRef
	for rows.Next() {
		var pid, aid string
		var node sql.NullString
		if err := rows.Scan(&pid, &aid, &node); err != nil {
			return nil, fmt.Errorf("runnerpools: list pools: %w", err)
		}
		if len(out) == 0 || out[len(out)-1].PoolID != pid {
			out = append(out, PoolRef{PoolID: pid, AppID: aid})
		}
		if node.Valid {
			out[len(out)-1].Members = append(out[len(out)-1].Members, node.String)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("runnerpools: list pools: %w", err)
	}
	return out, nil
}

// boardUse is the one read of every board's unfreed row that is past
// reserved (at most one per board, by the partial unique index), by board.
func (s *Store) boardUse(ctx context.Context, q querier) (map[string]BoardUse, error) {
	rows, err := queryRows(ctx, q, rowsUnfreed)
	if err != nil {
		return nil, err
	}
	out := map[string]BoardUse{}
	for _, r := range rows {
		if r.Phase == proto.RunnerPoolPhaseReserved {
			continue
		}
		out[r.NodeID] = BoardUse{PoolID: r.PoolID, AppID: r.AppID, AttemptID: r.AttemptID, Phase: r.Phase,
			RefusalCode: r.RefusalCode, CorrelationID: r.CorrelationID}
	}
	return out, nil
}

// freeIdle deletes, in one IMMEDIATE transaction, every reserved row on
// nodes, and reads their use. It answers the use, the rows it deleted and
// the seq after them (seq bumped and the notifier signalled only when it
// deleted one).
func (s *Store) freeIdle(ctx context.Context, nodes []string) (map[string]BoardUse, []resRow, uint64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("runnerpools: hold: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	unfreed, err := unfreedByNode(ctx, tx)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("runnerpools: hold: %w", err)
	}
	use := map[string]BoardUse{}
	var freed []resRow
	for _, n := range nodes {
		r, ok := unfreed[n]
		switch {
		case !ok:
		case r.Phase == proto.RunnerPoolPhaseReserved:
			if _, err := tx.ExecContext(ctx, `DELETE FROM runner_pool_reservations WHERE attempt_id = ?`, r.AttemptID); err != nil {
				return nil, nil, 0, fmt.Errorf("runnerpools: hold: %w", err)
			}
			freed = append(freed, r)
		default:
			use[n] = BoardUse{PoolID: r.PoolID, AppID: r.AppID, AttemptID: r.AttemptID, Phase: r.Phase,
				RefusalCode: r.RefusalCode, CorrelationID: r.CorrelationID}
		}
	}
	if len(freed) == 0 {
		return use, nil, 0, nil
	}
	seq, err := bumpSeq(ctx, tx)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("runnerpools: hold: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, 0, fmt.Errorf("runnerpools: hold: %w", err)
	}
	s.note.signal()
	return use, freed, seq, nil
}
