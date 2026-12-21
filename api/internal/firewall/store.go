package firewall

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Store is the SQLite-backed ledger for firewall intents and per-node state.
type Store struct {
	db *sql.DB
}

func OpenStore(ctx context.Context, path string) (*Store, error) {
	db, err := dbutil.Open(ctx, path, schema, "firewall")
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	// A failed move is logged, not fatal: the row keeps working as before and
	// the move is retried on the next open. Refusing to start would take the
	// whole api down over one row.
	if err := s.migrateInlineSecrets(ctx); err != nil {
		log.Printf("firewall: move inline wan_config secrets: %v", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMs(v int64) time.Time { return time.UnixMilli(v).UTC() }

// ----- Intents ------------------------------------------------------------

// CreateIntent persists i. A wan_config secret is split out of the spec into
// the write-only secret table (secrets.go) in the same transaction, and i is
// updated in place to the form a reader sees: no secret, SecretSet set.
func (s *Store) CreateIntent(ctx context.Context, i *Intent) error {
	spec, secret, err := splitSecret(i.Kind, i.Spec)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
        INSERT INTO firewall_intents (id, kind, name, enabled, spec, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
		i.ID, i.Kind, i.Name, boolToInt(i.Enabled), string(spec),
		ms(i.CreatedAt), ms(i.UpdatedAt)); err != nil {
		return err
	}
	if err := putSecret(ctx, tx, i.ID, secret); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	i.Spec = spec
	i.SecretSet = secret != ""
	return nil
}

// CreateIntentMarked is CreateIntent that also sets the baseline marker
// markerKey (as MarkBaselineSeeded does) in the same transaction, so neither
// the intent nor its marker is stored without the other.
func (s *Store) CreateIntentMarked(ctx context.Context, i *Intent, markerKey string) error {
	spec, secret, err := splitSecret(i.Kind, i.Spec)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
        INSERT INTO firewall_intents (id, kind, name, enabled, spec, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
		i.ID, i.Kind, i.Name, boolToInt(i.Enabled), string(spec),
		ms(i.CreatedAt), ms(i.UpdatedAt)); err != nil {
		return err
	}
	if err := putSecret(ctx, tx, i.ID, secret); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
        INSERT INTO firewall_baseline_seeded (node_id, seeded_at)
        VALUES (?, ?)
        ON CONFLICT(node_id) DO NOTHING`,
		markerKey, ms(time.Now().UTC())); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	i.Spec = spec
	i.SecretSet = secret != ""
	return nil
}

// UpdateIntent overwrites i. As in CreateIntent the secret is split out of the
// spec; an update whose spec carries no secret keeps the stored one. i is
// updated in place to the reader's form.
func (s *Store) UpdateIntent(ctx context.Context, i *Intent) error {
	spec, secret, err := splitSecret(i.Kind, i.Spec)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
        UPDATE firewall_intents
        SET kind = ?, name = ?, enabled = ?, spec = ?, updated_at = ?
        WHERE id = ?`,
		i.Kind, i.Name, boolToInt(i.Enabled), string(spec),
		ms(i.UpdatedAt), i.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if err := putSecret(ctx, tx, i.ID, secret); err != nil {
		return err
	}
	var set int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM firewall_intent_secrets WHERE intent_id = ?`, i.ID).Scan(&set); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	i.Spec = spec
	i.SecretSet = set > 0
	return nil
}

func (s *Store) DeleteIntent(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM firewall_intents WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) GetIntent(ctx context.Context, id string) (*Intent, error) {
	row := s.db.QueryRowContext(ctx, `
        SELECT `+intentCols+`
        FROM firewall_intents i WHERE i.id = ?`, id)
	return scanIntent(row.Scan)
}

func (s *Store) ListIntents(ctx context.Context) ([]*Intent, error) {
	// Sort by created_at then id so Compile produces deterministic hashes.
	rows, err := s.db.QueryContext(ctx, `
        SELECT `+intentCols+`
        FROM firewall_intents i ORDER BY i.created_at ASC, i.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Intent
	for rows.Next() {
		i, err := scanIntent(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// DisableOtherWANConfigs flips enabled=0 on every wan_config row whose id
// isn't `keepID`. The api handlers call this in the same transaction as
// the create/update that enabled a new wan_config, so the "at most one
// enabled" invariant holds even if two requests race — the second one's
// post-write listing will reflect whichever wrote last. (For v0 single-user
// races aren't a concern; this is purely defensive.)
//
// Returns the count of rows updated so callers can detect a no-op.
func (s *Store) DisableOtherWANConfigs(ctx context.Context, keepID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
        UPDATE firewall_intents
        SET enabled = 0, updated_at = ?
        WHERE kind = ? AND id != ? AND enabled = 1`,
		ms(time.Now().UTC()), string(proto.IntentWANConfig), keepID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// intentCols is the read projection. The secret itself is never selected on a
// read path — only whether one exists (ListIntentsForCompile reads it apart).
const intentCols = `i.id, i.kind, i.name, i.enabled, i.spec, i.created_at, i.updated_at,
        EXISTS (SELECT 1 FROM firewall_intent_secrets x WHERE x.intent_id = i.id)`

func scanIntent(scan func(...any) error) (*Intent, error) {
	var (
		i         Intent
		enabled   int
		spec      string
		createdAt int64
		updatedAt int64
		secretSet int
	)
	if err := scan(&i.ID, &i.Kind, &i.Name, &enabled, &spec, &createdAt, &updatedAt, &secretSet); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	i.Enabled = enabled != 0
	i.SecretSet = secretSet != 0
	i.Spec = json.RawMessage(spec)
	i.CreatedAt = fromMs(createdAt)
	i.UpdatedAt = fromMs(updatedAt)
	return &i, nil
}

// ----- NodeState ----------------------------------------------------------

// GetNodeState returns nodeID's stored row as it is, or nil when there is
// none. It makes no business decision: Drift is never set here, and an
// unapplied node's intent hash stays "". Service.NodeState applies the drift
// rule.
func (s *Store) GetNodeState(ctx context.Context, nodeID string) (*NodeState, error) {
	row := s.db.QueryRowContext(ctx, `
        SELECT target_node_id, intent_hash, observed_hash, last_applied, last_reconciled
        FROM firewall_state WHERE target_node_id = ?`, nodeID)
	var (
		ns             NodeState
		lastApplied    sql.NullInt64
		lastReconciled sql.NullInt64
	)
	if err := row.Scan(&ns.NodeID, &ns.IntentHash, &ns.ObservedHash, &lastApplied, &lastReconciled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if lastApplied.Valid {
		t := fromMs(lastApplied.Int64)
		ns.LastApplied = &t
	}
	if lastReconciled.Valid {
		t := fromMs(lastReconciled.Int64)
		ns.LastReconciled = &t
	}
	return &ns, nil
}

// UpdateAfterApply records that we pushed intentHash to nodeID at ts. The
// observed_hash is reset to intentHash on the assumption that if the agent
// returned the same hash, the system is in sync — the next reconcile will
// re-verify.
func (s *Store) UpdateAfterApply(ctx context.Context, nodeID, intentHash string, ts time.Time) error {
	_, err := s.db.ExecContext(ctx, `
        INSERT INTO firewall_state (target_node_id, intent_hash, observed_hash, last_applied)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(target_node_id) DO UPDATE SET
            intent_hash = excluded.intent_hash,
            observed_hash = excluded.observed_hash,
            last_applied = excluded.last_applied`,
		nodeID, intentHash, intentHash, ms(ts))
	return err
}

// DeleteNodeState removes the per-node reconciliation row for nodeID. Used
// when a node is removed from inventory — the firewall state is keyed by
// node id and becomes meaningless once the node is gone. Returns
// (false, nil) if no row existed (node never had firewall state, common
// for non-firewall nodes), (true, nil) on a successful delete.
func (s *Store) DeleteNodeState(ctx context.Context, nodeID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM firewall_state WHERE target_node_id = ?`, nodeID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// UpdateAfterReconcile records the observed hash from the agent at ts.
func (s *Store) UpdateAfterReconcile(ctx context.Context, nodeID, observedHash string, ts time.Time) error {
	_, err := s.db.ExecContext(ctx, `
        INSERT INTO firewall_state (target_node_id, intent_hash, observed_hash, last_reconciled)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(target_node_id) DO UPDATE SET
            observed_hash = excluded.observed_hash,
            last_reconciled = excluded.last_reconciled`,
		nodeID, "", observedHash, ms(ts))
	return err
}

// AdoptIntentHash replaces nodeID's intent hash with keyed, but only while it
// is still legacy: a compare-and-set, so an apply that wrote a new hash since
// the caller read legacy wins. It reports whether a row changed.
func (s *Store) AdoptIntentHash(ctx context.Context, nodeID, legacy, keyed string) (bool, error) {
	return s.swapIntentHash(ctx, nodeID, legacy, keyed)
}

// ForgetIntentHash clears nodeID's intent hash, but only while it is still
// legacy, under the same compare-and-set as AdoptIntentHash. last_applied is
// left as it is. It reports whether a row changed.
func (s *Store) ForgetIntentHash(ctx context.Context, nodeID, legacy string) (bool, error) {
	return s.swapIntentHash(ctx, nodeID, legacy, "")
}

func (s *Store) swapIntentHash(ctx context.Context, nodeID, from, to string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
        UPDATE firewall_state SET intent_hash = ?
        WHERE target_node_id = ? AND intent_hash = ?`,
		to, nodeID, from)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// ----- Baseline-seeded marker ---------------------------------------------

// MarkBaselineSeeded atomically records that node nodeID has had its baseline
// rules seeded, returning true only on the FIRST call for that node and false
// on every subsequent call. The check-and-set is a single INSERT ... ON
// CONFLICT DO NOTHING — the unique node_id PRIMARY KEY makes it race-safe:
// concurrent callers serialize on the row, and exactly one sees RowsAffected==1.
//
// The marker is write-once and never deleted (no method removes it). That is
// the load-bearing "deleted baseline rules don't resurrect" guarantee: once a
// node is marked, SeedBaselineRules is a permanent no-op for it, so an operator
// who deletes Allow-Ping (or any baseline rule) won't see it reappear when the
// firewall agent reconnects (which re-runs the first-registration path only if
// the inventory row was wiped — but this marker outlives that).
func (s *Store) MarkBaselineSeeded(ctx context.Context, nodeID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
        INSERT INTO firewall_baseline_seeded (node_id, seeded_at)
        VALUES (?, ?)
        ON CONFLICT(node_id) DO NOTHING`,
		nodeID, ms(time.Now().UTC()))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// BaselineSeeded reports whether the marker key is set. It writes nothing, so
// an already seeded cluster costs SeedBaselineRules one read.
func (s *Store) BaselineSeeded(ctx context.Context, key string) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM firewall_baseline_seeded WHERE node_id = ?)`, key).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists == 1, nil
}

// HasLegacyBaselineMarkers reports whether any baseline-seeded marker exists
// under a key that does not begin with clusterPrefix — i.e. the cluster was
// seeded under the pre-2026-07 per-node scheme. The cluster marker and the
// seed's progress markers all begin with clusterPrefix, so none of them counts.
// SeedBaselineRules uses this to ADOPT such a cluster (set the global marker,
// skip seeding) so an upgrade never re-seeds and duplicates the baseline.
func (s *Store) HasLegacyBaselineMarkers(ctx context.Context, clusterPrefix string) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM firewall_baseline_seeded WHERE substr(node_id, 1, length(?1)) != ?1)`, clusterPrefix).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists == 1, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
