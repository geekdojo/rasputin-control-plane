package runnerstart

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// schema is the registration ledger. attempt_id is the only replay guard:
// one row per attempt, claimed before anything is minted and never
// released. runner_id has no uniqueness constraint (F-1219-14): runner IDs
// are per-account sequences, so two pools can see the same one.
const schema = `
CREATE TABLE IF NOT EXISTS runner_registrations (
    attempt_id TEXT PRIMARY KEY,
    pool_id    TEXT NOT NULL,
    runner_id  INTEGER NULL,
    created_at TEXT NOT NULL
);
`

// ErrDuplicate is a claim on an attempt that already has one.
var ErrDuplicate = errors.New("runnerstart: the attempt has already been claimed")

// Ledger is the registration ledger in rasputin.db.
type Ledger struct {
	db  *sql.DB
	now func() time.Time
}

// OpenLedger opens dbPath and creates the ledger table when it is missing.
func OpenLedger(ctx context.Context, dbPath string, now func() time.Time) (*Ledger, error) {
	if now == nil {
		return nil, errors.New("runnerstart: OpenLedger: now is nil")
	}
	db, err := dbutil.Open(ctx, dbPath, schema, "runnerstart")
	if err != nil {
		return nil, err
	}
	return &Ledger{db: db, now: now}, nil
}

// Close closes the database.
func (l *Ledger) Close() error { return l.db.Close() }

// ClaimAttempt records attempt for pool, with no runner yet. A second
// claim on the same attempt is ErrDuplicate, whichever pool makes it.
func (l *Ledger) ClaimAttempt(ctx context.Context, attemptID, poolID string) error {
	_, err := l.db.ExecContext(ctx, `INSERT INTO runner_registrations (attempt_id, pool_id, runner_id, created_at) VALUES (?, ?, NULL, ?)`,
		attemptID, poolID, l.now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") || strings.Contains(err.Error(), "constraint failed: UNIQUE") {
			return ErrDuplicate
		}
		return fmt.Errorf("runnerstart: claim the attempt: %w", err)
	}
	return nil
}

// SetRunner records the runner minted for a claimed attempt. An attempt
// with no claim, or one with a runner already, is an error.
func (l *Ledger) SetRunner(ctx context.Context, attemptID string, runnerID int64) error {
	res, err := l.db.ExecContext(ctx, `UPDATE runner_registrations SET runner_id = ? WHERE attempt_id = ? AND runner_id IS NULL`, runnerID, attemptID)
	if err != nil {
		return fmt.Errorf("runnerstart: record the runner: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("runnerstart: record the runner: the attempt has no open claim")
	}
	return nil
}

// Runner is the runner recorded for attempt: ok is false for an attempt
// with no claim, and runnerID is 0 for a claim with no runner.
func (l *Ledger) Runner(ctx context.Context, attemptID string) (runnerID int64, ok bool, err error) {
	var id sql.NullInt64
	err = l.db.QueryRowContext(ctx, `SELECT runner_id FROM runner_registrations WHERE attempt_id = ?`, attemptID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("runnerstart: read the attempt: %w", err)
	}
	return id.Int64, true, nil
}
