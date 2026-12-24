package accounts

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The new-operation notice (geekdojo/geekdojo-brain#1289; capabilities.md
// §2.3). A release that adds operations a role may carry gives them to the
// built-in roles and never to a custom role, whose rows this touches not.
// The api remembers every assignable operation it has seen, and a start
// that finds new ones raises one alert listing them, whether or not any
// custom role exists (decision 2026-12-24, F-1289-09).

const operationsSeenSchema = `
CREATE TABLE IF NOT EXISTS operations_seen (
    operation INTEGER PRIMARY KEY
);
`

// OperationsSeen is the record of the assignable operations a start has
// seen (*OperationsSeenRecord).
type OperationsSeen interface {
	Seen(ctx context.Context) ([]authz.Operation, error)
	Add(ctx context.Context, ops []authz.Operation) error
}

// OperationAlerts raises the alert (alerts.Service.RaiseOperationsAdded).
type OperationAlerts interface {
	RaiseOperationsAdded(ctx context.Context, release string, added []authz.OperationView, at time.Time) error
}

// OperationsSeenRecord is the model service over the operations_seen
// table, on the designations' one handle.
type OperationsSeenRecord struct{ db *sql.DB }

var _ OperationsSeen = (*OperationsSeenRecord)(nil)

// OperationsSeen is the record in the designations' own rasputin.db. It
// does no I/O: each call creates the table when absent, as an upgrade from
// a release without it needs.
func (d *Designations) OperationsSeen() *OperationsSeenRecord { return &OperationsSeenRecord{db: d.db} }

// Seen is every operation the record holds, by number; none on a first
// start. A stored number outside 1 to 65535 is skipped.
func (r *OperationsSeenRecord) Seen(ctx context.Context) ([]authz.Operation, error) {
	if _, err := r.db.ExecContext(ctx, operationsSeenSchema); err != nil {
		return nil, fmt.Errorf("operations seen: create the table: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, `SELECT operation FROM operations_seen ORDER BY operation`)
	if err != nil {
		return nil, fmt.Errorf("operations seen: read: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []authz.Operation
	for rows.Next() {
		var n int64
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("operations seen: read: %w", err)
		}
		// Only Add writes the table; a number no operation can have is
		// skipped, never wrapped into another's.
		if n >= 1 && n <= 65535 {
			out = append(out, authz.Operation(n))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("operations seen: read: %w", err)
	}
	return out, nil
}

// Add records ops as seen, in one transaction; one already there stays.
func (r *OperationsSeenRecord) Add(ctx context.Context, ops []authz.Operation) error {
	if _, err := r.db.ExecContext(ctx, operationsSeenSchema); err != nil {
		return fmt.Errorf("operations seen: create the table: %w", err)
	}
	return inTx(ctx, r.db, "operations seen", func(tx *sql.Tx) error {
		for _, o := range ops {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO operations_seen (operation) VALUES (?)`, int64(o)); err != nil {
				return fmt.Errorf("operations seen: add: %w", err)
			}
		}
		return nil
	})
}

// NoteNewOperations compares ops' assignable operations, the live table,
// with those seen. With none seen, a first start, it records them and
// raises nothing. Otherwise any it hasn't seen are raised in one alert, at
// now, naming release, and then recorded too, so the record never shrinks
// and a smaller live set raises nothing. Any failure is one ERROR record
// and is returned: nothing more is recorded, so the next start tries again.
func NoteNewOperations(ctx context.Context, seen OperationsSeen, alerts OperationAlerts, ops []authz.OperationView, release string,
	now time.Time, log *slog.Logger) error {
	err := noteNew(ctx, seen, alerts, ops, release, now, log)
	if err != nil {
		log.LogAttrs(ctx, slog.LevelError, "The operations this release adds could not be checked, so they are checked again at the next start.",
			slog.String("component", "accounts"), slog.String("event", "accounts.operations.unseen"), slog.String("err_kind", ErrKind(err)),
			slog.String("err", err.Error()))
	}
	return err
}

// noteNew is NoteNewOperations' work.
func noteNew(ctx context.Context, seen OperationsSeen, alerts OperationAlerts, ops []authz.OperationView, release string,
	now time.Time, log *slog.Logger) error {
	have, err := seen.Seen(ctx)
	if err != nil {
		return err
	}
	var live []authz.Operation
	var added []authz.OperationView
	for _, o := range ops {
		if !o.Assignable {
			continue
		}
		live = append(live, o.No)
		if !slices.Contains(have, o.No) {
			added = append(added, o)
		}
	}
	switch {
	case len(have) == 0:
		return seen.Add(ctx, live)
	case len(added) == 0:
		return nil
	}
	if err := alerts.RaiseOperationsAdded(ctx, release, added, now); err != nil {
		return fmt.Errorf("operations seen: raise the alert: %w", err)
	}
	log.LogAttrs(ctx, slog.LevelInfo, "This release adds operations that custom roles don't have, and an alert lists them.",
		slog.String("component", "accounts"), slog.String("event", "accounts.operations.added"), slog.Int("count", len(added)))
	return seen.Add(ctx, live)
}
