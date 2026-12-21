package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// Row is one audit_records row as the Store reads and writes it.
type Row struct {
	Seq         int64
	ID          string
	At          int64
	Class       string
	Outcome     string
	Actor       string
	Via         string
	GrantID     string
	Subject     string
	TargetKind  string
	TargetID    string
	Action      string
	Ref         string
	Source      string
	SourceClass string
	Budget      string
	Detail      string
	// Follows, on Insert, is the id of the row this one follows: the row is
	// written only when that one exists, in its budget.
	Follows string
}

// Trimmed is what one trim removed: how many, the first and last removed seq
// and at, and the at of the budget's oldest row left (zero when none is).
type Trimmed struct {
	Budget     string
	Removed    int
	FromSeq    int64
	ToSeq      int64
	From       time.Time
	To         time.Time
	OldestKept time.Time
}

// Filter narrows Query: every row with All, else the rows whose actor or
// subject is Account; with TargetKind set, further to the rows whose target is
// TargetKind and TargetID; with Classes set, further to the rows of those
// classes.
type Filter struct {
	Account    string
	All        bool
	TargetKind string
	TargetID   string
	Classes    []string
}

// Store is the model layer over audit_records (AR §4.1). Each write is one
// autocommit statement, never inside another store's transaction, except the
// trim, whose delete and trim record are one transaction of its own.
type Store struct {
	db  *sql.DB
	now func() time.Time
	log *slog.Logger
}

// OpenStore opens audit_records in the database at path, creating the table
// and its indexes when absent. It refuses a nil clock or logger.
func OpenStore(ctx context.Context, path string, now func() time.Time, log *slog.Logger) (*Store, error) {
	if now == nil || log == nil {
		return nil, errors.New("audit: OpenStore: the clock and the logger are required")
	}
	db, err := dbutil.Open(ctx, path, schema, "audit")
	if err != nil {
		return nil, err
	}
	return &Store{db: db, now: now, log: log}, nil
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

const columns = `id, at, class, outcome, actor, via, grant_id, subject, target_kind, target_id, action, ref, source, source_class`

func (r Row) values() []any {
	return []any{r.ID, r.At, r.Class, r.Outcome, r.Actor, r.Via, r.GrantID, r.Subject, r.TargetKind, r.TargetID,
		r.Action, r.Ref, r.Source, r.SourceClass}
}

// Insert writes r unless a row with its id exists, and reports whether it was
// inserted and in which budget. With r.Follows set, the row takes the budget
// of the row it follows and is not written when that row is absent.
func (s *Store) Insert(ctx context.Context, r Row) (bool, string, error) {
	var (
		row *sql.Row
	)
	if r.Follows != "" {
		row = s.db.QueryRowContext(ctx, `
        INSERT INTO audit_records (`+columns+`, detail, budget)
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, budget FROM audit_records WHERE id = ?
        ON CONFLICT(id) DO NOTHING
        RETURNING budget`, append(r.values(), r.Detail, r.Follows)...)
	} else {
		row = s.db.QueryRowContext(ctx, `
        INSERT INTO audit_records (`+columns+`, detail, budget)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO NOTHING
        RETURNING budget`, append(r.values(), r.Detail, r.Budget)...)
	}
	var budget string
	switch err := row.Scan(&budget); {
	case errors.Is(err, sql.ErrNoRows):
		return false, "", nil
	case err != nil:
		return false, "", fmt.Errorf("audit: insert %s: %w", r.ID, err)
	}
	return true, budget, nil
}

// Counts is the number of rows in each budget. A budget with none is absent.
func (s *Store) Counts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT budget, count(*) FROM audit_records GROUP BY budget`)
	if err != nil {
		return nil, fmt.Errorf("audit: counts: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var (
			b string
			n int
		)
		if err := rows.Scan(&b, &n); err != nil {
			return nil, fmt.Errorf("audit: counts: %w", err)
		}
		out[b] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: counts: %w", err)
	}
	return out, nil
}

// TrimOldest deletes budget's oldest n rows by seq and inserts build's row,
// in one transaction, and reports what it removed. With no row to remove it
// writes nothing.
func (s *Store) TrimOldest(ctx context.Context, budget string, n int, build func(Trimmed) Row) (Trimmed, error) {
	t := Trimmed{Budget: budget}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return t, fmt.Errorf("audit: trim %s: %w", budget, err)
	}
	defer func() { _ = tx.Rollback() }() // a no-op once committed
	// min and max of no rows are NULL, hence the nullable scans.
	var fromSeq, toSeq, from, to sql.NullInt64
	err = tx.QueryRowContext(ctx, `
        SELECT count(*), min(seq), max(seq), min(at), max(at) FROM (
            SELECT seq, at FROM audit_records WHERE budget = ? ORDER BY seq LIMIT ?)`, budget, n).
		Scan(&t.Removed, &fromSeq, &toSeq, &from, &to)
	if err != nil {
		return t, fmt.Errorf("audit: trim %s: %w", budget, err)
	}
	if t.Removed == 0 {
		return t, nil
	}
	t.FromSeq, t.ToSeq = fromSeq.Int64, toSeq.Int64
	t.From, t.To = time.UnixMilli(from.Int64).UTC(), time.UnixMilli(to.Int64).UTC()
	if _, err := tx.ExecContext(ctx, `DELETE FROM audit_records WHERE budget = ? AND seq <= ?`, budget, t.ToSeq); err != nil {
		return t, fmt.Errorf("audit: trim %s: %w", budget, err)
	}
	var kept sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT min(at) FROM audit_records WHERE budget = ?`, budget).Scan(&kept); err != nil {
		return t, fmt.Errorf("audit: trim %s: %w", budget, err)
	}
	if kept.Valid {
		t.OldestKept = time.UnixMilli(kept.Int64).UTC()
	}
	r := build(t)
	if _, err := tx.ExecContext(ctx, `
        INSERT INTO audit_records (`+columns+`, detail, budget)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, append(r.values(), r.Detail, r.Budget)...); err != nil {
		return t, fmt.Errorf("audit: trim %s: record: %w", budget, err)
	}
	if err := tx.Commit(); err != nil {
		return t, fmt.Errorf("audit: trim %s: %w", budget, err)
	}
	return t, nil
}

// Query returns up to limit rows matching f, newest first, with seq below
// before when before is positive. A Filter with neither All nor an Account
// matches nothing.
func (s *Store) Query(ctx context.Context, f Filter, before int64, limit int) ([]Row, error) {
	if !f.All && f.Account == "" {
		return nil, nil
	}
	if before <= 0 {
		before = 1<<63 - 1
	}
	q := `SELECT seq, ` + columns + `, budget, detail FROM audit_records WHERE seq < ?`
	args := []any{before}
	if !f.All {
		q += ` AND (actor = ? OR subject = ?)`
		args = append(args, f.Account, f.Account)
	}
	if f.TargetKind != "" {
		q += ` AND target_kind = ? AND target_id = ?`
		args = append(args, f.TargetKind, f.TargetID)
	}
	if len(f.Classes) > 0 {
		classes, err := json.Marshal(f.Classes)
		if err != nil {
			return nil, fmt.Errorf("audit: query: %w", err)
		}
		q += ` AND class IN (SELECT value FROM json_each(?))`
		args = append(args, string(classes))
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: query: %w", err)
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.Seq, &r.ID, &r.At, &r.Class, &r.Outcome, &r.Actor, &r.Via, &r.GrantID, &r.Subject,
			&r.TargetKind, &r.TargetID, &r.Action, &r.Ref, &r.Source, &r.SourceClass, &r.Budget, &r.Detail); err != nil {
			return nil, fmt.Errorf("audit: query: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: query: %w", err)
	}
	return out, nil
}
