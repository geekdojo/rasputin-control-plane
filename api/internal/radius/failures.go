package radius

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Failures is an account's consecutive RADIUS password failures against the
// verifier whose sum is sum, and when the last one was. A count recorded
// against another verifier is 0: a new password starts fresh.
func (s *Store) Failures(ctx context.Context, accountID, sum string) (int, time.Time, error) {
	var (
		stored string
		count  int
		lastMS int64
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT verifier_sum, count, last_failure_ms FROM radius_failures WHERE account_id = ?`, accountID).
		Scan(&stored, &count, &lastMS)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, nil
	}
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("radius: read the failure count: %w", err)
	}
	if stored != sum {
		return 0, time.Time{}, nil
	}
	return count, time.UnixMilli(lastMS), nil
}

// Miss records one failure at now, in one statement, and returns the new
// count: one more than before against the same verifier, or 1 when the
// verifier changed.
func (s *Store) Miss(ctx context.Context, accountID, sum string, now time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO radius_failures (account_id, verifier_sum, count, last_failure_ms) VALUES (?, ?, 1, ?)
		ON CONFLICT(account_id) DO UPDATE SET
			count = CASE WHEN radius_failures.verifier_sum = excluded.verifier_sum THEN radius_failures.count + 1 ELSE 1 END,
			verifier_sum = excluded.verifier_sum,
			last_failure_ms = excluded.last_failure_ms
		RETURNING count`, accountID, sum, now.UnixMilli()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("radius: record a failure: %w", err)
	}
	return count, nil
}

// ResetFailures forgets the account's failures.
func (s *Store) ResetFailures(ctx context.Context, accountID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM radius_failures WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("radius: reset the failure count: %w", err)
	}
	return nil
}

// ClearedAccount is an account whose network password 100 consecutive
// failures turned off.
type ClearedAccount struct{ ID, Username string }

// RecordCleared records that the account's network password was turned off.
func (s *Store) RecordCleared(ctx context.Context, accountID string, username Username) error {
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO radius_cleared (account_id, username) VALUES (?, ?)
		 ON CONFLICT(account_id) DO UPDATE SET username = excluded.username`, accountID, string(username)); err != nil {
		return fmt.Errorf("radius: record a cleared password: %w", err)
	}
	return nil
}

// ForgetCleared removes the account's cleared record, once it has a network
// password again.
func (s *Store) ForgetCleared(ctx context.Context, accountID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM radius_cleared WHERE account_id = ?`, accountID); err != nil {
		return fmt.Errorf("radius: forget a cleared password: %w", err)
	}
	return nil
}

// Cleared lists the cleared records, by account id.
func (s *Store) Cleared(ctx context.Context) ([]ClearedAccount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT account_id, username FROM radius_cleared ORDER BY account_id`)
	if err != nil {
		return nil, fmt.Errorf("radius: read the cleared passwords: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ClearedAccount
	for rows.Next() {
		var c ClearedAccount
		if err := rows.Scan(&c.ID, &c.Username); err != nil {
			return nil, fmt.Errorf("radius: read the cleared passwords: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("radius: read the cleared passwords: %w", err)
	}
	return out, nil
}
