package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// The cluster's first account (geekdojo/geekdojo-brain#1167): the account
// first_admin names is given console administrator and app administrator
// when it is created, at the callback of the first-run sign-up that makes it
// or at the move's import for the one pre-update operator. The given fact
// (given_at) records that the give completed, so it happens once: an
// administrator's later demotion of the account is never undone, and a give
// that stopped part way is finished at the account's next callback.

// FirstAdminRow is the first_admin row: the first account, and whether it
// has been given administrator.
type FirstAdminRow struct {
	Sub   string
	Given bool
}

// FirstAdmins is the model service over the first_admin row. Its clock
// stamps claimed_at and given_at (F-1167-11).
type FirstAdmins struct {
	db  *sql.DB
	now func() time.Time
}

// NewFirstAdmins is the model service over store's database with the clock
// now. It refuses a missing one.
func NewFirstAdmins(store *Store, now func() time.Time) (*FirstAdmins, error) {
	if store == nil || now == nil {
		return nil, errors.New("auth: NewFirstAdmins: a collaborator is nil")
	}
	return &FirstAdmins{db: store.db, now: now}, nil
}

// FirstAdmin is the first_admin row, and false when there is none. A read
// error is an error, never "no row" (ERR-CLOSED).
func (f *FirstAdmins) FirstAdmin(ctx context.Context) (FirstAdminRow, bool, error) {
	var (
		r     FirstAdminRow
		given sql.NullInt64
	)
	err := f.db.QueryRowContext(ctx, `SELECT sub, given_at FROM first_admin WHERE id = 1`).Scan(&r.Sub, &given)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return FirstAdminRow{}, false, nil
	case err != nil:
		return FirstAdminRow{}, false, fmt.Errorf("auth: read the first account: %w", err)
	}
	r.Given = given.Valid
	return r, true, nil
}

// RecordFirstAdmin names sub the first account unless a row exists already,
// which it keeps (the move's import; a repair re-run keeps the first).
func (f *FirstAdmins) RecordFirstAdmin(ctx context.Context, sub string) error {
	if sub == "" {
		return errors.New("auth: record the first account: no account id")
	}
	if _, err := f.db.ExecContext(ctx, `INSERT OR IGNORE INTO first_admin (id, sub, claimed_at) VALUES (1, ?, ?)`,
		sub, ms(f.now().UTC())); err != nil {
		return fmt.Errorf("auth: record the first account: %w", err)
	}
	return nil
}

// MarkFirstAdminGiven records that sub, the first account, has been given
// administrator. A row naming another account, or none, is an error and
// changes nothing.
func (f *FirstAdmins) MarkFirstAdminGiven(ctx context.Context, sub string) error {
	return f.setGiven(ctx, sub, sql.NullInt64{Int64: ms(f.now().UTC()), Valid: true})
}

// ClearFirstAdminGiven unsets sub's given fact, so the next give runs
// again: a repair re-run of the move that imports the account afresh.
func (f *FirstAdmins) ClearFirstAdminGiven(ctx context.Context, sub string) error {
	return f.setGiven(ctx, sub, sql.NullInt64{})
}

func (f *FirstAdmins) setGiven(ctx context.Context, sub string, at sql.NullInt64) error {
	if sub == "" {
		return errors.New("auth: the first account's given fact: no account id")
	}
	res, err := f.db.ExecContext(ctx, `UPDATE first_admin SET given_at = ? WHERE id = 1 AND sub = ?`, at, sub)
	if err != nil {
		return fmt.Errorf("auth: the first account's given fact: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("auth: the first account's given fact: %w", err)
	}
	if n != 1 {
		return errors.New("auth: the first account's given fact: the row names another account")
	}
	return nil
}
