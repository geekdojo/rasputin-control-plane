package setup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// Store is the SQLite-backed settings key/value store.
type Store struct {
	db *sql.DB
}

func OpenStore(ctx context.Context, path string) (*Store, error) {
	db, err := dbutil.Open(ctx, path, schema, "setup")
	if err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMs(v int64) time.Time { return time.UnixMilli(v).UTC() }

// Get returns the value at key, or "" if not set.
func (s *Store) Get(ctx context.Context, key string) (string, error) {
	row := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key)
	var v string
	if err := row.Scan(&v); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return v, nil
}

// GetTime returns the value at key parsed as ms-since-epoch, or nil if unset.
func (s *Store) GetTime(ctx context.Context, key string) (*time.Time, error) {
	v, err := s.Get(ctx, key)
	if err != nil || v == "" {
		return nil, err
	}
	var n int64
	if _, err := fmt.Sscan(v, &n); err != nil {
		return nil, fmt.Errorf("parse %s: %w", key, err)
	}
	t := fromMs(n)
	return &t, nil
}

// GetBool returns the value at key parsed as a boolean, or def when the key
// has never been set. Distinguishing "unset" from "explicitly false" is the
// point: it's what lets a seeded default (KeyObsEnabled) tell a first boot
// from an operator who deliberately turned something off.
func (s *Store) GetBool(ctx context.Context, key string, def bool) (bool, error) {
	v, err := s.Get(ctx, key)
	if err != nil {
		return def, err
	}
	if v == "" {
		return def, nil
	}
	return ParseBool(v), nil
}

// SetBool stores a canonical "1" / "0".
func (s *Store) SetBool(ctx context.Context, key string, v bool) error {
	if v {
		return s.Set(ctx, key, "1")
	}
	return s.Set(ctx, key, "0")
}

// IsSet reports whether key has a stored value at all — the "has the
// operator ever chosen?" question a seed needs answered before it writes.
func (s *Store) IsSet(ctx context.Context, key string) (bool, error) {
	v, err := s.Get(ctx, key)
	if err != nil {
		return false, err
	}
	return v != "", nil
}

// ParseBool accepts the same spellings as main's envBoolPtr helper, so a
// value seeded from an env var round-trips identically once it's a row.
// Anything else — including "" — is false.
func ParseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Set upserts a value. The updated_at column is set automatically.
func (s *Store) Set(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
        INSERT INTO settings (key, value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at`,
		key, value, ms(time.Now().UTC()))
	return err
}

// SetTime stores a time as ms-since-epoch.
func (s *Store) SetTime(ctx context.Context, key string, t time.Time) error {
	return s.Set(ctx, key, fmt.Sprintf("%d", ms(t)))
}

// InsertIfAbsent stores value at key only when key has no row, and reports
// whether this call wrote it. SQLite makes the insert atomic across every
// handle on the file, so of concurrent callers exactly one gets true.
func (s *Store) InsertIfAbsent(ctx context.Context, key, value string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
        INSERT INTO settings (key, value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO NOTHING`,
		key, value, ms(time.Now().UTC()))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CompareAndSet replaces key's value with value only while it is old, and
// reports whether this call replaced it. Of concurrent callers expecting the
// same old value, exactly one gets true.
func (s *Store) CompareAndSet(ctx context.Context, key, old, value string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
        UPDATE settings SET value = ?, updated_at = ?
        WHERE key = ? AND value = ?`,
		value, ms(time.Now().UTC()), key, old)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
