package auth

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The session tables' names. Each has the columns sessionRows reads:
// token_hash, sub, sid, created_at and last_active_at.
const (
	consoleSessionsTable = "console_sessions"
	accountSessionsTable = "account_sessions"
)

// sessionRows is what the console's and the account's session stores share
// (geekdojo/geekdojo-brain#319): one table keyed by the hash of a cookie,
// each row naming its account (sub) and identity session (sid), ended by
// sign-out, by sid, by sub, and at sessionLifetime after it began. Its
// queries are built once from table, a constant of this package, never from
// a request.
type sessionRows struct {
	db    *sql.DB
	table string
	now   func() time.Time
	rand  io.Reader
	q     sessionQueries
}

// sessionQueries are one table's statements.
type sessionQueries struct {
	expire, touch, del, endBySID, endBySub, endBySubExcept, count, deleteExpired string
}

func newSessionRows(db *sql.DB, table string, now func() time.Time, rand io.Reader) sessionRows {
	return sessionRows{db: db, table: table, now: now, rand: rand, q: sessionQueries{
		expire:         "DELETE FROM " + table + " WHERE token_hash = ?",
		touch:          "UPDATE " + table + " SET last_active_at = ? WHERE token_hash = ?",
		del:            "DELETE FROM " + table + " WHERE token_hash = ? RETURNING sid",
		endBySID:       "DELETE FROM " + table + " WHERE sid = ?",
		endBySub:       "DELETE FROM " + table + " WHERE sub = ?",
		endBySubExcept: "DELETE FROM " + table + " WHERE sub = ? AND sid <> ?",
		count:          "SELECT COUNT(*) FROM " + table + " WHERE sub = ? AND created_at > ?",
		deleteExpired:  "DELETE FROM " + table + " WHERE created_at <= ?",
	}}
}

// newSessionCookie is a new session cookie: sessionCookieBytes random bytes
// from rand, hex-encoded.
func newSessionCookie(rand io.Reader) (secret.Value, error) {
	raw := make([]byte, sessionCookieBytes)
	if _, err := io.ReadFull(rand, raw); err != nil {
		return secret.Value{}, err
	}
	text := []byte(hex.EncodeToString(raw))
	clear(raw)
	cookie := secret.New(text)
	clear(text)
	return cookie, nil
}

// expire reports whether a row that began at createdAt has reached
// sessionLifetime, and deletes the row hashed h when it has.
func (s sessionRows) expire(ctx context.Context, h string, createdAt time.Time) (bool, error) {
	if s.now().UTC().Before(createdAt.Add(sessionLifetime)) {
		return false, nil
	}
	if _, err := s.db.ExecContext(ctx, s.q.expire, h); err != nil {
		return true, fmt.Errorf("auth: delete expired %s row: %w", s.table, err)
	}
	return true, nil
}

// touch records that the session cookie names was used now.
func (s sessionRows) touch(ctx context.Context, cookie secret.Value) error {
	_, err := s.db.ExecContext(ctx, s.q.touch, ms(s.now().UTC()), hashCookie(cookie))
	return err
}

// delete ends the session cookie names and returns its sid, "" when there
// was none.
func (s sessionRows) delete(ctx context.Context, cookie secret.Value) (string, error) {
	var sid string
	err := s.db.QueryRowContext(ctx, s.q.del, hashCookie(cookie)).Scan(&sid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("auth: delete %s row: %w", s.table, err)
	}
	return sid, nil
}

func (s sessionRows) endBySID(ctx context.Context, sid string) (int64, error) {
	return s.end(ctx, s.q.endBySID, sid)
}

func (s sessionRows) endBySub(ctx context.Context, sub string) (int64, error) {
	return s.end(ctx, s.q.endBySub, sub)
}

func (s sessionRows) endBySubExcept(ctx context.Context, sub, sid string) (int64, error) {
	if sid == "" {
		return 0, errors.New("auth: ending sessions needs a session to keep")
	}
	return s.end(ctx, s.q.endBySubExcept, sub, sid)
}

func (s sessionRows) end(ctx context.Context, query, key string, more ...any) (int64, error) {
	if key == "" {
		return 0, errors.New("auth: ending sessions needs a key")
	}
	res, err := s.db.ExecContext(ctx, query, append([]any{key}, more...)...)
	if err != nil {
		return 0, fmt.Errorf("auth: end %s rows: %w", s.table, err)
	}
	return res.RowsAffected()
}

// countBySub is how many live rows sub holds; a row past sessionLifetime
// and not yet tidied is not counted.
func (s sessionRows) countBySub(ctx context.Context, sub string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, s.q.count, sub, ms(s.now().UTC().Add(-sessionLifetime))).Scan(&n); err != nil {
		return 0, fmt.Errorf("auth: count %s rows: %w", s.table, err)
	}
	return n, nil
}

// deleteExpired removes every row that has reached sessionLifetime.
func (s sessionRows) deleteExpired(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, s.q.deleteExpired, ms(s.now().UTC().Add(-sessionLifetime)))
	return err
}
