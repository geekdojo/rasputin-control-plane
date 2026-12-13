package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// AccountSessions is the app door's account session store in rasputin.db
// (geekdojo/geekdojo-brain#319): one row per browser signed in to "Your
// account" at signin.<cid>.internal as rasputin-account, keyed by the hash
// of its cookie (__Host-rasputin-account). Like ConsoleSessions it stores
// only busauth.HashToken of the cookie and no token the identity service
// issued.
//
// It holds no roles: an account session is self only, whatever the account
// holds, so a role change never rewrites it (RoleChangeSink rewrites
// console sessions only). It ends on sign-out (Delete), a back-channel
// logout of its sid (EndBySID), every account change that ends a person's
// sessions (EndBySub and EndBySubExcept, through WatchedSessions), and at
// sessionLifetime after it began (register row C72).
type AccountSessions struct {
	db   *sql.DB
	now  func() time.Time
	rows sessionRows
}

// accountSessionsSchema is created by OpenStore with the rest of the
// schema; on a database from an earlier release it is added beside the
// existing tables.
const accountSessionsSchema = `
CREATE TABLE IF NOT EXISTS account_sessions (
    token_hash     TEXT PRIMARY KEY,       -- busauth.HashToken of the cookie; the cookie itself is never stored
    sub            TEXT NOT NULL,          -- the identity service's subject
    sid            TEXT NOT NULL,          -- the identity service's session id
    name           TEXT NOT NULL,          -- preferred_username, display only
    created_at     INTEGER NOT NULL,
    last_active_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_account_sessions_sub ON account_sessions(sub);
CREATE INDEX IF NOT EXISTS idx_account_sessions_sid ON account_sessions(sid);
`

// NewAccountSessions is the store over store's database, with the clock and
// the randomness the cookies are made from. It refuses a missing one.
func NewAccountSessions(store *Store, now func() time.Time, rand io.Reader) (*AccountSessions, error) {
	if store == nil || now == nil || rand == nil {
		return nil, errNilDep("NewAccountSessions")
	}
	return &AccountSessions{db: store.db, now: now, rows: newSessionRows(store.db, accountSessionsTable, now, rand)}, nil
}

// Create stores an account session for p and returns its cookie value. The
// row carries no roles.
func (a *AccountSessions) Create(ctx context.Context, p Principal) (secret.Value, error) {
	if p.Sub == "" || p.Session.SID == "" {
		return secret.Value{}, errors.New("auth: an account session needs a subject and a session id")
	}
	cookie, err := newSessionCookie(a.rows.rand)
	if err != nil {
		return secret.Value{}, fmt.Errorf("auth: account session cookie: %w", err)
	}
	now := ms(a.now().UTC())
	if _, err := a.db.ExecContext(ctx, `
        INSERT INTO account_sessions (token_hash, sub, sid, name, created_at, last_active_at)
        VALUES (?, ?, ?, ?, ?, ?)`,
		hashCookie(cookie), p.Sub, p.Session.SID, p.Name, now, now); err != nil {
		cookie.Destroy()
		return secret.Value{}, fmt.Errorf("auth: store account session: %w", err)
	}
	return cookie, nil
}

// Resolve returns the Principal of the account session cookie names: Kind
// account and no roles. It returns false when there is none or it has
// reached sessionLifetime, in which case the row is deleted.
func (a *AccountSessions) Resolve(ctx context.Context, cookie secret.Value) (Principal, bool, error) {
	if cookie.Len() == 0 {
		return Principal{}, false, nil
	}
	h := hashCookie(cookie)
	var (
		p         Principal
		createdAt int64
	)
	err := a.db.QueryRowContext(ctx, `SELECT sub, sid, name, created_at FROM account_sessions WHERE token_hash = ?`, h).
		Scan(&p.Sub, &p.Session.SID, &p.Name, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, false, nil
	}
	if err != nil {
		return Principal{}, false, fmt.Errorf("auth: read account session: %w", err)
	}
	p.Session.Kind, p.Session.CreatedAt = SessionAccount, fromMs(createdAt)
	if expired, err := a.rows.expire(ctx, h, p.Session.CreatedAt); expired || err != nil {
		return Principal{}, false, err
	}
	return p, true, nil
}

// Touch records that the session cookie names was used now.
func (a *AccountSessions) Touch(ctx context.Context, cookie secret.Value) error {
	return a.rows.touch(ctx, cookie)
}

// Delete ends the session cookie names and returns its sid, "" when there
// was none.
func (a *AccountSessions) Delete(ctx context.Context, cookie secret.Value) (string, error) {
	return a.rows.delete(ctx, cookie)
}

// EndBySID ends every account session signed in under the identity session
// sid (a back-channel logout) and returns how many it ended.
func (a *AccountSessions) EndBySID(ctx context.Context, sid string) (int64, error) {
	return a.rows.endBySID(ctx, sid)
}

// EndBySub ends every account session of sub and returns how many it ended.
func (a *AccountSessions) EndBySub(ctx context.Context, sub string) (int64, error) {
	return a.rows.endBySub(ctx, sub)
}

// EndBySubExcept ends every account session of sub but those signed in
// under the identity session sid, and returns how many it ended.
func (a *AccountSessions) EndBySubExcept(ctx context.Context, sub, sid string) (int64, error) {
	return a.rows.endBySubExcept(ctx, sub, sid)
}

// CountBySub is how many live account sessions sub holds.
func (a *AccountSessions) CountBySub(ctx context.Context, sub string) (int, error) {
	return a.rows.countBySub(ctx, sub)
}

// DeleteExpired removes every account session that has reached
// sessionLifetime.
func (a *AccountSessions) DeleteExpired(ctx context.Context) error {
	return a.rows.deleteExpired(ctx)
}
