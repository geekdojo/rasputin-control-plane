package auth

const schema = `
CREATE TABLE IF NOT EXISTS users (
    id            BLOB PRIMARY KEY,        -- 16-byte WebAuthn user handle
    name          TEXT NOT NULL UNIQUE,    -- login-name slug
    display_name  TEXT NOT NULL,           -- human-friendly name
    created_at    INTEGER NOT NULL,
    last_login_at INTEGER
);

CREATE TABLE IF NOT EXISTS credentials (
    id              BLOB PRIMARY KEY,      -- the credential's raw ID
    user_id         BLOB NOT NULL,
    public_key      BLOB NOT NULL,         -- COSE-encoded public key
    attestation     TEXT NOT NULL DEFAULT '',
    transports      TEXT NOT NULL DEFAULT '[]',
    aaguid          BLOB,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    clone_warning   INTEGER NOT NULL DEFAULT 0,
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    backup_state    INTEGER NOT NULL DEFAULT 0,
    nickname        TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    last_used_at    INTEGER,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_credentials_user_id ON credentials(user_id);

CREATE TABLE IF NOT EXISTS sessions (
    token          TEXT PRIMARY KEY,       -- random 32-byte hex (plaintext; see migrateSessionHash)
    token_hash     TEXT,                   -- sha256-hex of token (busauth.HashToken); added by migrateSessionHash on older DBs
    user_id        BLOB NOT NULL,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    last_active_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id    ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

-- The first-run claim (geekdojo/geekdojo-brain#990, register row C03): at
-- most one row, naming the cluster's first account. Its presence ends first
-- run. given_at (added by migrations) is set once that account has been
-- given administrator (geekdojo/geekdojo-brain#1167), and never again.
CREATE TABLE IF NOT EXISTS first_admin (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    sub        TEXT NOT NULL,          -- the identity service's subject
    claimed_at INTEGER NOT NULL        -- unix milliseconds
);
`

// migrations applied after schema. Each statement must be idempotent on its
// own — failures due to "duplicate column name" / "duplicate index" /
// "already exists" are silently swallowed by applyMigrations.
var migrations = []string{
	`ALTER TABLE credentials ADD COLUMN backup_eligible INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE credentials ADD COLUMN backup_state    INTEGER NOT NULL DEFAULT 0`,
	// The first account's given fact (geekdojo/geekdojo-brain#1167): unix
	// milliseconds, NULL until the give completes.
	`ALTER TABLE first_admin ADD COLUMN given_at INTEGER`,
}
