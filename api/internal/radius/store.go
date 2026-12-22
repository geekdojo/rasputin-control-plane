// Package radius runs the control plane's RADIUS server
// (geekdojo/geekdojo-brain#1042, Identity 9.1): the pinned FreeRADIUS image
// as one hardened container, configured from this package's own templates,
// recreated exactly when what it was built from changes.
//
// RADIUS is off by default. radius.enable mints the network-access CA and the
// server leaf, sets it on, and converges; radius.disable removes the
// container. The only user warning is DisableWarning, which Identity 9.6
// shows before an administrator disables a running server.
//
// Each request is decided live by the api (geekdojo/geekdojo-brain#1043,
// Identity 9.2): the server asks the Decider through rlm_rest on the node
// listener, and every request it cannot have decided ends in silence.
package radius

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// schema is one row, id 1, created with RADIUS off, and the RADIUS password
// failure records (geekdojo/geekdojo-brain#1043): each account's consecutive
// failures against its current verifier, with the time of the last, and the
// accounts whose network password 100 failures turned off. Every statement
// is idempotent, so a database from an earlier release gains what it lacks
// on its first open and keeps it on every later one.
const schema = `
CREATE TABLE IF NOT EXISTS radius_state (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    enabled       INTEGER NOT NULL DEFAULT 0,
    password_wifi INTEGER NOT NULL DEFAULT 0,
    wifi_names    TEXT NOT NULL DEFAULT '[]',
    hash          TEXT NOT NULL DEFAULT '',
    outcome       TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO radius_state (id) VALUES (1);
CREATE TABLE IF NOT EXISTS radius_failures (
    account_id      TEXT PRIMARY KEY,
    verifier_sum    TEXT NOT NULL,
    count           INTEGER NOT NULL,
    last_failure_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS radius_cleared (
    account_id TEXT PRIMARY KEY,
    username   TEXT NOT NULL
);
`

// The recorded outcomes of a converge.
const (
	// OutcomeOK is a converge that left the container running with the
	// recorded hash.
	OutcomeOK = "ok"
	// OutcomeFailed is a converge that could not finish.
	OutcomeFailed = "failed"
	// OutcomeRefused is a converge that would not start a container: the
	// network-access CA is absent, or there is no usable LAN IPv4.
	OutcomeRefused = "refused"
)

// State is the radius_state row.
type State struct {
	Enabled      bool
	PasswordWiFi bool
	WiFiNames    []string
	// Hash, Outcome and Reason are the last recorded converge's; Outcome is
	// "" before the first.
	Hash, Outcome, Reason string
}

// Store is the radius_state table, the model service for this package.
type Store struct{ db *sql.DB }

// NewStore applies the schema to db and returns the store.
func NewStore(ctx context.Context, db *sql.DB) (*Store, error) {
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, fmt.Errorf("radius: apply schema: %w", err)
	}
	return &Store{db: db}, nil
}

// OpenStore opens the api's database at path with the standard pragmas and
// returns the store.
func OpenStore(ctx context.Context, path string) (*Store, error) {
	db, err := dbutil.Open(ctx, path, schema, "radius")
	if err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Get reads the row.
func (s *Store) Get(ctx context.Context) (State, error) {
	var (
		st    State
		names string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT enabled, password_wifi, wifi_names, hash, outcome, reason FROM radius_state WHERE id = 1`).
		Scan(&st.Enabled, &st.PasswordWiFi, &names, &st.Hash, &st.Outcome, &st.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, errors.New("radius: radius_state has no row")
	}
	if err != nil {
		return State{}, fmt.Errorf("radius: read state: %w", err)
	}
	if err := json.Unmarshal([]byte(names), &st.WiFiNames); err != nil {
		return State{}, fmt.Errorf("radius: read state: wifi_names: %w", err)
	}
	return st, nil
}

// SetEnabled sets enabled.
func (s *Store) SetEnabled(ctx context.Context, on bool) error {
	return s.exec(ctx, "enabled", `UPDATE radius_state SET enabled = ? WHERE id = 1`, on)
}

// SetPasswordWiFi sets password_wifi.
func (s *Store) SetPasswordWiFi(ctx context.Context, on bool) error {
	return s.exec(ctx, "password_wifi", `UPDATE radius_state SET password_wifi = ? WHERE id = 1`, on)
}

// SetWiFiNames replaces wifi_names.
func (s *Store) SetWiFiNames(ctx context.Context, names []string) error {
	if names == nil {
		names = []string{}
	}
	b, err := json.Marshal(names)
	if err != nil {
		return fmt.Errorf("radius: encode wifi_names: %w", err)
	}
	return s.exec(ctx, "wifi_names", `UPDATE radius_state SET wifi_names = ? WHERE id = 1`, string(b))
}

// RecordOutcome records a converge's hash, outcome and reason.
func (s *Store) RecordOutcome(ctx context.Context, hash, outcome, reason string) error {
	return s.exec(ctx, "outcome", `UPDATE radius_state SET hash = ?, outcome = ?, reason = ? WHERE id = 1`, hash, outcome, reason)
}

func (s *Store) exec(ctx context.Context, what, q string, args ...any) error {
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("radius: write %s: %w", what, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("radius: write %s: radius_state has no row (%d, %v)", what, n, err)
	}
	return nil
}
