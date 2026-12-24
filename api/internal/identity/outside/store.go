// Package outside is the outside apps and devices an administrator adds to
// the sign-in service by hand (geekdojo/geekdojo-brain#1032, Identity 7.8;
// app-sso.md §10): an OIDC server, a SAML server or a SAML network device.
// Each is a client of the app door, rendered through the one app-client path
// (flows.RenderAppClient, flows.RenderSAMLClient) and added, edited and
// removed as a job. A client secret lives only in the secret store, at
// devices/outside-apps/ext-<n>, and in the identity service's file vault.
package outside

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// schema is the outside apps' table in rasputin.db. seq is AUTOINCREMENT, so
// an outside id (ext-<seq>) is never reused. job_id is the add job that wrote
// the row, so a re-run of the add finds it. Every statement is idempotent.
const schema = `
CREATE TABLE IF NOT EXISTS outside_apps (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id  TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT '',
    protocol   TEXT NOT NULL DEFAULT '',
    shape      TEXT NOT NULL DEFAULT '',
    state      TEXT NOT NULL DEFAULT '',
    spec       TEXT NOT NULL DEFAULT '{}',
    secret_set INTEGER NOT NULL DEFAULT 0,
    job_id     TEXT NOT NULL DEFAULT ''
);
`

// ErrNotFound is a row the table does not hold.
var ErrNotFound = errors.New("outside: no such outside app")

// errTaken is an insert whose client id another row holds.
var errTaken = errors.New("outside: the client id is taken")

// Row is one outside_apps row as stored: nothing in it is trusted until
// classify reads it.
type Row struct {
	Seq       int64
	ClientID  string
	Name      string
	Kind      string
	Protocol  string
	Shape     string
	State     string
	Spec      string
	SecretSet bool
	JobID     string
}

// ID is the row's outside id, ext-<seq>.
func (r Row) ID() string { return idPrefix + strconv.FormatInt(r.Seq, 10) }

// idPrefix starts every outside id, and every outside OIDC client's id.
const idPrefix = "ext-"

// SeqOf is the seq an outside id names, and whether it names one.
func SeqOf(id string) (int64, bool) {
	s, ok := strings.CutPrefix(id, idPrefix)
	if !ok || s == "" || s[0] == '0' || len(s) > 18 {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n > 0
}

// Store is the outside_apps table, the package's model service.
type Store struct{ db *sql.DB }

// OpenStore opens the api's database at path with the standard pragmas and
// the table, and returns the store.
func OpenStore(ctx context.Context, path string) (*Store, error) {
	db, err := dbutil.Open(ctx, path, schema, "outside")
	if err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

// NewStore applies the schema to db and returns the store.
func NewStore(ctx context.Context, db *sql.DB) (*Store, error) {
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, fmt.Errorf("outside: apply schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

const columns = `seq, client_id, name, kind, protocol, shape, state, spec, secret_set, job_id`

type scanner interface{ Scan(dest ...any) error }

func scanRow(sc scanner) (Row, error) {
	var r Row
	err := sc.Scan(&r.Seq, &r.ClientID, &r.Name, &r.Kind, &r.Protocol, &r.Shape, &r.State, &r.Spec, &r.SecretSet, &r.JobID)
	return r, err
}

// List is every row, by seq.
func (s *Store) List(ctx context.Context) ([]Row, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+columns+` FROM outside_apps ORDER BY seq`)
	if err != nil {
		return nil, fmt.Errorf("outside: list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Row
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, fmt.Errorf("outside: list: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("outside: list: %w", err)
	}
	return out, nil
}

func (s *Store) one(ctx context.Context, where string, arg any) (Row, error) {
	r, err := scanRow(s.db.QueryRowContext(ctx, `SELECT `+columns+` FROM outside_apps WHERE `+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return Row{}, ErrNotFound
	}
	if err != nil {
		return Row{}, fmt.Errorf("outside: read: %w", err)
	}
	return r, nil
}

// Get is the row with seq.
func (s *Store) Get(ctx context.Context, seq int64) (Row, error) { return s.one(ctx, `seq = ?`, seq) }

// ByClientID is the row with client id clientID.
func (s *Store) ByClientID(ctx context.Context, clientID string) (Row, error) {
	return s.one(ctx, `client_id = ?`, clientID)
}

// ByJob is the row add job jobID wrote.
func (s *Store) ByJob(ctx context.Context, jobID string) (Row, error) {
	return s.one(ctx, `job_id = ? AND job_id != ''`, jobID)
}

// ClientIDTaken reports whether a row holds clientID.
func (s *Store) ClientIDTaken(ctx context.Context, clientID string) (bool, error) {
	_, err := s.ByClientID(ctx, clientID)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// Insert writes r as a new row and returns it with its seq. An OIDC row's
// client id is its outside id, which the seq decides, so a row with no
// client id gets ext-<seq> in the same transaction. A client id another row
// holds is errTaken.
func (s *Store) Insert(ctx context.Context, r Row) (Row, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Row{}, fmt.Errorf("outside: insert: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	cid := r.ClientID
	if cid == "" {
		cid = "pending:" + r.JobID
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO outside_apps (client_id, name, kind, protocol, shape, state, spec, secret_set, job_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, cid, r.Name, r.Kind, r.Protocol, r.Shape, r.State, r.Spec, r.SecretSet, r.JobID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return Row{}, errTaken
		}
		return Row{}, fmt.Errorf("outside: insert: %w", err)
	}
	if r.Seq, err = res.LastInsertId(); err != nil {
		return Row{}, fmt.Errorf("outside: insert: %w", err)
	}
	if r.ClientID == "" {
		r.ClientID = r.ID()
		if _, err := tx.ExecContext(ctx, `UPDATE outside_apps SET client_id = ? WHERE seq = ?`, r.ClientID, r.Seq); err != nil {
			return Row{}, fmt.Errorf("outside: insert: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return Row{}, fmt.Errorf("outside: insert: %w", err)
	}
	return r, nil
}

// Update writes r's name, shape, state, spec and secret_set over its row.
func (s *Store) Update(ctx context.Context, r Row) error {
	res, err := s.db.ExecContext(ctx, `UPDATE outside_apps SET name = ?, shape = ?, state = ?, spec = ?, secret_set = ? WHERE seq = ?`,
		r.Name, r.Shape, r.State, r.Spec, r.SecretSet, r.Seq)
	if err != nil {
		return fmt.Errorf("outside: update: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetState sets the row's state; an absent row is ErrNotFound.
func (s *Store) SetState(ctx context.Context, seq int64, state string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE outside_apps SET state = ? WHERE seq = ?`, state, seq)
	if err != nil {
		return fmt.Errorf("outside: set state: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete deletes the row; an absent one is done.
func (s *Store) Delete(ctx context.Context, seq int64) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM outside_apps WHERE seq = ?`, seq); err != nil {
		return fmt.Errorf("outside: delete: %w", err)
	}
	return nil
}
