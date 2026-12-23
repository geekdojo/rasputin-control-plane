package accounts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// The role store (geekdojo/geekdojo-brain#1286, Identity 11.2): each custom
// role and the operations it carries, by number, in rasputin.db. The
// built-in roles come from code and are never stored. A read changes and
// deletes no row: a row this release can't use is skipped and kept.

const rolesSchema = `
CREATE TABLE IF NOT EXISTS roles (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,  -- unix milliseconds
    updated_at  INTEGER NOT NULL   -- unix milliseconds
);
CREATE TABLE IF NOT EXISTS role_operations (
    role_id   TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    operation INTEGER NOT NULL,
    PRIMARY KEY (role_id, operation)
);
`

// RoleRecord is the role store as the loader reads it (*RoleRecords).
type RoleRecord interface {
	All(ctx context.Context) ([]authz.RoleDef, error)
}

// RoleRecords is the model service over the roles and role_operations
// tables, on the designations' one handle.
type RoleRecords struct{ db *sql.DB }

var _ RoleRecord = (*RoleRecords)(nil)

// RoleRecords is the role store in the designations' own rasputin.db. It
// does no I/O: All creates the tables when absent.
func (d *Designations) RoleRecords() *RoleRecords { return &RoleRecords{db: d.db} }

// All is every stored custom role with its operations, read in one
// snapshot. It first creates the tables when absent, so a failed create is
// tried again by the next read. A roles row with a NULL id, and an
// operation that is not a whole number in 1..65535, are skipped. Any other
// failure, a role row that has an id but can't be read whole included,
// fails the whole read: a role is never dropped silently.
func (r *RoleRecords) All(ctx context.Context) ([]authz.RoleDef, error) {
	if _, err := r.db.ExecContext(ctx, rolesSchema); err != nil {
		return nil, fmt.Errorf("roles: read: create the tables: %w", err)
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("roles: read: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // read-only: nothing to keep
	defs, byID, err := readRoles(ctx, tx)
	if err != nil {
		return nil, fmt.Errorf("roles: read: %w", err)
	}
	if err := readRoleOps(ctx, tx, defs, byID); err != nil {
		return nil, fmt.Errorf("roles: read: %w", err)
	}
	return defs, nil
}

// readRoles is every roles row that has an id, and each one's index.
func readRoles(ctx context.Context, tx *sql.Tx) ([]authz.RoleDef, map[string]int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, description FROM roles ORDER BY id`)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var defs []authz.RoleDef
	byID := map[string]int{}
	for rows.Next() {
		var (
			id         sql.NullString
			name, desc sql.NullString
		)
		if err := rows.Scan(&id, &name, &desc); err != nil {
			return nil, nil, err
		}
		if !id.Valid {
			continue
		}
		if !name.Valid || !desc.Valid {
			return nil, nil, fmt.Errorf("role %s has no name or description", id.String)
		}
		byID[id.String] = len(defs)
		defs = append(defs, authz.RoleDef{ID: id.String, Name: name.String, Description: desc.String})
	}
	return defs, byID, rows.Err()
}

// readRoleOps adds each role_operations row's operation to its role.
func readRoleOps(ctx context.Context, tx *sql.Tx, defs []authz.RoleDef, byID map[string]int) error {
	rows, err := tx.QueryContext(ctx, `SELECT role_id, operation FROM role_operations ORDER BY role_id, operation`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			id sql.NullString
			op any
		)
		if err := rows.Scan(&id, &op); err != nil {
			return err
		}
		n, ok := op.(int64)
		i, found := byID[id.String]
		if !id.Valid || !found || !ok || n < 1 || n > 65535 {
			continue
		}
		defs[i].Ops = append(defs[i].Ops, authz.Operation(n))
	}
	return rows.Err()
}

// LoadRoleTable is one read of the store, as the complete role table.
func LoadRoleTable(ctx context.Context, rec RoleRecord) (*authz.RoleTable, error) {
	defs, err := rec.All(ctx)
	if err != nil {
		return nil, err
	}
	return authz.NewRoleTable(defs), nil
}

// LoaderRoles is the current role table as the loader swaps it
// (*authz.Roles).
type LoaderRoles interface {
	Current() *authz.RoleTable
	Replace(t *authz.RoleTable) error
}

// RoleLoaderDeps are a RoleLoader's collaborators.
type RoleLoaderDeps struct {
	Records RoleRecord
	Roles   LoaderRoles
	Log     *slog.Logger
}

// RoleLoader reads the store into the current role table. A read that
// fails keeps the table as it is: a degraded table stays degraded, and a
// complete one is never degraded by a failed reload. While the table is
// degraded it reads again at each drain pass's end, so custom roles come
// back on that fact, never on a timer. It is an events.PassSink.
type RoleLoader struct {
	d   RoleLoaderDeps
	log *slog.Logger

	mu sync.Mutex
	// failing says the last read failed, so an outage is one record.
	failing bool
}

var _ events.PassSink = (*RoleLoader)(nil)

// NewRoleLoader checks d and returns the loader. It does no I/O.
func NewRoleLoader(d RoleLoaderDeps) (*RoleLoader, error) {
	if d.Records == nil || d.Roles == nil || d.Log == nil {
		return nil, errors.New("accounts: NewRoleLoader: a collaborator is nil")
	}
	return &RoleLoader{d: d, log: d.Log.With("component", "accounts")}, nil
}

// Load reads the store and makes it the current table, with one INFO
// record of how many custom roles count. On failure it returns the error
// and leaves the table; the caller says what that means.
func (l *RoleLoader) Load(ctx context.Context) error {
	_, err := l.load(ctx)
	return err
}

// load is Load, also reporting whether a failure began an outage.
func (l *RoleLoader) load(ctx context.Context) (bool, error) {
	t, err := LoadRoleTable(ctx, l.d.Records)
	if err == nil {
		err = l.d.Roles.Replace(t)
	}
	l.mu.Lock()
	first := err != nil && !l.failing
	l.failing = err != nil
	l.mu.Unlock()
	if err != nil {
		return first, err
	}
	l.log.LogAttrs(ctx, slog.LevelInfo, "The roles were loaded.",
		slog.String("event", "accounts.roles.loaded"), slog.Int("count", len(t.Roles())-len(authz.RoleNames())))
	return false, nil
}

// PassStarted does nothing.
func (l *RoleLoader) PassStarted(context.Context, uint64) {}

// PassEnded reads the store again while the current table is degraded. A
// read that fails is one WARN per outage.
func (l *RoleLoader) PassEnded(ctx context.Context, _ uint64) {
	if !l.d.Roles.Current().Degraded() {
		return
	}
	if first, err := l.load(ctx); first {
		l.log.LogAttrs(ctx, slog.LevelWarn, "The roles could not be read, so only the built-in roles count. They are read again on the next pass.",
			slog.String("event", "accounts.roles.unreadable"), slog.String("err_kind", ErrKind(err)), slog.String("err", err.Error()))
	}
}
