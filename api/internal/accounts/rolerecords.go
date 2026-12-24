package accounts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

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
// tables, on the designations' one handle. now stamps a write's times
// (geekdojo/geekdojo-brain#1289).
type RoleRecords struct {
	db  *sql.DB
	now func() time.Time
}

var _ RoleRecord = (*RoleRecords)(nil)

// RoleRecords is the role store in the designations' own rasputin.db, on
// their clock. It does no I/O: All and each write create the tables when
// absent.
func (d *Designations) RoleRecords() *RoleRecords { return &RoleRecords{db: d.db, now: d.now} }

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

// ErrRoleNameTaken is a write whose name another stored role has, compared
// without case (the roles table's UNIQUE name).
var ErrRoleNameTaken = errors.New("roles: another role has that name")

// ErrNoStoredRole is an edit of a role the store doesn't hold.
var ErrNoStoredRole = errors.New("roles: no such role")

// Define stores def, a new custom role with its operations, and returns
// the complete table read back in the same transaction
// (geekdojo/geekdojo-brain#1289). A row with def's id already there is the
// role's own earlier write, a retried step's, and is kept as it is.
func (r *RoleRecords) Define(ctx context.Context, def authz.RoleDef) (*authz.RoleTable, error) {
	return r.write(ctx, "define", func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM roles WHERE id = ?`, def.ID).Scan(&n); err != nil || n > 0 {
			return err
		}
		at := r.now().UnixMilli()
		if _, err := tx.ExecContext(ctx, `INSERT INTO roles (id, name, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
			def.ID, def.Name, def.Description, at, at); err != nil {
			return nameTaken(err)
		}
		return addRoleOps(ctx, tx, def.ID, def.Ops)
	})
}

// Edit makes def the stored role's name, description and operations, and
// returns the complete table read back in the same transaction. It deletes
// only the rows of live operations def doesn't carry: a number this
// release doesn't know, or a retired one, is kept (capabilities.md §2.1).
// A role the store doesn't hold is ErrNoStoredRole.
func (r *RoleRecords) Edit(ctx context.Context, def authz.RoleDef) (*authz.RoleTable, error) {
	return r.write(ctx, "edit", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE roles SET name = ?, description = ?, updated_at = ? WHERE id = ?`,
			def.Name, def.Description, r.now().UnixMilli(), def.ID)
		if err != nil {
			return nameTaken(err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return errors.Join(ErrNoStoredRole, err)
		}
		rows, err := tx.QueryContext(ctx, `SELECT operation FROM role_operations WHERE role_id = ?`, def.ID)
		if err != nil {
			return err
		}
		var drop []int64
		for rows.Next() {
			var op any
			if err := rows.Scan(&op); err != nil {
				_ = rows.Close()
				return err
			}
			n, ok := op.(int64)
			if ok && n >= 1 && n <= 65535 && authz.Operation(n).Name() != "" && !slices.Contains(def.Ops, authz.Operation(n)) {
				drop = append(drop, n)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, n := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM role_operations WHERE role_id = ? AND operation = ?`, def.ID, n); err != nil {
				return err
			}
		}
		return addRoleOps(ctx, tx, def.ID, def.Ops)
	})
}

// Delete removes the stored role id, and its operations by cascade, and
// returns the complete table read back in the same transaction. A role
// already gone is no error.
func (r *RoleRecords) Delete(ctx context.Context, id string) (*authz.RoleTable, error) {
	return r.write(ctx, "delete", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id)
		return err
	})
}

// write runs do and reads every role back in one transaction, commits,
// and returns the complete table it read: the table is never one read
// apart from the write. Any failure rolls the whole write back.
func (r *RoleRecords) write(ctx context.Context, what string, do func(tx *sql.Tx) error) (*authz.RoleTable, error) {
	if _, err := r.db.ExecContext(ctx, rolesSchema); err != nil {
		return nil, fmt.Errorf("roles: %s: create the tables: %w", what, err)
	}
	var defs []authz.RoleDef
	err := inTx(ctx, r.db, "roles: "+what, func(tx *sql.Tx) error {
		if err := do(tx); err != nil {
			return err
		}
		all, byID, err := readRoles(ctx, tx)
		if err != nil {
			return err
		}
		if err := readRoleOps(ctx, tx, all, byID); err != nil {
			return err
		}
		defs = all
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("roles: %s: %w", what, err)
	}
	return authz.NewRoleTable(defs), nil
}

// addRoleOps gives the role id each of ops it lacks.
func addRoleOps(ctx context.Context, tx *sql.Tx, id string, ops []authz.Operation) error {
	for _, o := range ops {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO role_operations (role_id, operation) VALUES (?, ?)`, id, int64(o)); err != nil {
			return err
		}
	}
	return nil
}

// nameTaken turns the roles table's name conflict into ErrRoleNameTaken.
// SQLite names the column: "UNIQUE constraint failed: roles.name".
func nameTaken(err error) error {
	if err != nil && strings.Contains(err.Error(), "roles.name") {
		return ErrRoleNameTaken
	}
	return err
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
