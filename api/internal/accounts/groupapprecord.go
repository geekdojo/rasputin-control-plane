package accounts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// The api's record of the apps each group lists (geekdojo/geekdojo-brain#1196):
// one row per group and client id in rasputin.db, beside group_roles and of
// the same shape, so both tables share groupRows. accounts.set_group_apps
// writes it after the identity service holds each listed client's mapper,
// accounts.delete_group removes a group's rows, and the sync (GroupAppSync)
// gives each member what the rows imply. The table is new in this release,
// so no earlier shape exists to migrate.

const groupAppsSchema = `
CREATE TABLE IF NOT EXISTS group_apps (
    group_id  TEXT NOT NULL,
    client_id TEXT NOT NULL,
    PRIMARY KEY (group_id, client_id)
);
`

// GroupAppReader reads every group's listed apps (*GroupApps): the sync's
// and the acknowledgement's view of the record.
type GroupAppReader interface {
	All(ctx context.Context) (map[string][]string, error)
}

// GroupAppRecord is the record as the changes use it (*GroupApps).
type GroupAppRecord interface {
	GroupAppReader
	Set(ctx context.Context, groupID string, clients []string) error
	Delete(ctx context.Context, groupID string) error
}

// GroupApps is the model service over the group_apps table, on the
// designations' one handle.
type GroupApps struct{ db *sql.DB }

var _ GroupAppRecord = (*GroupApps)(nil)

// GroupApps is the group_apps table in the designations' own rasputin.db,
// on its one handle, created when absent; every other table is left as it
// is.
func (d *Designations) GroupApps(ctx context.Context) (*GroupApps, error) {
	if _, err := d.db.ExecContext(ctx, groupAppsSchema); err != nil {
		return nil, fmt.Errorf("group apps: create the table: %w", err)
	}
	return &GroupApps{db: d.db}, nil
}

// rows is the table as groupRows, each set sorted with no repeat.
func (g *GroupApps) rows() groupRows {
	return groupRows{db: g.db, label: "group apps", clear: `DELETE FROM group_apps WHERE group_id = ?`,
		insert: `INSERT INTO group_apps (group_id, client_id) VALUES (?, ?)`,
		all:    `SELECT group_id, client_id FROM group_apps ORDER BY group_id, client_id`,
		norm:   func(vs []string) []string { return slices.Compact(slices.Sorted(slices.Values(vs))) }}
}

// Set makes clients the group's whole set of rows, in one transaction; none
// removes every row of the group.
func (g *GroupApps) Set(ctx context.Context, groupID string, clients []string) error {
	return g.rows().set(ctx, groupID, clients)
}

// Delete removes every row of the group.
func (g *GroupApps) Delete(ctx context.Context, groupID string) error {
	return g.Set(ctx, groupID, nil)
}

// RemoveClient removes clientID's row from every group, when its app is
// deleted (geekdojo/geekdojo-brain#1205); every other client's rows stay. A
// client no group lists is not an error; an empty client id is.
func (g *GroupApps) RemoveClient(ctx context.Context, clientID string) error {
	if clientID == "" {
		return errors.New("group apps: no client id")
	}
	if _, err := g.db.ExecContext(ctx, `DELETE FROM group_apps WHERE client_id = ?`, clientID); err != nil {
		return fmt.Errorf("group apps: remove a client: %w", err)
	}
	return nil
}

// All is every group's listed client ids, each set sorted. A group with no
// rows is not in it.
func (g *GroupApps) All(ctx context.Context) (map[string][]string, error) {
	return g.rows().read(ctx)
}

// groupRows is a table of (group id, value) rows, the shape group_roles and
// group_apps share (ARCH-DRY). Its statements are package constants, never
// input; norm puts a set in the form the table holds.
type groupRows struct {
	db                 *sql.DB
	label              string
	clear, insert, all string
	norm               func([]string) []string
}

// set makes values the group's whole set of rows, in one transaction.
func (r groupRows) set(ctx context.Context, groupID string, values []string) error {
	return inTx(ctx, r.db, r.label, func(tx *sql.Tx) error { return r.setTx(ctx, tx, groupID, values) })
}

// setTx makes values the group's whole set of rows inside tx, a
// transaction on the same database (geekdojo/geekdojo-brain#1287: the group
// roles' two tables are written in one).
func (r groupRows) setTx(ctx context.Context, tx *sql.Tx, groupID string, values []string) error {
	if groupID == "" {
		return errors.New(r.label + ": no group id")
	}
	if _, err := tx.ExecContext(ctx, r.clear, groupID); err != nil {
		return fmt.Errorf("%s: clear: %w", r.label, err)
	}
	for _, v := range r.norm(values) {
		if _, err := tx.ExecContext(ctx, r.insert, groupID, v); err != nil {
			return fmt.Errorf("%s: insert: %w", r.label, err)
		}
	}
	return nil
}

// inTx runs do in one transaction on db and commits it; any failure rolls
// it back whole.
func inTx(ctx context.Context, db *sql.DB, label string, do func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%s: begin: %w", label, err)
	}
	defer func() { _ = tx.Rollback() }() // after Commit, Rollback is a no-op
	if err := do(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: commit: %w", label, err)
	}
	return nil
}

// read is every group's rows, in the table's order.
func (r groupRows) read(ctx context.Context) (map[string][]string, error) {
	rows, err := r.db.QueryContext(ctx, r.all)
	if err != nil {
		return nil, fmt.Errorf("%s: read: %w", r.label, err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var gid, v string
		if err := rows.Scan(&gid, &v); err != nil {
			return nil, fmt.Errorf("%s: read: %w", r.label, err)
		}
		out[gid] = append(out[gid], v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%s: read: %w", r.label, err)
	}
	return out, nil
}
