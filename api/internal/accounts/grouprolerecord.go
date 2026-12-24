package accounts

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// The api's own record of each group's console roles
// (geekdojo/geekdojo-brain#1195): one row per group and role in rasputin.db.
// accounts.set_group_role writes it after the identity service kept the
// change, accounts.delete_group removes a group's rows, and the integrity
// check (GroupRoleIntegrity) puts the identity service back to it.
//
// A group carries any role of the role table (geekdojo/geekdojo-brain#1287,
// capabilities.md §7.2): group_roles holds only the built-in roles, which an
// older release's integrity check knows, and group_roles_ext, of the same
// columns, every other role, so a fallback's check never meets a role it
// would refuse.

const groupRolesSchema = `
CREATE TABLE IF NOT EXISTS group_roles (
    group_id TEXT NOT NULL,
    role     TEXT NOT NULL,
    PRIMARY KEY (group_id, role)
);
CREATE TABLE IF NOT EXISTS group_roles_ext (
    group_id TEXT NOT NULL,
    role     TEXT NOT NULL,
    PRIMARY KEY (group_id, role)
);
`

// GroupRoleRecord is the record as the changes and the integrity check use
// it (*GroupRoles).
type GroupRoleRecord interface {
	Set(ctx context.Context, groupID string, roles []string) error
	Delete(ctx context.Context, groupID string) error
	All(ctx context.Context) (map[string][]string, error)
}

// GroupRoles is the model service over the group_roles table. owned says
// Close closes the database: false when it shares Designations' handle.
type GroupRoles struct {
	db    *sql.DB
	owned bool
}

var _ GroupRoleRecord = (*GroupRoles)(nil)

// OpenGroupRoles opens the table in the database at dbPath, creating it
// when absent and leaving every other table as it is.
func OpenGroupRoles(ctx context.Context, dbPath string) (*GroupRoles, error) {
	db, err := dbutil.Open(ctx, dbPath, groupRolesSchema, "group_roles")
	if err != nil {
		return nil, err
	}
	return &GroupRoles{db: db, owned: true}, nil
}

// GroupRoles is the group_roles table in the designations' own rasputin.db,
// on its one handle, created when absent: main opens the database once
// (geekdojo/geekdojo-brain#1195).
func (d *Designations) GroupRoles(ctx context.Context) (*GroupRoles, error) {
	if _, err := d.db.ExecContext(ctx, groupRolesSchema); err != nil {
		return nil, fmt.Errorf("group roles: create the table: %w", err)
	}
	return &GroupRoles{db: d.db}, nil
}

// Close closes the database it opened; one it shares stays open.
func (g *GroupRoles) Close() error {
	if !g.owned {
		return nil
	}
	return g.db.Close()
}

// builtin and ext are the two tables as groupRows, each set normalised as
// console roles.
func (g *GroupRoles) builtin() groupRows {
	return groupRows{db: g.db, label: "group roles", clear: `DELETE FROM group_roles WHERE group_id = ?`,
		insert: `INSERT INTO group_roles (group_id, role) VALUES (?, ?)`,
		all:    `SELECT group_id, role FROM group_roles ORDER BY group_id, role`, norm: authz.RoleSet}
}

func (g *GroupRoles) ext() groupRows {
	return groupRows{db: g.db, label: "group roles", clear: `DELETE FROM group_roles_ext WHERE group_id = ?`,
		insert: `INSERT INTO group_roles_ext (group_id, role) VALUES (?, ?)`,
		all:    `SELECT group_id, role FROM group_roles_ext ORDER BY group_id, role`, norm: authz.RoleSet}
}

// Set makes roles the group's whole set of rows, in one transaction: the
// built-in roles in group_roles and every other role in group_roles_ext.
// None removes every row of the group from both.
func (g *GroupRoles) Set(ctx context.Context, groupID string, roles []string) error {
	var builtin, other []string
	for _, r := range roles {
		if slices.Contains(authz.RoleNames(), r) {
			builtin = append(builtin, r)
		} else {
			other = append(other, r)
		}
	}
	return inTx(ctx, g.db, "group roles", func(tx *sql.Tx) error {
		if err := g.builtin().setTx(ctx, tx, groupID, builtin); err != nil {
			return err
		}
		return g.ext().setTx(ctx, tx, groupID, other)
	})
}

// Delete removes every row of the group, from both tables.
func (g *GroupRoles) Delete(ctx context.Context, groupID string) error {
	return g.Set(ctx, groupID, nil)
}

// All is every group's recorded roles, both tables' as one set, sorted. A
// group with no rows is not in it.
func (g *GroupRoles) All(ctx context.Context) (map[string][]string, error) {
	out, err := g.builtin().read(ctx)
	if err != nil {
		return nil, err
	}
	more, err := g.ext().read(ctx)
	if err != nil {
		return nil, err
	}
	for id, rs := range more {
		out[id] = authz.RoleSet(append(out[id], rs...))
	}
	return out, nil
}
