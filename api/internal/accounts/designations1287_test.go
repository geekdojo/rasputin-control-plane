package accounts

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// geekdojo/geekdojo-brain#1287: a designation holds a role set.

// previousDesignations is the previous release's designations table, with
// one row.
const previousDesignations = `
CREATE TABLE designations (sub TEXT PRIMARY KEY, console_role TEXT NOT NULL, app_role TEXT NOT NULL,
    reason TEXT NOT NULL, created_at INTEGER NOT NULL, network TEXT NOT NULL DEFAULT '');
INSERT INTO designations VALUES ('old', 'admin', 'admin', 'reset', 1, '');`

// storedRow is a row's console_role and roles columns as stored.
func storedRow(t *testing.T, d *Designations, sub string) (string, sql.NullString) {
	t.Helper()
	var console string
	var roles sql.NullString
	if err := d.db.QueryRowContext(t.Context(), `SELECT console_role, roles FROM designations WHERE sub = ?`, sub).Scan(&console, &roles); err != nil {
		t.Fatal(err)
	}
	return console, roles
}

// TC-1287-24: opening a previous release's table twice adds a nullable
// roles column with no default; the old row reads it NULL; the previous
// release's INSERT still succeeds.
func TestDesignations_TC1287_24_Upgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rasputin.db")
	old, err := dbutil.Open(t.Context(), path, previousDesignations, "old")
	if err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	var d *Designations
	for i := range 2 {
		if d, err = OpenDesignations(t.Context(), path, time.Now); err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		if i == 0 {
			_ = d.Close()
		}
	}
	t.Cleanup(func() { _ = d.Close() })
	var notNull int
	var dflt sql.NullString
	if err := d.db.QueryRowContext(t.Context(), `SELECT "notnull", dflt_value FROM pragma_table_info('designations') WHERE name = 'roles'`).
		Scan(&notNull, &dflt); err != nil || notNull != 0 || dflt.Valid {
		t.Errorf("the roles column: notnull %d, default %v (%v)", notNull, dflt, err)
	}
	if _, roles := storedRow(t, d, "old"); roles.Valid {
		t.Errorf("the old row's roles %v, want NULL", roles)
	}
	if _, err := d.db.ExecContext(t.Context(), `INSERT INTO designations (sub, console_role, app_role, network, reason, created_at)
		VALUES ('prev', 'operator', '', '', 'grant', 2)`); err != nil {
		t.Errorf("the previous release's INSERT: %v", err)
	}
}

// TC-1287-25: a row reads as its console_role plus the custom roles of its
// roles column; an unreadable roles column counts as no custom role.
func TestDesignations_TC1287_25_MergeRoles(t *testing.T) {
	d, _ := openDesignations(t)
	for _, c := range []struct {
		sub, console string
		roles        any
		want         []string
	}{
		{"a", "admin", nil, []string{"admin"}},
		{"b", "admin", `["operator","r-aaaaaaaaaaaa"]`, []string{"admin", "r-aaaaaaaaaaaa"}},
		{"c", "", `["r-aaaaaaaaaaaa"]`, []string{"r-aaaaaaaaaaaa"}},
		{"d", "operator", "not json", []string{"operator"}},
	} {
		if _, err := d.db.ExecContext(t.Context(), `INSERT INTO designations (sub, console_role, app_role, network, reason, created_at, roles)
			VALUES (?, ?, '', '', 'grant', 1, ?)`, c.sub, c.console, c.roles); err != nil {
			t.Fatal(err)
		}
		x, ok, err := d.Get(t.Context(), c.sub)
		if err != nil || !ok || !slices.Equal(x.Roles, c.want) {
			t.Errorf("%s: roles %v (%v %v), want %v", c.sub, x.Roles, ok, err, c.want)
		}
	}
}

// TC-1287-26: ChooseRoles stores the built-in role covering the built-in
// ones chosen, never one read from a custom role's operations, and the whole
// set in roles; Withdraw(console) empties both; Choose refuses the console
// level and writes nothing; a row with no roles stores roles NULL.
func TestDesignations_TC1287_26_ChooseRoles(t *testing.T) {
	d, _ := openDesignations(t)
	const rx = "r-aaaaaaaaaaaa"
	for _, c := range []struct {
		roles   []string
		console string
		stored  string
	}{
		{[]string{"operator", rx}, "operator", `["operator","r-aaaaaaaaaaaa"]`},
		{[]string{"viewer", "operator"}, "operator", `["operator","viewer"]`},
		{[]string{rx}, "", `["r-aaaaaaaaaaaa"]`},
	} {
		if err := d.ChooseRoles(t.Context(), "s", c.roles); err != nil {
			t.Fatal(err)
		}
		console, roles := storedRow(t, d, "s")
		if console != c.console || roles.String != c.stored {
			t.Errorf("ChooseRoles(%v): console_role %q, roles %v, want %q %s", c.roles, console, roles, c.console, c.stored)
		}
	}
	if err := d.Choose(t.Context(), "s", LevelApp, string(AppAdmin)); err != nil {
		t.Fatal(err)
	}
	if err := d.Withdraw(t.Context(), "s", LevelConsole); err != nil {
		t.Fatal(err)
	}
	if console, roles := storedRow(t, d, "s"); console != "" || roles.Valid {
		t.Errorf("after Withdraw(console): %q %v", console, roles)
	}
	if err := d.Choose(t.Context(), "n", LevelConsole, "operator"); err == nil {
		t.Error("Choose took the console level")
	}
	if _, ok, _ := d.Get(t.Context(), "n"); ok {
		t.Error("a refused Choose wrote a row")
	}
	if err := d.ChooseRoles(t.Context(), "n", nil); err == nil {
		t.Error("ChooseRoles took no roles")
	}
}

// TC-1287-27 (the row's part): a designation of a custom role alone, with
// no app or network level, is a row that stays and is Valid; a row naming
// "" among its roles is refused. firstAdminRoles still gives console admin.
func TestDesignations_TC1287_27_CustomRoleAlone(t *testing.T) {
	d, _ := openDesignations(t)
	const rx = "r-aaaaaaaaaaaa"
	if err := d.ChooseRoles(t.Context(), "s", []string{rx}); err != nil {
		t.Fatal(err)
	}
	x, ok, err := d.Get(t.Context(), "s")
	if err != nil || !ok || !slices.Equal(x.Roles, []string{rx}) || x.ConsoleRole != "" {
		t.Fatalf("the row %+v %v %v", x, ok, err)
	}
	if err := x.Valid(); err != nil {
		t.Errorf("Valid: %v", err)
	}
	x.Roles = []string{rx, ""}
	if err := x.Valid(); err == nil {
		t.Error("an empty role was Valid")
	}
	if firstAdminRoles.ConsoleRole != "admin" || !slices.Equal(firstAdminRoles.Roles, []string{"admin"}) {
		t.Errorf("firstAdminRoles %+v", firstAdminRoles)
	}
}

// TC-1287-33: Normalize writes each row's roles column as it reads: a
// previous release's reset row gets ["admin"]; a row whose console_role an
// older release changed over its roles gets that role plus the custom ones;
// a consistent row isn't written; the other columns never change.
func TestDesignations_TC1287_33_Normalize(t *testing.T) {
	d, _ := openDesignations(t)
	for _, q := range []string{
		`INSERT INTO designations (sub, console_role, app_role, network, reason, created_at, roles) VALUES ('reset', 'admin', 'admin', 'gear-admin', 'reset', 11, NULL)`,
		`INSERT INTO designations (sub, console_role, app_role, network, reason, created_at, roles) VALUES ('older', 'viewer', '', '', 'grant', 12, '["operator","r-aaaaaaaaaaaa"]')`,
		`INSERT INTO designations (sub, console_role, app_role, network, reason, created_at, roles) VALUES ('ok', 'operator', 'user', '', 'waiting', 13, '["operator"]')`,
	} {
		if _, err := d.db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		console, app, network, reason string
		created                       int64
	}
	others := func() map[string]row {
		out := map[string]row{}
		rows, err := d.db.QueryContext(t.Context(), `SELECT sub, console_role, app_role, network, reason, created_at FROM designations`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sub string
			var r row
			if err := rows.Scan(&sub, &r.console, &r.app, &r.network, &r.reason, &r.created); err != nil {
				t.Fatal(err)
			}
			out[sub] = r
		}
		return out
	}
	before := others()
	n, err := d.Normalize(t.Context())
	if err != nil || n != 2 {
		t.Fatalf("Normalize = %d, %v, want 2 rows written", n, err)
	}
	for sub, want := range map[string]string{"reset": `["admin"]`, "older": `["r-aaaaaaaaaaaa","viewer"]`, "ok": `["operator"]`} {
		if _, roles := storedRow(t, d, sub); roles.String != want {
			t.Errorf("%s: roles %v, want %s", sub, roles, want)
		}
	}
	after := others()
	for sub, r := range before {
		if after[sub] != r {
			t.Errorf("%s: columns changed %+v to %+v", sub, r, after[sub])
		}
	}
	if n, err := d.Normalize(t.Context()); err != nil || n != 0 {
		t.Errorf("a second Normalize = %d, %v", n, err)
	}
}
