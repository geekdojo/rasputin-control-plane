package accounts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// Reason is why an account holds a designation.
type Reason string

// The reasons (geekdojo/geekdojo-brain#990). grant is any privileged grant
// to an account with a required action pending. reset (Identity 4.10's) and
// repair (the break-glass repair's, #321) are no longer written: a reset
// takes no role and designates nothing (geekdojo/geekdojo-brain#1287).
// first_admin (the first-run claim's), moved (Identity 5.1's moved operator)
// and waiting (C25, a moved operator who finished after another became
// administrator, which grants nothing until accounts.grant_waiting grants
// it) are no longer written:
// the cluster's first account is given its roles when it is created
// (geekdojo/geekdojo-brain#1167), and a row stored before still reads.
const (
	ReasonFirstAdmin Reason = "first_admin"
	ReasonMoved      Reason = "moved"
	ReasonReset      Reason = "reset"
	ReasonRepair     Reason = "repair"
	ReasonPrivileged Reason = "grant" // a privileged grant (C3)
	ReasonWaiting    Reason = "waiting"
)

var reasons = []Reason{ReasonFirstAdmin, ReasonMoved, ReasonReset, ReasonRepair, ReasonPrivileged, ReasonWaiting}

// Designation is a role an account will hold once its setup is complete
// (C29): console roles, app access, or both.
// accounts.grant_designated_role grants it and then clears it.
type Designation struct {
	Sub string
	// ConsoleRole is admin, operator or viewer; "" for none: the old
	// column, which an older release reads and writes. A row written here
	// holds authz.BuiltinCover(Roles) in it.
	ConsoleRole string
	// Roles is every console role designated, built-in and custom, as a
	// RoleSet: ConsoleRole's role plus the custom roles of the roles column
	// (mergeRoles, geekdojo/geekdojo-brain#1287). Nil for none.
	Roles []string
	// AppRole is the app access; "" for none.
	AppRole   AppLevel
	Reason    Reason
	CreatedAt time.Time
}

// Level is one field of a designation: the console role or the app access.
// The network column an older release wrote is never one
// (geekdojo/geekdojo-brain#1292): it is written empty and read only by
// Normalize, which clears the retired grant.
type Level string

// The levels.
const (
	LevelConsole Level = "console"
	LevelApp     Level = "app"
)

// designationsSchema is the designations table in rasputin.db.
const designationsSchema = `
CREATE TABLE IF NOT EXISTS designations (
    sub          TEXT PRIMARY KEY,         -- the identity service's subject
    console_role TEXT NOT NULL,            -- admin, operator, viewer or ''
    app_role     TEXT NOT NULL,            -- admin, user or ''
    reason       TEXT NOT NULL,            -- first_admin, moved, reset, repair, grant or waiting
    created_at   INTEGER NOT NULL          -- unix milliseconds
);
`

// designationsUpgrades add the network column to a table #990 created
// (geekdojo/geekdojo-brain#994) and the roles column, a JSON array of role
// IDs or NULL, with no default, so an older release's INSERT that names
// neither still succeeds (geekdojo/geekdojo-brain#1287). Each runs on every
// open; on a table that has the column it fails with "duplicate column
// name", which is expected.
var designationsUpgrades = []string{
	`ALTER TABLE designations ADD COLUMN network TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE designations ADD COLUMN roles TEXT`,
}

// Designations is the model service over the designations table: one row
// per designated account. Its callers are the grant workflow and its
// observer, the waiting count, the account changes' choices and the start
// sweep's Normalize.
type Designations struct {
	db  *sql.DB
	now func() time.Time
}

// OpenDesignations opens the table in the database at dbPath, creating it
// when absent.
func OpenDesignations(ctx context.Context, dbPath string, now func() time.Time) (*Designations, error) {
	if now == nil {
		return nil, errors.New("accounts: OpenDesignations: now is nil")
	}
	db, err := dbutil.Open(ctx, dbPath, designationsSchema, "designations")
	if err != nil {
		return nil, err
	}
	for _, up := range designationsUpgrades {
		if _, err := db.ExecContext(ctx, up); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			_ = db.Close()
			return nil, fmt.Errorf("designations: upgrade the schema: %w", err)
		}
	}
	return &Designations{db: db, now: now}, nil
}

// Close closes the database.
func (d *Designations) Close() error { return d.db.Close() }

// consoleRank and appRank check a field's value and order it; Valid reads
// them.
func consoleRank(role string) (int, bool) {
	switch role {
	case "":
		return 0, true
	case string(authz.Viewer):
		return 1, true
	case string(authz.Operator):
		return 2, true
	case string(authz.Admin):
		return 3, true
	}
	return 0, false
}

func appRank(level AppLevel) (int, bool) {
	switch level {
	case "":
		return 0, true
	case AppUser:
		return 1, true
	case AppAdmin:
		return 2, true
	}
	return 0, false
}

// Valid reports whether x names an account, known levels, at least one role
// (a console role, custom ones included, or app access, F-1287-01) and a
// known reason. An empty entry in Roles is refused.
func (x Designation) Valid() error {
	cr, okC := consoleRank(x.ConsoleRole)
	ar, okA := appRank(x.AppRole)
	switch {
	case x.Sub == "":
		return errors.New("accounts: a designation names no account")
	case !okC || !okA || slices.Contains(x.Roles, ""):
		return errors.New("accounts: a designation names an unknown role")
	case cr == 0 && len(x.Roles) == 0 && ar == 0:
		return errors.New("accounts: a designation names no role")
	}
	for _, r := range reasons {
		if x.Reason == r {
			return nil
		}
	}
	return errors.New("accounts: a designation names an unknown reason")
}

// Designate records x as it is, replacing any row sub holds, with a fresh
// created_at. No account change writes a row this way: it records a row
// whose reason only an earlier release wrote (moved, waiting, reset,
// repair), as a fixture of the tests that read one.
func (d *Designations) Designate(ctx context.Context, x Designation) error {
	if err := x.Valid(); err != nil {
		return err
	}
	return put(ctx, d.db, x, d.now().UTC())
}

// execer is the part of *sql.DB and *sql.Tx a write needs.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// put writes x's row as it is: its roles column the full role set, or NULL
// for none (storedRoles), and its network column empty, which an older release
// still inserts and reads (geekdojo/geekdojo-brain#1292).
func put(ctx context.Context, e execer, x Designation, created time.Time) error {
	if _, err := e.ExecContext(ctx, `
        INSERT INTO designations (sub, console_role, app_role, network, roles, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (sub) DO UPDATE SET console_role = excluded.console_role, app_role = excluded.app_role,
            network = excluded.network, roles = excluded.roles, reason = excluded.reason, created_at = excluded.created_at`,
		x.Sub, x.ConsoleRole, string(x.AppRole), "", storedRoles(x.Roles), string(x.Reason), created.UnixMilli()); err != nil {
		return fmt.Errorf("accounts: designate: %w", err)
	}
	return nil
}

// storedRoles is roles as the roles column holds them: a JSON array of the
// RoleSet, or NULL for none.
func storedRoles(roles []string) sql.NullString {
	if len(roles) == 0 {
		return sql.NullString{}
	}
	b, _ := json.Marshal(authz.RoleSet(roles)) // a []string always marshals
	return sql.NullString{String: string(b), Valid: true}
}

// mergeRoles is a row's role set, the one rule every read applies
// (geekdojo/geekdojo-brain#1287, capabilities.md §7.2): the built-in role
// console_role names, plus the entries of the roles column that aren't
// built-in. An older release writes console_role only, so it decides the
// built-in role; the custom roles come from the column only this release
// writes. A column that can't be parsed counts as no custom roles, which
// grants less; the start sweep writes it back (Normalize). Nil for none.
func mergeRoles(console string, stored sql.NullString) []string {
	var out []string
	if console != "" {
		out = append(out, console)
	}
	var rs []string
	if stored.Valid && json.Unmarshal([]byte(stored.String), &rs) == nil {
		for _, r := range rs {
			if !slices.Contains(authz.RoleNames(), r) {
				out = append(out, r)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return authz.RoleSet(out)
}

// set is x with level's field set to value. The console level is only ever
// emptied here, both its columns together: ChooseRoles is its one writer.
func (x Designation) set(level Level, value string) (Designation, error) {
	switch level {
	case LevelConsole:
		x.ConsoleRole, x.Roles = value, nil
	case LevelApp:
		x.AppRole = AppLevel(value)
	default:
		return Designation{}, fmt.Errorf("accounts: unknown designation level %q", level)
	}
	return x, nil
}

// Choose records an administrator's choice for sub: level's field becomes
// value, whatever it held, so the latest choice wins (F-994-02). The other
// fields, the reason and created_at of a row already there are kept; a new
// row's reason is grant. A waiting row's pre-fill is discarded
// (F-1004-02): the row then holds only the chosen field, reason grant, with
// a fresh created_at, so a lesser grant never yields the pre-filled roles.
//
// The console level is refused, and nothing is written: ChooseRoles is its
// one writer (geekdojo/geekdojo-brain#1287).
func (d *Designations) Choose(ctx context.Context, sub string, level Level, value string) error {
	switch {
	case level == LevelConsole:
		return errors.New("accounts: choose a designation: console roles are chosen with ChooseRoles")
	case value == "":
		return errors.New("accounts: choose a designation: no value; withdraw it instead")
	}
	return d.chosen(ctx, sub, func(x Designation) (Designation, error) { return x.set(level, value) })
}

// ChooseRoles records an administrator's choice of console roles for sub
// (geekdojo/geekdojo-brain#1287): the roles column becomes roles, the full
// set, and console_role the built-in role among them that covers the rest
// (authz.BuiltinCover), "" when they name none, which an older release
// reads. The rest is as Choose: the latest choice wins, the other fields of
// a row already there are kept, and a waiting row's pre-fill is discarded.
// No roles is refused: withdraw the console level instead.
func (d *Designations) ChooseRoles(ctx context.Context, sub string, roles []string) error {
	if len(roles) == 0 {
		return errors.New("accounts: choose a designation: no roles; withdraw them instead")
	}
	set := authz.RoleSet(roles)
	return d.chosen(ctx, sub, func(x Designation) (Designation, error) {
		x.ConsoleRole, x.Roles = authz.BuiltinCover(set), set
		return x, nil
	})
}

// chosen is Choose's and ChooseRoles' one write: edit applied to sub's row,
// or to a new row of reason grant when it has none or a waiting one, then
// checked.
func (d *Designations) chosen(ctx context.Context, sub string, edit func(Designation) (Designation, error)) error {
	return d.change(ctx, sub, func(x Designation, found bool) (Designation, bool, error) {
		if !found || x.Reason == ReasonWaiting {
			x = Designation{Sub: sub, Reason: ReasonPrivileged}
		}
		x, err := edit(x)
		if err == nil {
			err = x.Valid()
		}
		return x, true, err
	})
}

// Withdraw empties level's field of sub's designation, and deletes the row
// when no field is left. An account with no designation has nothing to
// withdraw. A waiting row is deleted whole: the administrator has decided
// that account (F-1004-02).
func (d *Designations) Withdraw(ctx context.Context, sub string, level Level) error {
	return d.change(ctx, sub, func(x Designation, found bool) (Designation, bool, error) {
		if !found {
			return x, false, nil
		}
		if x.Reason == ReasonWaiting {
			return Designation{Sub: sub}, true, nil
		}
		x, err := x.set(level, "")
		return x, true, err
	})
}

// change reads sub's row in a transaction, lets edit decide the new row,
// and writes it, or deletes it when it holds no field. The row keeps the
// stored created_at unless edit returns a row with none, which is new.
func (d *Designations) change(ctx context.Context, sub string, edit func(x Designation, found bool) (Designation, bool, error)) error {
	if sub == "" {
		return errors.New("accounts: change a designation: no account id")
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("accounts: change a designation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	old, found, err := get(ctx, tx, sub)
	if err != nil {
		return err
	}
	x, write, err := edit(old, found)
	switch {
	case err != nil:
		return err
	case !write:
		return nil
	case x.empty():
		if _, err := tx.ExecContext(ctx, `DELETE FROM designations WHERE sub = ?`, sub); err != nil {
			return fmt.Errorf("accounts: change a designation: %w", err)
		}
	default:
		created := old.CreatedAt
		if !found || x.CreatedAt.IsZero() {
			created = d.now().UTC()
		}
		if err := put(ctx, tx, x, created); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("accounts: change a designation: %w", err)
	}
	return nil
}

// ErrNotWaiting is Confirm on an account whose designation is not waiting.
var ErrNotWaiting = errors.New("accounts: the designation is not waiting")

// Confirm turns sub's waiting row into reason grant, its pre-filled fields
// and created_at kept, so accounts.grant_designated_role gives them once the
// account's setup is complete. Only accounts.grant_waiting calls it, on an
// administrator's explicit grant. A row that is not waiting is
// ErrNotWaiting.
func (d *Designations) Confirm(ctx context.Context, sub string) error {
	return d.change(ctx, sub, func(x Designation, found bool) (Designation, bool, error) {
		if !found || x.Reason != ReasonWaiting {
			return x, false, ErrNotWaiting
		}
		x.Reason = ReasonPrivileged
		return x, true, nil
	})
}

// queryer is the part of *sql.DB and *sql.Tx a read needs.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// designationColumns are the columns scanRow reads, in its order.
const designationColumns = `sub, console_role, app_role, network, roles, reason, created_at`

// empty reports whether x holds no field, so its row is deleted.
func (x Designation) empty() bool {
	return x.ConsoleRole == "" && len(x.Roles) == 0 && x.AppRole == ""
}

// rowExtras is what a row holds beside its Designation: the roles column
// as stored, and the network column an older release wrote, which no
// Designation carries (geekdojo/geekdojo-brain#1292).
type rowExtras struct {
	roles   sql.NullString
	network string
}

// scanRow reads one row of designationColumns, and its roles and network
// columns as stored.
func scanRow(scan func(dest ...any) error) (Designation, rowExtras, error) {
	var (
		x       Designation
		app, rs string
		st      rowExtras
		created int64
	)
	if err := scan(&x.Sub, &x.ConsoleRole, &app, &st.network, &st.roles, &rs, &created); err != nil {
		return Designation{}, rowExtras{}, err
	}
	x.AppRole, x.Reason, x.CreatedAt = AppLevel(app), Reason(rs), time.UnixMilli(created).UTC()
	x.Roles = mergeRoles(x.ConsoleRole, st.roles)
	return x, st, nil
}

func get(ctx context.Context, q queryer, sub string) (Designation, bool, error) {
	x, _, err := scanRow(q.QueryRowContext(ctx, `SELECT `+designationColumns+` FROM designations WHERE sub = ?`, sub).Scan)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Designation{}, false, nil
	case err != nil:
		return Designation{}, false, fmt.Errorf("accounts: read a designation: %w", err)
	}
	return x, true, nil
}

// Get returns sub's designation, and false when it has none. The row is
// returned as stored; a caller that acts on it checks Valid.
func (d *Designations) Get(ctx context.Context, sub string) (Designation, bool, error) {
	return get(ctx, d.db, sub)
}

// List returns every designation, by account id.
func (d *Designations) List(ctx context.Context) ([]Designation, error) {
	var out []Designation
	err := d.each(ctx, d.db, func(x Designation, _ rowExtras) { out = append(out, x) })
	if err != nil {
		return nil, fmt.Errorf("accounts: list designations: %w", err)
	}
	return out, nil
}

// rowsQueryer is the part of *sql.DB and *sql.Tx a listing needs.
type rowsQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// each calls do with every row, by account id, and its roles and network
// columns as stored.
func (d *Designations) each(ctx context.Context, q rowsQueryer, do func(x Designation, stored rowExtras)) error {
	rows, err := q.QueryContext(ctx, `SELECT `+designationColumns+` FROM designations ORDER BY sub`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		x, stored, err := scanRow(rows.Scan)
		if err != nil {
			return err
		}
		do(x, stored)
	}
	return rows.Err()
}

// Normalize writes each row's roles column back as mergeRoles reads it,
// where what is stored differs, in one transaction: the start sweep's step 3
// (capabilities.md §7.3, geekdojo/geekdojo-brain#1287), after an older
// release wrote console_role alone or the column can't be parsed. A row
// whose network column holds authz.RetiredNetworkLevel has that column set
// to empty, or is deleted when it then holds no role
// (geekdojo/geekdojo-brain#1292); any other network value is left as it is.
// console_role, app_role, reason and created_at stay. It returns how many
// rows it wrote or deleted; a run on rows already normal writes none.
func (d *Designations) Normalize(ctx context.Context) (int, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("accounts: normalize designations: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	type fix struct {
		sub     string
		roles   sql.NullString
		network string
		remove  bool
	}
	var fixes []fix
	if err := d.each(ctx, tx, func(x Designation, st rowExtras) {
		f := fix{sub: x.Sub, roles: storedRoles(x.Roles), network: st.network}
		if st.network == authz.RetiredNetworkLevel {
			f.network, f.remove = "", x.empty()
		} else if f.roles == st.roles {
			return
		}
		fixes = append(fixes, f)
	}); err != nil {
		return 0, fmt.Errorf("accounts: normalize designations: %w", err)
	}
	for _, f := range fixes {
		var err error
		if f.remove {
			_, err = tx.ExecContext(ctx, `DELETE FROM designations WHERE sub = ?`, f.sub)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE designations SET roles = ?, network = ? WHERE sub = ?`, f.roles, f.network, f.sub)
		}
		if err != nil {
			return 0, fmt.Errorf("accounts: normalize designations: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("accounts: normalize designations: %w", err)
	}
	return len(fixes), nil
}

// Clear removes sub's designation. One already gone is cleared.
func (d *Designations) Clear(ctx context.Context, sub string) error {
	if sub == "" {
		return errors.New("accounts: clear a designation: no account id")
	}
	if _, err := d.db.ExecContext(ctx, `DELETE FROM designations WHERE sub = ?`, sub); err != nil {
		return fmt.Errorf("accounts: clear a designation: %w", err)
	}
	return nil
}
