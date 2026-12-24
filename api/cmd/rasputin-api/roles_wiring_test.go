package main

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The role table's start-up wiring (geekdojo/geekdojo-brain#1286).

const wiredRole = "r-0123456789ab"

// roleDB is an opened rasputin.db and a second handle on it for the test's
// own SQL.
func roleDB(t *testing.T) (*accounts.Designations, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	d, err := accounts.OpenDesignations(t.Context(), path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if _, err := d.RoleRecords().All(t.Context()); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, q := range []string{
		`INSERT INTO roles (id, name, description, created_at, updated_at) VALUES ('` + wiredRole + `', 'Helpers', '', 1, 1)`,
		`INSERT INTO role_operations (role_id, operation) VALUES ('` + wiredRole + `', 1)`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	return d, db
}

func recordsOf(rec *logkittest.Recorder, level slog.Level, ev string) []slog.Record {
	var out []slog.Record
	for _, r := range rec.AtLevel(level) {
		if v, _ := logkittest.Attr(r, "event"); v == ev {
			out = append(out, r)
		}
	}
	return out
}

func holds(t *authz.RoleTable, role string, op authz.Operation) bool {
	return authz.For(authz.Subject{Sub: "s", Roles: []string{role}, Table: t}).HasOp(op)
}

// TC-1286-28 (F-1286-03, condition 2): wireRoles over a good database loads
// the custom role with one INFO; over one it can't read it starts on the
// degraded built-in table with one ERROR carrying the error text, and a
// pass end recovers it once the database can be read.
func TestWireRoles_TC1286_28(t *testing.T) {
	d, _ := roleDB(t)
	log, rec := logkittest.New()
	w, err := wireRoles(t.Context(), d, log)
	if err != nil {
		t.Fatal(err)
	}
	cur := w.roles.Current()
	if cur.Degraded() || !holds(cur, wiredRole, 1) {
		t.Errorf("good database: degraded %v, role holds 1 %v", cur.Degraded(), holds(cur, wiredRole, 1))
	}
	info := recordsOf(rec, slog.LevelInfo, "accounts.roles.loaded")
	if len(info) != 1 {
		t.Fatalf("%d INFO records", len(info))
	}
	if c, _ := logkittest.Attr(info[0], "count"); c != "1" {
		t.Errorf("count %q", c)
	}

	d, db := roleDB(t)
	for _, q := range []string{`DROP TABLE role_operations`, `CREATE TABLE role_operations (role_id TEXT NOT NULL)`} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	log, rec = logkittest.New()
	w, err = wireRoles(t.Context(), d, log)
	if err != nil {
		t.Fatal(err)
	}
	cur = w.roles.Current()
	if !cur.Degraded() || holds(cur, wiredRole, 1) {
		t.Errorf("unreadable database: degraded %v, custom role holds 1 %v", cur.Degraded(), holds(cur, wiredRole, 1))
	}
	for _, r := range authz.RoleNames() {
		if authz.For(authz.Subject{Sub: "s", Roles: []string{r}, Table: cur}) != authz.For(authz.Subject{Sub: "s", Roles: []string{r}}) {
			t.Errorf("%s differs from the built-in role", r)
		}
	}
	if authz.For(authz.Subject{Sub: "s", Roles: []string{wiredRole}, Table: cur}) != authz.For(authz.Subject{Sub: "s"}) {
		t.Error("the custom role gives more than self")
	}
	errs := recordsOf(rec, slog.LevelError, "accounts.roles.unreadable")
	if len(errs) != 1 {
		t.Fatalf("%d ERROR records: %s", len(errs), rec.Text())
	}
	if e, _ := logkittest.Attr(errs[0], "err"); !strings.Contains(e, "roles: read:") {
		t.Errorf("err %q", e)
	}
	if _, ok := logkittest.Attr(errs[0], "err_kind"); !ok {
		t.Error("no err_kind")
	}
	// The column restored: the table as the schema has it, with its row.
	for _, q := range []string{`DROP TABLE role_operations`,
		`CREATE TABLE role_operations (role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE, operation INTEGER NOT NULL, PRIMARY KEY (role_id, operation))`,
		`INSERT INTO role_operations (role_id, operation) VALUES ('` + wiredRole + `', 1)`} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	w.loader.PassEnded(t.Context(), 1)
	if cur = w.roles.Current(); cur.Degraded() || !holds(cur, wiredRole, 1) {
		t.Errorf("after the pass: degraded %v, custom role holds 1 %v", cur.Degraded(), holds(cur, wiredRole, 1))
	}
	if len(cur.Roles()) != 4 || cur.Roles()[3].ID != wiredRole {
		t.Errorf("after the pass the custom role is not listed: %v", cur.Roles())
	}
	if _, err := wireRoles(t.Context(), nil, log); err == nil {
		t.Error("wireRoles accepted a nil database")
	}
}

// TC-1286-27: under keycloak drainSinks holds the loader ahead of the
// console-role check in its pass sinks and the check in its admin sinks;
// under off and mock neither; the alert adapter refuses until its holder
// is set, then delegates.
func TestRolesWiring_TC1286_27(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	s := w.drainSinks(convergeSinks{})
	idx := func(ps []events.PassSink, x events.PassSink) int {
		for i, p := range ps {
			if p == x {
				return i
			}
		}
		return -1
	}
	li, ci := idx(s.pass, w.roleLoader), idx(s.pass, w.consoleRoles)
	if li < 0 || ci < 0 || li > ci {
		t.Errorf("pass sinks: loader at %d, check at %d", li, ci)
	}
	inAdmin := false
	for _, a := range s.admin {
		inAdmin = inAdmin || a == w.consoleRoles
	}
	if !inAdmin {
		t.Error("the check is not an admin sink")
	}
	for _, mode := range []string{identityModeOff, identityModeMock} {
		d.mode = mode
		o, err := wireAccounts(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		if s := o.drainSinks(convergeSinks{}); len(s.pass) != 0 || len(s.admin) != 0 || o.roleLoader != nil || o.consoleRoles != nil {
			t.Errorf("%s: sinks wired", mode)
		}
	}
	d.mode, d.roles = identityModeKeycloak, nil
	if _, err := wireAccounts(t.Context(), d); err == nil {
		t.Error("keycloak with no role table was accepted")
	}

	var holder atomic.Pointer[roleAlertFunc]
	a := roleAlertsVia(&holder)
	at := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	if err := a.RaiseConsoleRoleRestored(t.Context(), wiredRole, "Helpers", at); !errors.Is(err, errRoleAlertsUnwired) {
		t.Errorf("unset holder: %v", err)
	}
	var got string
	f := roleAlertFunc(func(_ context.Context, id, name string, when time.Time) error {
		got = id + "|" + name + "|" + when.Format(time.RFC3339)
		return nil
	})
	holder.Store(&f)
	if err := a.RaiseConsoleRoleRestored(t.Context(), wiredRole, "Helpers", at); err != nil || got != wiredRole+"|Helpers|2026-12-23T09:00:00Z" {
		t.Errorf("set holder: %v, %q", err, got)
	}
}
