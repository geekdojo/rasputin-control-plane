package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// Roles as data (geekdojo/geekdojo-brain#1286): the role store, its loader,
// the console client-role calls and the console-role integrity check.

const custom1286 = "r-0123456789ab"

// ---- the store -------------------------------------------------------------

// openRoleDB is a rasputin.db as 3bb93125 left it: designations, group roles
// and group apps, each with a row.
func openRoleDB(t *testing.T) *Designations {
	t.Helper()
	ctx := t.Context()
	d, err := OpenDesignations(ctx, filepath.Join(t.TempDir(), "rasputin.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.Designate(ctx, Designation{Sub: "sub-1", ConsoleRole: "viewer", Reason: "grant"}); err != nil {
		t.Fatal(err)
	}
	gr, err := d.GroupRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := gr.Set(ctx, "g-1", []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	ga, err := d.GroupApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ga.Set(ctx, "g-1", []string{"app-1"}); err != nil {
		t.Fatal(err)
	}
	return d
}

// exec runs SQL on the designations' handle.
func exec(t *testing.T, d *Designations, q string, args ...any) {
	t.Helper()
	if _, err := d.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// dump is every row of each table, quoted, so a byte change shows.
func dump(t *testing.T, d *Designations, tables ...string) string {
	t.Helper()
	var b strings.Builder
	for _, tb := range tables {
		rows, err := d.db.QueryContext(t.Context(), `SELECT * FROM `+tb)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s %#v\n", tb, vals)
		}
		_ = rows.Close()
	}
	return b.String()
}

func master(t *testing.T, d *Designations) string {
	t.Helper()
	var b strings.Builder
	rows, err := d.db.QueryContext(t.Context(), `SELECT type, name, COALESCE(sql, '') FROM sqlite_master ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var a, n, s string
		if err := rows.Scan(&a, &n, &s); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s %s\n", a, n, s)
	}
	return b.String()
}

// TC-1286-11: the schema, applied twice on a database from the previous
// release, leaves its tables as they were.
func TestRoleRecords_TC1286_11_Schema(t *testing.T) {
	d := openRoleDB(t)
	before := dump(t, d, "designations", "group_roles", "group_apps")
	m := master(t, d)
	rec := d.RoleRecords()
	if master(t, d) != m {
		t.Error("RoleRecords() changed sqlite_master")
	}
	for i := range 2 {
		if defs, err := rec.All(t.Context()); err != nil || len(defs) != 0 {
			t.Fatalf("All #%d: %v %v", i, defs, err)
		}
	}
	type col struct {
		name, typ string
		notNull   bool
		dflt      any
		pk        int
	}
	info := func(table string) []col {
		rows, err := d.db.QueryContext(t.Context(), `SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info(?)`, table)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []col
		for rows.Next() {
			var c col
			if err := rows.Scan(&c.name, &c.typ, &c.notNull, &c.dflt, &c.pk); err != nil {
				t.Fatal(err)
			}
			out = append(out, c)
		}
		return out
	}
	wantRoles := []col{{"id", "TEXT", false, nil, 1}, {"name", "TEXT", true, nil, 0}, {"description", "TEXT", true, "''", 0},
		{"created_at", "INTEGER", true, nil, 0}, {"updated_at", "INTEGER", true, nil, 0}}
	if got := info("roles"); fmt.Sprint(got) != fmt.Sprint(wantRoles) {
		t.Errorf("roles columns %v, want %v", got, wantRoles)
	}
	wantOps := []col{{"role_id", "TEXT", true, nil, 1}, {"operation", "INTEGER", true, nil, 2}}
	if got := info("role_operations"); fmt.Sprint(got) != fmt.Sprint(wantOps) {
		t.Errorf("role_operations columns %v, want %v", got, wantOps)
	}
	var sqlText string
	if err := d.db.QueryRowContext(t.Context(), `SELECT sql FROM sqlite_master WHERE name = 'roles'`).Scan(&sqlText); err != nil ||
		!strings.Contains(sqlText, "UNIQUE COLLATE NOCASE") {
		t.Errorf("roles: %q %v", sqlText, err)
	}
	var table, to, onDelete string
	if err := d.db.QueryRowContext(t.Context(), `SELECT "table", "to", on_delete FROM pragma_foreign_key_list('role_operations')`).
		Scan(&table, &to, &onDelete); err != nil || table != "roles" || to != "id" || onDelete != "CASCADE" {
		t.Errorf("role_operations foreign key %s(%s) on delete %s, %v", table, to, onDelete, err)
	}
	if after := dump(t, d, "designations", "group_roles", "group_apps"); after != before {
		t.Errorf("earlier rows changed:\n%s\nwant\n%s", after, before)
	}
	tab, err := LoadRoleTable(t.Context(), rec)
	if err != nil || tab.Degraded() || len(tab.Roles()) != 3 {
		t.Errorf("LoadRoleTable: %v, degraded %v", err, tab.Degraded())
	}
}

// TC-1286-12: damaged rows and unknown numbers are skipped and kept.
func TestRoleRecords_TC1286_12_DamagedRowsSkipped(t *testing.T) {
	d := openRoleDB(t)
	rec := d.RoleRecords()
	if _, err := rec.All(t.Context()); err != nil {
		t.Fatal(err)
	}
	exec(t, d, `INSERT INTO roles (id, name, description, created_at, updated_at) VALUES (?, 'Helpers', '', 1, 1)`, custom1286)
	for _, op := range []any{1, 24, 4000, 0, 70000, -1, "x"} {
		exec(t, d, `INSERT INTO role_operations (role_id, operation) VALUES (?, ?)`, custom1286, op)
	}
	exec(t, d, `PRAGMA foreign_keys = OFF`)
	exec(t, d, `INSERT INTO roles (id, name, description, created_at, updated_at) VALUES (NULL, 'Nobody', '', 1, 1)`)
	exec(t, d, `PRAGMA foreign_keys = ON`)
	before := dump(t, d, "roles", "role_operations")
	defs, err := rec.All(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 1 || defs[0].ID != custom1286 || !slices.Equal(defs[0].Ops, []authz.Operation{1, 24, 4000}) {
		t.Errorf("All = %+v", defs)
	}
	tab, err := LoadRoleTable(t.Context(), rec)
	if err != nil || tab.Degraded() {
		t.Fatalf("LoadRoleTable: %v", err)
	}
	if got := authz.For(authz.Subject{Sub: "s", Roles: []string{custom1286}, Table: tab}); !got.HasOp(1) ||
		got != authz.For(authz.Subject{Sub: "s", Roles: []string{custom1286},
			Table: authz.NewRoleTable([]authz.RoleDef{{ID: custom1286, Ops: []authz.Operation{1}}})}) {
		t.Error("the table does not give exactly self plus 1")
	}
	for _, r := range authz.RoleNames() {
		if authz.For(authz.Subject{Sub: "s", Roles: []string{r}, Table: tab}) != authz.For(authz.Subject{Sub: "s", Roles: []string{r}}) {
			t.Errorf("%s changed", r)
		}
	}
	if after := dump(t, d, "roles", "role_operations"); after != before {
		t.Errorf("rows changed:\n%s\nwant\n%s", after, before)
	}
	var n int
	if err := d.db.QueryRowContext(t.Context(), `SELECT (SELECT COUNT(*) FROM roles) + (SELECT COUNT(*) FROM role_operations)`).Scan(&n); err != nil || n != 9 {
		t.Errorf("%d rows, want 9", n)
	}
}

// TC-1286-13 (F-1286-10): an unreadable store, a role row with an id that
// can't be read whole included, fails the whole read.
func TestRoleRecords_TC1286_13_UnreadableFails(t *testing.T) {
	cases := map[string]func(t *testing.T, d *Designations){
		"closed handle": func(t *testing.T, d *Designations) { _ = d.Close() },
		"no operation column": func(t *testing.T, d *Designations) {
			exec(t, d, `DROP TABLE role_operations`)
			exec(t, d, `CREATE TABLE role_operations (role_id TEXT NOT NULL)`)
		},
		"a role with a NULL name": func(t *testing.T, d *Designations) {
			exec(t, d, `PRAGMA foreign_keys = OFF`)
			exec(t, d, `DROP TABLE roles`)
			exec(t, d, `CREATE TABLE roles (id TEXT PRIMARY KEY, name TEXT, description TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`)
			exec(t, d, `INSERT INTO roles (id, name, created_at, updated_at) VALUES (?, NULL, 1, 1)`, custom1286)
			exec(t, d, `PRAGMA foreign_keys = ON`)
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			d := openRoleDB(t)
			rec := d.RoleRecords()
			if _, err := rec.All(t.Context()); err != nil {
				t.Fatal(err)
			}
			damage(t, d)
			if defs, err := rec.All(t.Context()); err == nil || !strings.Contains(err.Error(), "roles: read:") {
				t.Errorf("All = %v, %v; want a roles: read: error", defs, err)
			}
			if tab, err := LoadRoleTable(t.Context(), rec); err == nil || tab != nil {
				t.Errorf("LoadRoleTable = %v, %v; want nil and an error", tab, err)
			}
		})
	}
}

// ---- the loader ------------------------------------------------------------

// fakeRecord answers All, failing the first fails calls.
type fakeRecord struct {
	mu    sync.Mutex
	fails int
	calls int
	defs  []authz.RoleDef
}

func (f *fakeRecord) All(context.Context) ([]authz.RoleDef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fails > 0 {
		f.fails--
		return nil, errors.New("roles: read: disk I/O error")
	}
	return f.defs, nil
}

// eventRecords are the records at level whose event field is ev.
func eventRecords(rec *logkittest.Recorder, level slog.Level, ev string) []slog.Record {
	var out []slog.Record
	for _, r := range rec.AtLevel(level) {
		if v, _ := logkittest.Attr(r, "event"); v == ev {
			out = append(out, r)
		}
	}
	return out
}

// TC-1286-35: the loader recovers on a pass end while degraded, logs one
// WARN per outage carrying the error text and one INFO on recovery, then
// reads no more; a failed Load never degrades a complete table.
func TestRoleLoader_TC1286_35(t *testing.T) {
	ctx := t.Context()
	roles, err := authz.NewRoles(authz.BuiltinRoleTable())
	if err != nil {
		t.Fatal(err)
	}
	rec := &fakeRecord{fails: 2, defs: []authz.RoleDef{{ID: custom1286, Name: "Helpers", Ops: []authz.Operation{1}}}}
	log, lr := logkittest.New()
	l, err := NewRoleLoader(RoleLoaderDeps{Records: rec, Roles: roles, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	l.PassEnded(ctx, 1)
	l.PassEnded(ctx, 2)
	if !roles.Current().Degraded() {
		t.Error("the table recovered on a failed read")
	}
	warn := eventRecords(lr, slog.LevelWarn, "accounts.roles.unreadable")
	if len(warn) != 1 {
		t.Fatalf("%d WARN records, want 1: %s", len(warn), lr.Text())
	}
	if e, _ := logkittest.Attr(warn[0], "err"); !strings.Contains(e, "disk I/O error") {
		t.Errorf("the WARN's err %q", e)
	}
	if k, ok := logkittest.Attr(warn[0], "err_kind"); !ok || k == "" {
		t.Error("the WARN has no err_kind")
	}
	l.PassEnded(ctx, 3)
	cur := roles.Current()
	if cur.Degraded() || !authz.For(authz.Subject{Sub: "s", Roles: []string{custom1286}, Table: cur}).HasOp(1) {
		t.Error("the third pass didn't make the table complete with the role")
	}
	info := eventRecords(lr, slog.LevelInfo, "accounts.roles.loaded")
	if len(info) != 1 {
		t.Fatalf("%d INFO records, want 1", len(info))
	}
	if c, _ := logkittest.Attr(info[0], "count"); c != "1" {
		t.Errorf("count %q, want 1", c)
	}
	calls := rec.calls
	l.PassEnded(ctx, 4)
	if rec.calls != calls {
		t.Error("a pass read the store while the table is complete")
	}
	rec.fails = 1
	before := roles.Current()
	if err := l.Load(ctx); err == nil || roles.Current() != before || before.Degraded() {
		t.Errorf("a failed Load: %v; the table changed %v", err, roles.Current() != before)
	}
	if !authz.BuiltinRoleTable().Degraded() || authz.NewRoleTable(nil).Degraded() {
		t.Error("BuiltinRoleTable must be degraded and NewRoleTable(nil) complete")
	}
	if _, err := NewRoleLoader(RoleLoaderDeps{}); err == nil {
		t.Error("NewRoleLoader accepted nil deps")
	}
}

// ---- the Keycloak calls ----------------------------------------------------

// roleKC is the Admin API's console client and its roles, recording every
// call; fail, when set, answers a call with an error.
type roleKC struct {
	mu    sync.Mutex
	roles []string
	calls []string
	fail  func(method, path string) error
	// log, when set, records each call beside the locker's records.
	log *[]string
}

func statusErr(status int) error {
	kind := idclient.ErrUnreachable
	switch status {
	case http.StatusConflict:
		kind = idclient.ErrConflict
	case http.StatusNotFound:
		kind = idclient.ErrNotFound
	}
	return &idclient.Error{Op: "admin", Status: status, Kind: kind}
}

func (k *roleKC) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, method+" "+path)
	if k.log != nil {
		*k.log = append(*k.log, "call")
	}
	if k.fail != nil {
		if err := k.fail(method, path); err != nil {
			return idclient.Response{}, err
		}
	}
	const base = "/admin/realms/rasputin/clients"
	reply := func(v any) (idclient.Response, error) {
		b, _ := json.Marshal(v)
		return idclient.Response{Status: http.StatusOK}, json.Unmarshal(b, out)
	}
	switch {
	case method == http.MethodGet && path == base+"?clientId=rasputin-console":
		return reply([]map[string]string{{"id": "cid"}})
	case method == http.MethodGet && path == base+"/cid/roles?briefRepresentation=true":
		var rs []map[string]string
		for _, r := range k.roles {
			rs = append(rs, map[string]string{"name": r})
		}
		return reply(rs)
	case method == http.MethodPost && path == base+"/cid/roles":
		name, _ := in.(map[string]any)["name"].(string)
		if slices.Contains(k.roles, name) {
			return idclient.Response{}, statusErr(http.StatusConflict)
		}
		k.roles = append(k.roles, name)
		return idclient.Response{Status: http.StatusCreated}, nil
	case method == http.MethodDelete && strings.HasPrefix(path, base+"/cid/roles/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(path, base+"/cid/roles/"))
		i := slices.Index(k.roles, name)
		if i < 0 {
			return idclient.Response{}, statusErr(http.StatusNotFound)
		}
		k.roles = slices.Delete(k.roles, i, i+1)
		return idclient.Response{Status: http.StatusNoContent}, nil
	}
	return idclient.Response{}, fmt.Errorf("unexpected %s %s", method, path)
}

func (k *roleKC) writes() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, c := range k.calls {
		if !strings.HasPrefix(c, http.MethodGet) {
			out = append(out, c)
		}
	}
	return out
}

func (k *roleKC) callCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.calls)
}

func roleUsers(t *testing.T, k *roleKC) *Users {
	t.Helper()
	u, err := NewUsers(UsersDeps{Admin: k, Realm: "rasputin", ConsoleClient: "rasputin-console"})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TC-1286-14: the three console client-role calls.
func TestUsers_TC1286_14_ConsoleClientRoles(t *testing.T) {
	ctx := t.Context()
	k := &roleKC{roles: []string{"admin", "tc out"}}
	u := roleUsers(t, k)
	got, err := u.ConsoleClientRoles(ctx)
	if err != nil || !slices.Equal(got, []string{"admin", "tc out"}) {
		t.Errorf("ConsoleClientRoles = %v, %v", got, err)
	}
	if k.calls[len(k.calls)-1] != "GET /admin/realms/rasputin/clients/cid/roles?briefRepresentation=true" {
		t.Errorf("read %s", k.calls[len(k.calls)-1])
	}
	if err := u.CreateConsoleClientRole(ctx, custom1286); err != nil || !slices.Contains(k.roles, custom1286) {
		t.Errorf("create: %v", err)
	}
	if err := u.CreateConsoleClientRole(ctx, custom1286); err != nil {
		t.Errorf("a create answered 409: %v, want nil", err)
	}
	if err := u.DeleteConsoleClientRole(ctx, "tc out"); err != nil || k.calls[len(k.calls)-1] != "DELETE /admin/realms/rasputin/clients/cid/roles/tc%20out" {
		t.Errorf("delete: %v, %s", err, k.calls[len(k.calls)-1])
	}
	if err := u.DeleteConsoleClientRole(ctx, "tc out"); err != nil {
		t.Errorf("a delete answered 404: %v, want nil", err)
	}
	k.fail = func(method, path string) error {
		if strings.Contains(path, "/cid/roles") {
			return statusErr(http.StatusInternalServerError)
		}
		return nil
	}
	if _, err := u.ConsoleClientRoles(ctx); err == nil {
		t.Error("a 500 read returned no error")
	}
	if err := u.CreateConsoleClientRole(ctx, "x"); err == nil {
		t.Error("a 500 create returned no error")
	}
	if err := u.DeleteConsoleClientRole(ctx, "x"); err == nil {
		t.Error("a 500 delete returned no error")
	}
	k.fail = func(method, path string) error {
		if strings.Contains(path, "clientId=") {
			return statusErr(http.StatusInternalServerError)
		}
		return nil
	}
	if _, err := u.ConsoleClientRoles(ctx); err == nil {
		t.Error("a failed client lookup returned no error")
	}
	if err := u.CreateConsoleClientRole(ctx, "x"); err == nil {
		t.Error("a failed client lookup on create returned no error")
	}
	if err := u.DeleteConsoleClientRole(ctx, "x"); err == nil {
		t.Error("a failed client lookup on delete returned no error")
	}
	if u.CreateConsoleClientRole(ctx, "") == nil || u.DeleteConsoleClientRole(ctx, "") == nil {
		t.Error("an empty role name was accepted")
	}
}

// ---- the integrity check ---------------------------------------------------

// fakeRoleAlerts records each raise; failing fails the first raises.
type fakeRoleAlerts struct {
	mu      sync.Mutex
	failing int
	raised  []string // id|name|unix ms
}

func (a *fakeRoleAlerts) RaiseConsoleRoleRestored(_ context.Context, id, name string, at time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failing > 0 {
		a.failing--
		return errors.New("alerts down")
	}
	a.raised = append(a.raised, fmt.Sprintf("%s|%s|%d", id, name, at.UnixMilli()))
	return nil
}

func (a *fakeRoleAlerts) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.raised)
}

// recordingLock is a mutex that records each Lock and Unlock.
type recordingLock struct {
	mu  sync.Mutex
	log *[]string
	kc  *roleKC
	// tried, when set, hears each Lock before it waits.
	tried chan struct{}
}

func (l *recordingLock) Lock() {
	if l.tried != nil {
		l.tried <- struct{}{}
	}
	l.mu.Lock()
	l.kc.mu.Lock()
	*l.log = append(*l.log, "lock")
	l.kc.mu.Unlock()
}

func (l *recordingLock) Unlock() {
	l.kc.mu.Lock()
	*l.log = append(*l.log, "unlock")
	l.kc.mu.Unlock()
	l.mu.Unlock()
}

var restoreT = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

type consoleRoleRig struct {
	kc     *roleKC
	alerts *fakeRoleAlerts
	roles  *authz.Roles
	log    *logkittest.Recorder
	lock   sync.Locker
	c      *ConsoleRoleIntegrity
}

func newConsoleRoleRig(t *testing.T, held []string, tab *authz.RoleTable) *consoleRoleRig {
	t.Helper()
	roles, err := authz.NewRoles(tab)
	if err != nil {
		t.Fatal(err)
	}
	r := &consoleRoleRig{kc: &roleKC{roles: held}, alerts: &fakeRoleAlerts{}, roles: roles, lock: &sync.Mutex{}}
	log, rec := logkittest.New()
	r.log = rec
	if r.c, err = NewConsoleRoleIntegrity(ConsoleRoleIntegrityDeps{Users: roleUsers(t, r.kc), Roles: roles, Alerts: r.alerts,
		Lock: r.lock, Now: func() time.Time { return restoreT }, Log: log}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *consoleRoleRig) due() bool {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	return r.c.due
}

func helpers() *authz.RoleTable {
	return authz.NewRoleTable([]authz.RoleDef{{ID: custom1286, Name: "Helpers", Ops: []authz.Operation{1}}})
}

// TC-1286-15: an outside role is removed, with one WARN and no alert.
func TestConsoleRoleIntegrity_TC1286_15_Removed(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin", "operator", "viewer", "outside-1"}, authz.NewRoleTable(nil))
	r.c.Check(t.Context())
	if w := r.kc.writes(); !slices.Equal(w, []string{"DELETE /admin/realms/rasputin/clients/cid/roles/outside-1"}) {
		t.Errorf("writes %v", w)
	}
	warn := eventRecords(r.log, slog.LevelWarn, "accounts.console_roles.removed")
	if len(warn) != 1 {
		t.Fatalf("%d removed records", len(warn))
	}
	if v, _ := logkittest.Attr(warn[0], "role"); v != "outside-1" {
		t.Errorf("role %q", v)
	}
	if len(r.alerts.all()) != 0 {
		t.Error("a removal raised an alert")
	}
}

// TC-1286-16: missing roles are put back, each with an alert and a WARN; a
// create that answers 409 counts as put back, with no ERROR.
func TestConsoleRoleIntegrity_TC1286_16_PutBack(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin", "operator"}, helpers())
	r.c.Check(t.Context())
	want := []string{"POST /admin/realms/rasputin/clients/cid/roles", "POST /admin/realms/rasputin/clients/cid/roles"}
	if w := r.kc.writes(); !slices.Equal(w, want) || !slices.Contains(r.kc.roles, "viewer") || !slices.Contains(r.kc.roles, custom1286) {
		t.Errorf("writes %v, roles %v", w, r.kc.roles)
	}
	ms := restoreT.UnixMilli()
	if got := r.alerts.all(); !slices.Equal(got, []string{fmt.Sprintf("%s|Helpers|%d", custom1286, ms), fmt.Sprintf("viewer|Viewer|%d", ms)}) {
		t.Errorf("alerts %v", got)
	}
	if n := len(eventRecords(r.log, slog.LevelWarn, "accounts.console_roles.restored")); n != 2 {
		t.Errorf("%d restored records", n)
	}
	// 409: another writer created viewer between the read and the create.
	r = newConsoleRoleRig(t, []string{"admin", "operator", custom1286}, helpers())
	r.kc.fail = func(method, path string) error {
		if method == http.MethodPost {
			return statusErr(http.StatusConflict)
		}
		return nil
	}
	r.c.Check(t.Context())
	if len(r.log.AtLevel(slog.LevelError)) != 0 {
		t.Errorf("a 409 logged an ERROR: %s", r.log.Text())
	}
	if got := r.alerts.all(); len(got) != 1 || !strings.HasPrefix(got[0], "viewer|Viewer|") {
		t.Errorf("alerts after a 409 %v", got)
	}
}

// TC-1286-17: nothing differs: no writes, no alert, no WARN or ERROR, and
// the next pass runs no check.
func TestConsoleRoleIntegrity_TC1286_17_NothingDiffers(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin", "operator", "viewer", custom1286}, helpers())
	r.c.Check(t.Context())
	if len(r.kc.writes()) != 0 || len(r.alerts.all()) != 0 || len(r.log.AtLevel(slog.LevelWarn)) != 0 || len(r.log.AtLevel(slog.LevelError)) != 0 {
		t.Errorf("writes %v alerts %v log %s", r.kc.writes(), r.alerts.all(), r.log.Text())
	}
	n := r.kc.callCount()
	r.c.PassEnded(t.Context(), 1)
	if r.kc.callCount() != n {
		t.Error("a pass with no event ran a check")
	}
}

// TC-1286-18: Keycloak down: no writes, one WARN per outage with err_kind,
// and the check stays due.
func TestConsoleRoleIntegrity_TC1286_18_Unreadable(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin"}, helpers())
	down := func(method, path string) error { return statusErr(http.StatusServiceUnavailable) }
	r.kc.fail = down
	for i := range 2 {
		r.c.PassEnded(t.Context(), uint64(i))
		if !r.due() {
			t.Errorf("pass %d: not due after a failed read", i)
		}
	}
	warn := eventRecords(r.log, slog.LevelWarn, "accounts.console_roles.unreadable")
	if len(warn) != 1 || len(r.kc.writes()) != 0 {
		t.Fatalf("%d WARN records, writes %v", len(warn), r.kc.writes())
	}
	if k, ok := logkittest.Attr(warn[0], "err_kind"); !ok || k == "" {
		t.Error("no err_kind")
	}
	// F-1286-14: the error text too (LOG-STRUCT).
	if e, _ := logkittest.Attr(warn[0], "err"); !strings.Contains(e, statusErr(http.StatusServiceUnavailable).Error()) {
		t.Errorf("err = %q, want the read's error", e)
	}
	r.kc.fail = nil
	r.c.PassEnded(t.Context(), 3)
	r.kc.fail = down
	r.c.Check(t.Context())
	if n := len(eventRecords(r.log, slog.LevelWarn, "accounts.console_roles.unreadable")); n != 2 {
		t.Errorf("after a good read and a new failure: %d WARN records, want 2", n)
	}
}

// TC-1286-19: a failed repair is one ERROR naming the role and op, no
// alert, and a check due; the next pass's success raises exactly one alert.
func TestConsoleRoleIntegrity_TC1286_19_RepairFails(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin", "operator", custom1286}, helpers())
	r.kc.fail = func(method, path string) error {
		if method == http.MethodPost {
			return statusErr(http.StatusInternalServerError)
		}
		return nil
	}
	r.c.PassEnded(t.Context(), 1)
	errs := eventRecords(r.log, slog.LevelError, "accounts.console_roles.repair_failed")
	if len(errs) != 1 || len(r.alerts.all()) != 0 || !r.due() {
		t.Fatalf("%d ERROR records, alerts %v, due %v", len(errs), r.alerts.all(), r.due())
	}
	for k, want := range map[string]string{"role": "viewer", "op": "create"} {
		if v, _ := logkittest.Attr(errs[0], k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	if v, ok := logkittest.Attr(errs[0], "err_kind"); !ok || v == "" {
		t.Error("no err_kind")
	}
	// F-1286-14: the error text too (LOG-STRUCT).
	if e, _ := logkittest.Attr(errs[0], "err"); !strings.Contains(e, statusErr(http.StatusInternalServerError).Error()) {
		t.Errorf("err = %q, want the create's error", e)
	}
	r.kc.fail = nil
	r.c.PassEnded(t.Context(), 2)
	if got := r.alerts.all(); len(got) != 1 || !strings.HasPrefix(got[0], "viewer|") {
		t.Errorf("alerts %v", got)
	}
	// The same for a delete.
	r = newConsoleRoleRig(t, []string{"admin", "operator", "viewer", custom1286, "outside-1"}, helpers())
	r.kc.fail = func(method, path string) error {
		if method == http.MethodDelete {
			return statusErr(http.StatusInternalServerError)
		}
		return nil
	}
	r.c.PassEnded(t.Context(), 1)
	errs = eventRecords(r.log, slog.LevelError, "accounts.console_roles.repair_failed")
	if len(errs) != 1 || !r.due() {
		t.Fatalf("delete: %d ERROR records, due %v", len(errs), r.due())
	}
	if v, _ := logkittest.Attr(errs[0], "op"); v != "delete" {
		t.Errorf("op %q", v)
	}
}

// TC-1286-20: an alert that can't be raised stays pending with its
// put-back time, and is raised once on a later check.
func TestConsoleRoleIntegrity_TC1286_20_PendingAlert(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin", "operator", custom1286}, helpers())
	r.alerts.failing = 1
	r.c.PassEnded(t.Context(), 1)
	errs := eventRecords(r.log, slog.LevelError, "accounts.console_roles.alert_failed")
	if len(errs) != 1 || !r.due() {
		t.Fatalf("%d ERROR records, due %v", len(errs), r.due())
	}
	if v, _ := logkittest.Attr(errs[0], "role"); v != "viewer" {
		t.Errorf("role %q", v)
	}
	// F-1286-14: an alerts-store fault is "other" by kind, so the text says
	// what failed (LOG-STRUCT).
	if e, _ := logkittest.Attr(errs[0], "err"); e != "alerts down" {
		t.Errorf("err = %q, want alerts down", e)
	}
	// A later clock: the alert keeps the put-back's time.
	r.c.d.Now = func() time.Time { return restoreT.Add(time.Hour) }
	r.c.PassEnded(t.Context(), 2)
	if got := r.alerts.all(); !slices.Equal(got, []string{fmt.Sprintf("viewer|Viewer|%d", restoreT.UnixMilli())}) {
		t.Errorf("alerts %v", got)
	}
	r.c.Check(t.Context())
	if got := r.alerts.all(); len(got) != 1 {
		t.Errorf("a later check raised again: %v", got)
	}
}

// TC-1286-21: only a CLIENT_ROLE admin event makes the check due.
func TestConsoleRoleIntegrity_TC1286_21_OnlyRoleEvents(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin", "operator", "viewer"}, authz.NewRoleTable(nil))
	r.c.PassEnded(t.Context(), 1)
	n := r.kc.callCount()
	if n == 0 {
		t.Fatal("the first pass ran no check")
	}
	for _, rt := range []string{"CLIENT_ROLE_MAPPING", "REALM_ROLE", "GROUP", "USER", "GROUP_MEMBERSHIP"} {
		r.c.AdminEvent(t.Context(), events.AdminEvent{ResourceType: rt})
		r.c.PassEnded(t.Context(), 2)
		if r.kc.callCount() != n {
			t.Errorf("%s made a check run", rt)
		}
	}
	r.c.AdminEvent(t.Context(), events.AdminEvent{ResourceType: "CLIENT_ROLE"})
	r.c.PassEnded(t.Context(), 3)
	if r.kc.callCount() == n {
		t.Error("CLIENT_ROLE made no check run")
	}
}

// TC-1286-22: the check holds the accounts lock through every call.
func TestConsoleRoleIntegrity_TC1286_22_HoldsTheLock(t *testing.T) {
	var order []string
	r := newConsoleRoleRig(t, []string{"admin", "operator"}, authz.NewRoleTable(nil))
	r.kc.log = &order
	lock := &recordingLock{log: &order, kc: r.kc}
	r.c.d.Lock = lock
	lock.Lock()
	lock.tried = make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		r.c.PassEnded(context.Background(), 1)
		close(done)
	}()
	<-lock.tried // the check is at the lock, which the test holds
	if r.kc.callCount() != 0 {
		t.Fatal("a Users call happened while the test held the lock")
	}
	lock.Unlock()
	<-done
	r.kc.mu.Lock()
	got := slices.Clone(order)
	r.kc.mu.Unlock()
	// The test's own lock and unlock come first; then the check's.
	if len(got) < 5 || got[0] != "lock" || got[1] != "unlock" || got[2] != "lock" || got[len(got)-1] != "unlock" {
		t.Fatalf("order %v", got)
	}
	for _, e := range got[3 : len(got)-1] {
		if e != "call" {
			t.Errorf("order %v: a call outside the check's lock", got)
			break
		}
	}
}

// TC-1286-34 (condition 2): a degraded table writes nothing, with one WARN
// and a check due; once a complete table is in place the next pass repairs.
func TestConsoleRoleIntegrity_TC1286_34_DegradedWritesNothing(t *testing.T) {
	r := newConsoleRoleRig(t, []string{"admin", "operator", custom1286, "outside-1"}, authz.BuiltinRoleTable())
	for i := range 2 {
		r.c.PassEnded(t.Context(), uint64(i))
		if !r.due() {
			t.Errorf("pass %d: not due", i)
		}
	}
	if len(r.kc.writes()) != 0 || len(r.alerts.all()) != 0 {
		t.Errorf("writes %v alerts %v", r.kc.writes(), r.alerts.all())
	}
	if n := len(eventRecords(r.log, slog.LevelWarn, "accounts.console_roles.table_degraded")); n != 1 {
		t.Errorf("%d table_degraded records", n)
	}
	if err := r.roles.Replace(helpers()); err != nil {
		t.Fatal(err)
	}
	r.c.PassEnded(t.Context(), 3)
	want := []string{"DELETE /admin/realms/rasputin/clients/cid/roles/outside-1", "POST /admin/realms/rasputin/clients/cid/roles"}
	if w := r.kc.writes(); !slices.Equal(w, want) || !slices.Contains(r.kc.roles, "viewer") {
		t.Errorf("writes %v roles %v", w, r.kc.roles)
	}
	if got := r.alerts.all(); len(got) != 1 || !strings.HasPrefix(got[0], "viewer|") {
		t.Errorf("alerts %v", got)
	}
	if _, err := NewConsoleRoleIntegrity(ConsoleRoleIntegrityDeps{}); err == nil {
		t.Error("nil deps accepted")
	}
}
