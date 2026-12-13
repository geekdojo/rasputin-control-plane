package obs

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	usersTestSubject = "3f9a1c2e-5b7d-4e8f-a0b1-c2d3e4f5a6b7"
	usersTestOther   = "9e8d7c6b-5a49-4382-b1a0-f9e8d7c6b5a4"
)

// removedUsersMsg is the one record the cleanup writes when it deletes rows.
const removedUsersMsg = "obs supervisor: removed Grafana users not keyed by an account id"

// usersTestLogins are the fixture logins no record may carry.
var usersTestLogins = []string{"admin", "alice", "rasputin-operator"}

// recordText is a record's message and every attribute, for a search for
// values that must not be logged.
func recordText(r slog.Record) string {
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		b.WriteString(" " + a.Key + "=" + a.Value.String())
		return true
	})
	return b.String()
}

// fixtureUser is one Grafana user row, with one org_user membership.
type fixtureUser struct {
	login          string
	isAdmin        bool
	serviceAccount bool
}

// grafanaUsersDB writes a grafana.db at path with the columns of Grafana's
// user, org_user and cache_data tables the cleanup reads, and the rows given.
func grafanaUsersDB(t *testing.T, path string, users []fixtureUser) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE "user" (id INTEGER PRIMARY KEY AUTOINCREMENT, login TEXT NOT NULL,
			is_admin INTEGER NOT NULL DEFAULT 0, is_service_account INTEGER NOT NULL DEFAULT 0)`,
		`CREATE UNIQUE INDEX UQE_user_login ON "user" (login)`,
		`CREATE TABLE org_user (id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL,
			user_id INTEGER NOT NULL, role TEXT NOT NULL)`,
		`CREATE TABLE cache_data (cache_key TEXT PRIMARY KEY, data BLOB NOT NULL, expires INTEGER NOT NULL)`,
		`INSERT INTO cache_data (cache_key, data, expires) VALUES
			('authn-proxy-sync-ttl:admin', x'01', 60), ('authn-proxy-sync-ttl:alice', x'02', 60), ('other', x'03', 0)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	for _, u := range users {
		res, err := db.Exec(`INSERT INTO "user" (login, is_admin, is_service_account) VALUES (?, ?, ?)`,
			u.login, u.isAdmin, u.serviceAccount)
		if err != nil {
			t.Fatalf("insert user: %v", err)
		}
		id, _ := res.LastInsertId()
		if _, err := db.Exec(`INSERT INTO org_user (org_id, user_id, role) VALUES (1, ?, 'Viewer')`, id); err != nil {
			t.Fatalf("insert org_user: %v", err)
		}
	}
}

// dumpGrafanaUsers reads back every row of the three tables, one line each,
// in a stable order.
func dumpGrafanaUsers(t *testing.T, path string) (users, orgUsers, cache []string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	read := func(q string) []string {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatalf("scan: %v", err)
			}
			out = append(out, line)
		}
		return out
	}
	return read(`SELECT id || ' ' || login || ' admin=' || is_admin || ' sa=' || is_service_account FROM "user" ORDER BY id`),
		read(`SELECT id || ' user=' || user_id || ' ' || role FROM org_user ORDER BY id`),
		read(`SELECT cache_key || ' ' || hex(data) || ' ' || expires FROM cache_data ORDER BY cache_key`)
}

// TC-1003-08: the name-keyed rows and their memberships go; the subject's
// row (same id), its membership, a service account and every other table's
// rows stay; one INFO record carries the counts and no login.
func TestTC1003_08_RemoveNameKeyedGrafanaUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grafana.db")
	grafanaUsersDB(t, path, []fixtureUser{
		{login: "admin", isAdmin: true},
		{login: "alice"},
		{login: "rasputin-operator"},
		{login: usersTestSubject},
		{login: "sa-1-prometheus", serviceAccount: true},
	})
	_, _, cacheBefore := dumpGrafanaUsers(t, path)

	rec := &logRecords{}
	users, memberships, err := removeNameKeyedGrafanaUsers(context.Background(), slog.New(rec), path)
	if err != nil || users != 3 || memberships != 3 {
		t.Fatalf("removeNameKeyedGrafanaUsers = (%d, %d, %v), want (3, 3, nil)", users, memberships, err)
	}
	gotUsers, gotOrg, gotCache := dumpGrafanaUsers(t, path)
	wantUsers := []string{"4 " + usersTestSubject + " admin=0 sa=0", "5 sa-1-prometheus admin=0 sa=1"}
	if !slices.Equal(gotUsers, wantUsers) {
		t.Errorf("user rows = %q, want %q", gotUsers, wantUsers)
	}
	wantOrg := []string{"4 user=4 Viewer", "5 user=5 Viewer"}
	if !slices.Equal(gotOrg, wantOrg) {
		t.Errorf("org_user rows = %q, want %q", gotOrg, wantOrg)
	}
	if !slices.Equal(gotCache, cacheBefore) {
		t.Errorf("cache_data changed: %q, was %q", gotCache, cacheBefore)
	}

	recs := rec.atOrAbove(slog.LevelDebug)
	if len(recs) != 1 {
		t.Fatalf("records = %d (%v), want exactly one", len(recs), recs)
	}
	r := recs[0]
	if r.Level != slog.LevelInfo || r.Message != removedUsersMsg {
		t.Errorf("record = %v %q, want INFO %q", r.Level, r.Message, removedUsersMsg)
	}
	wantAttrs := map[string]string{"users": "3", "org_memberships": "3", "db": "grafana.db"}
	if got := attrsOf(r); !maps.Equal(got, wantAttrs) {
		t.Errorf("attrs = %v, want %v", got, wantAttrs)
	}
	text := recordText(r)
	for _, login := range usersTestLogins {
		if strings.Contains(text, login) {
			t.Errorf("record %q carries the login %q", text, login)
		}
	}
}

// TC-1003-09: nothing to do writes nothing: no database (and none created),
// a database with no user table, and one holding only subjects and service
// accounts; none of them logs anything.
func TestTC1003_09_RemoveNameKeyedGrafanaUsers_NothingToDo(t *testing.T) {
	ctx := context.Background()
	// run calls the cleanup with a capturing logger and fails on any record.
	run := func(t *testing.T, path string) (int64, int64, error) {
		t.Helper()
		rec := &logRecords{}
		users, memberships, err := removeNameKeyedGrafanaUsers(ctx, slog.New(rec), path)
		if recs := rec.atOrAbove(slog.LevelDebug); len(recs) != 0 {
			t.Errorf("records = %v, want none", recs)
		}
		return users, memberships, err
	}

	t.Run("no database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "grafana.db")
		users, memberships, err := run(t, path)
		if err != nil || users != 0 || memberships != 0 {
			t.Fatalf("= (%d, %d, %v), want (0, 0, nil)", users, memberships, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the cleanup created %s (stat err %v)", path, err)
		}
	})

	t.Run("no user table", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "grafana.db")
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE migration_log (id INTEGER PRIMARY KEY)`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		before, _ := os.ReadFile(path)
		users, memberships, err := run(t, path)
		if err != nil || users != 0 || memberships != 0 {
			t.Fatalf("= (%d, %d, %v), want (0, 0, nil)", users, memberships, err)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Error("the database file changed")
		}
	})

	t.Run("only subjects and service accounts", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "grafana.db")
		grafanaUsersDB(t, path, []fixtureUser{
			{login: usersTestSubject},
			{login: usersTestOther},
			{login: "sa-1-prometheus", serviceAccount: true},
		})
		u0, o0, c0 := dumpGrafanaUsers(t, path)
		before, _ := os.ReadFile(path)
		users, memberships, err := run(t, path)
		if err != nil || users != 0 || memberships != 0 {
			t.Fatalf("= (%d, %d, %v), want (0, 0, nil)", users, memberships, err)
		}
		u1, o1, c1 := dumpGrafanaUsers(t, path)
		if !slices.Equal(u0, u1) || !slices.Equal(o0, o1) || !slices.Equal(c0, c1) {
			t.Errorf("rows changed:\nusers %q -> %q\norg_user %q -> %q\ncache %q -> %q", u0, u1, o0, o1, c0, c1)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Error("the database file changed")
		}
	})
}

// TC-1003-10: a cleanup failure names the step, never a login, and stops
// Start before compose up; no deletion record is logged.
func TestTC1003_10_RemoveNameKeyedGrafanaUsers_FailureStopsStart(t *testing.T) {
	const prefix = "grafana name-keyed users:"

	t.Run("direct: not a database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "grafana.db")
		if err := os.WriteFile(path, []byte("alice: this is not a sqlite database, it is long enough to have a header"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := &logRecords{}
		_, _, err := removeNameKeyedGrafanaUsers(context.Background(), slog.New(rec), path)
		if err == nil || !strings.HasPrefix(err.Error(), prefix) || strings.Contains(err.Error(), "alice") {
			t.Fatalf("err = %v, want one starting %q that names no login", err, prefix)
		}
		if recs := rec.atOrAbove(slog.LevelDebug); len(recs) != 0 {
			t.Errorf("records = %v, want none", recs)
		}
	})

	t.Run("Start: the carry passes, the cleanup fails", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, grafanaDataDir), 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, grafanaDataDir, "grafana.db")
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		// No data_source table, so carryDatasourceUIDs returns nil; a user
		// table without is_service_account, so the cleanup's select fails.
		for _, stmt := range []string{
			`CREATE TABLE "user" (id INTEGER PRIMARY KEY AUTOINCREMENT, login TEXT NOT NULL)`,
			`INSERT INTO "user" (login) VALUES ('alice')`,
		} {
			if _, err := db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
		_ = db.Close()

		fake := newFakeCompose()
		off := false
		rec := &logRecords{}
		sup, err := NewDockerComposeSupervisor(DockerComposeSupervisorConfig{
			Log:              slog.New(rec),
			StateDir:         dir,
			Runner:           fake.run,
			UseGrafanaSocket: &off,
			EnableLoki:       &off,
			EnableVMAlert:    &off,
			EnableCadvisor:   &off,
			HealthTimeout:    time.Second,
			PullTimeout:      time.Second,
		})
		if err != nil {
			t.Fatalf("constructor: %v", err)
		}
		err = sup.Start(context.Background())
		if err == nil || !strings.HasPrefix(err.Error(), prefix) || strings.Contains(err.Error(), "alice") {
			t.Fatalf("Start err = %v, want the cleanup's error, starting %q and naming no login", err, prefix)
		}
		if subs := fake.subcommands(); slices.Contains(subs, "up") {
			t.Errorf("compose ran %v; want no up after a cleanup failure", subs)
		}
		for _, r := range rec.atOrAbove(slog.LevelDebug) {
			if r.Message == removedUsersMsg {
				t.Errorf("a deletion was logged after a failed cleanup: %s", recordText(r))
			}
		}
	})
}

// Until the composition root passes the supervisor a logger, a nil one skips
// the deletion record and the cleanup still runs. Goes with the nil guard
// when NewDockerComposeSupervisor starts refusing a nil Log.
func TestRemoveNameKeyedGrafanaUsers_NilLoggerSkipsTheRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grafana.db")
	grafanaUsersDB(t, path, []fixtureUser{{login: "alice"}, {login: usersTestSubject}})
	users, memberships, err := removeNameKeyedGrafanaUsers(context.Background(), nil, path)
	if err != nil || users != 1 || memberships != 1 {
		t.Fatalf("= (%d, %d, %v), want (1, 1, nil)", users, memberships, err)
	}
}
