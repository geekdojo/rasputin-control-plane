//go:build linux

// Functional test for geekdojo/geekdojo-brain#1003 against the real pinned
// Grafana, on the real upgrade path: a database written by Grafana 11.5.1
// under the last stable release's provisioning, still being served when the
// current supervisor Starts on it. Same opt-in and harness as
// grafana_functional_linux_test.go; CI runs it with
// RASPUTIN_GRAFANA_FUNCTIONAL=required, so it never skips silently.

package obs

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// usersFuncSubject is the one account subject the "before" Grafana sees,
// besides dashWaitUser.
const usersFuncSubject = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"

// usersFuncOrgAdmin is a second account subject, seeded as an org Admin that
// stays one. Grafana refuses any org role change that would leave the org
// with no Admin (org.ErrLastOrgAdmin, checked on every UpdateOrgUser at
// v13.3.1, orgimpl/store.go validateOneAdminLeftInOrg), and its auth-proxy
// sign-in fails with a bare 401 when that refusal comes from the org-role
// sync. Once the cleanup has removed admin, usersFuncSubject would be the
// org's last Admin, so this row keeps the sync-down in TC-1003-11 legal.
// A real cluster never holds a subject-keyed Admin: every release created
// proxy users as auto_assign_org_role = Viewer and sent no role header.
const usersFuncOrgAdmin = "f0e1d2c3-b4a5-4c6d-8e7f-a0b1c2d3e4f5"

// usersFuncNames are the rows the last stable release left keyed by
// something other than a subject: the server-admin row from before initial
// admin creation was turned off, a sign-in name, and the shared fallback.
var usersFuncNames = []string{"admin", "alice", "rasputin-operator"}

// grafanaGetAs is grafanaGet with the role header the api's proxy sends.
func grafanaGetAs(t *testing.T, sup *DockerComposeSupervisor, path, user, role string) (int, string) {
	t.Helper()
	c := &http.Client{Timeout: 15 * time.Second}
	if tr := sup.GrafanaTransport(); tr != nil {
		c.Transport = tr
	}
	req, err := http.NewRequest(http.MethodGet, sup.GrafanaBaseURL()+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-Webauth-User", user)
	req.Header.Set("X-Webauth-Role", role)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// grafanaErrorLog is Grafana's error lines from its container log, for a
// failed request's message: Grafana answers every refused sign-in with the
// same bare 401, and says why only in its log.
func grafanaErrorLog() string {
	logs, _ := exec.Command("docker", "logs", "--tail", "400", grafanaFuncContainer).CombinedOutput()
	var b strings.Builder
	for _, l := range strings.Split(string(logs), "\n") {
		if strings.Contains(l, "level=error") {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// openGrafanaDB opens the state dir's Grafana database the way the
// supervisor does, waiting out a running Grafana's locks.
func openGrafanaDB(t *testing.T, stateDir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(stateDir, grafanaDataDir, "grafana.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open grafana.db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// grafanaUserRow is one person or service-account row, as the cleanup reads it.
type grafanaUserRow struct {
	ID             int64
	Login          string
	IsServiceAcct  bool
	IsGrafanaAdmin bool
}

func readGrafanaUsers(t *testing.T, db *sql.DB) []grafanaUserRow {
	t.Helper()
	rows, err := db.Query(`SELECT id, login, is_service_account, is_admin FROM "user" ORDER BY id`)
	if err != nil {
		t.Fatalf("read users: %v", err)
	}
	defer rows.Close()
	var out []grafanaUserRow
	for rows.Next() {
		var r grafanaUserRow
		if err := rows.Scan(&r.ID, &r.Login, &r.IsServiceAcct, &r.IsGrafanaAdmin); err != nil {
			t.Fatalf("scan user: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read users: %v", err)
	}
	return out
}

func userByLogin(rows []grafanaUserRow, login string) (grafanaUserRow, bool) {
	for _, r := range rows {
		if r.Login == login {
			return r, true
		}
	}
	return grafanaUserRow{}, false
}

func orgRole(t *testing.T, db *sql.DB, userID int64) (string, bool) {
	t.Helper()
	var role string
	err := db.QueryRow(`SELECT role FROM org_user WHERE org_id = 1 AND user_id = ?`, userID).Scan(&role)
	if err == sql.ErrNoRows {
		return "", false
	}
	if err != nil {
		t.Fatalf("read org_user for %d: %v", userID, err)
	}
	return role, true
}

func orgMemberships(t *testing.T, db *sql.DB, userID int64) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM org_user WHERE user_id = ?`, userID).Scan(&n); err != nil {
		t.Fatalf("count org_user for %d: %v", userID, err)
	}
	return n
}

// TestGrafanaUsers_NameKeyedRowsRemovedOnUpgrade covers TC-1003-03 (the
// leftover admin and name-keyed rows go on the upgrade Start, with Grafana
// still running and nothing done by hand), TC-1003-14 (a later Start on the
// cleaned database writes nothing) and TC-1003-11 (the role header syncs a
// seeded Admin down to Viewer at the pin).
func TestGrafanaUsers_NameKeyedRowsRemovedOnUpgrade(t *testing.T) {
	requireDocker(t)
	stateDir := funcStateDir(t)
	composeDown()
	t.Cleanup(composeDown)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	// --- BEFORE: v2026.11.3's shape, Grafana 11.5.1 and its provisioning.
	before := grafanaFuncSupervisor(t, stateDir, true)
	before.grafanaProvisioning = legacyGrafanaProvisioning(t)
	before.cfg.GrafanaImage = previousGrafanaImage
	if err := before.Start(ctx); err != nil {
		t.Fatalf("start (Grafana 11.5.1): %v", err)
	}
	waitForProvisionedDashboard(t, before, 3*time.Minute)

	// Grafana 11.5.1 creates the rows itself, from header-only requests, as
	// v2026.11.3's api sent them.
	for _, login := range append(slices.Clone(usersFuncNames), usersFuncSubject, usersFuncOrgAdmin) {
		if code, body := grafanaGet(t, before, "/api/user", login); code != http.StatusOK {
			t.Fatalf("precondition: 11.5.1 /api/user as %s = %d %s", login, code, body)
		}
	}

	// With 11.5.1 still running: admin is a server admin, as Grafana's own
	// initial admin was, and admin, the subject and usersFuncOrgAdmin are org
	// Admins.
	db := openGrafanaDB(t, stateDir)
	seeded := readGrafanaUsers(t, db)
	adminRow, ok := userByLogin(seeded, "admin")
	if !ok {
		t.Fatalf("precondition: no admin row in %+v", seeded)
	}
	subjectRow, ok := userByLogin(seeded, usersFuncSubject)
	if !ok {
		t.Fatalf("precondition: no subject row in %+v", seeded)
	}
	orgAdminRow, ok := userByLogin(seeded, usersFuncOrgAdmin)
	if !ok {
		t.Fatalf("precondition: no second subject row in %+v", seeded)
	}
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`UPDATE "user" SET is_admin = 1 WHERE id = ?`, []any{adminRow.ID}},
		{`UPDATE org_user SET role = 'Admin' WHERE org_id = 1 AND user_id IN (?, ?, ?)`, []any{adminRow.ID, subjectRow.ID, orgAdminRow.ID}},
	} {
		if _, err := db.Exec(stmt.q, stmt.args...); err != nil {
			t.Fatalf("seed: %s: %v", stmt.q, err)
		}
	}
	seeded = readGrafanaUsers(t, db)
	nameIDs := map[string]int64{}
	for _, login := range usersFuncNames {
		r, ok := userByLogin(seeded, login)
		if !ok {
			t.Fatalf("precondition: no %s row in %+v", login, seeded)
		}
		nameIDs[login] = r.ID
	}
	if r, _ := userByLogin(seeded, "admin"); !r.IsGrafanaAdmin {
		t.Fatalf("precondition: admin is_admin not set: %+v", r)
	}
	for _, id := range []int64{adminRow.ID, subjectRow.ID, orgAdminRow.ID} {
		if role, ok := orgRole(t, db, id); !ok || role != "Admin" {
			t.Fatalf("precondition: org role of user %d = %q (%v), want Admin", id, role, ok)
		}
	}

	// --- AFTER: the current supervisor at the current pin, same state dir,
	// with no Stop in between: the api's first Start after the update.
	after := grafanaFuncSupervisor(t, stateDir, true)
	upgradeLog := &logRecords{}
	after.cfg.Log = slog.New(upgradeLog)
	if err := after.Start(ctx); err != nil {
		t.Fatalf("start (current pin): %v\n%s", err, grafanaProvisioningDiagnostics(after))
	}

	t.Run("TC-1003-03 the name-keyed rows are gone, the subject's stays", func(t *testing.T) {
		rows := readGrafanaUsers(t, db)
		for _, login := range usersFuncNames {
			if r, ok := userByLogin(rows, login); ok {
				t.Errorf("user %s is still present: %+v", login, r)
			}
			if n := orgMemberships(t, db, nameIDs[login]); n != 0 {
				t.Errorf("user %s (id %d) still has %d org_user rows", login, nameIDs[login], n)
			}
		}
		r, ok := userByLogin(rows, usersFuncSubject)
		if !ok || r.ID != subjectRow.ID {
			t.Errorf("subject row = %+v (present %v), want id %d kept", r, ok, subjectRow.ID)
		}
	})

	t.Run("TC-1003-03 one deletion record, counting the rows removed, with no login", func(t *testing.T) {
		kept := map[int64]bool{}
		for _, r := range readGrafanaUsers(t, db) {
			kept[r.ID] = true
		}
		var removed int
		for _, r := range seeded {
			if !kept[r.ID] {
				removed++
			}
		}
		var recs []slog.Record
		for _, r := range upgradeLog.atOrAbove(slog.LevelDebug) {
			if r.Message == removedUsersMsg {
				recs = append(recs, r)
			}
		}
		if len(recs) != 1 {
			t.Fatalf("deletion records = %d (%v), want exactly one", len(recs), recs)
		}
		if got := attrsOf(recs[0])["users"]; got != strconv.Itoa(removed) {
			t.Errorf("record users = %q, want %d (rows removed, from the database before and after)", got, removed)
		}
		text := recordText(recs[0])
		for _, login := range usersFuncNames {
			if strings.Contains(text, login) {
				t.Errorf("record %q carries the login %q", text, login)
			}
		}
	})

	t.Run("TC-1003-03 the dashboard still lists", func(t *testing.T) {
		waitForProvisionedDashboard(t, after, 3*time.Minute)
	})

	t.Run("TC-1003-14 a later Start on the cleaned database writes nothing", func(t *testing.T) {
		rowsBefore := readGrafanaUsers(t, db)
		for _, r := range rowsBefore {
			if !r.IsServiceAcct && !isSubject(r.Login) {
				t.Errorf("Grafana 13.3.1 holds a person row not keyed by a subject: %+v", r)
			}
		}
		again := &logRecords{}
		after.cfg.Log = slog.New(again)
		if err := after.Start(ctx); err != nil {
			t.Fatalf("second Start: %v", err)
		}
		for _, r := range again.atOrAbove(slog.LevelDebug) {
			if r.Message == removedUsersMsg {
				t.Errorf("the second Start logged a deletion: %v", attrsOf(r))
			}
		}
		if rowsAfter := readGrafanaUsers(t, db); !slices.Equal(rowsBefore, rowsAfter) {
			t.Errorf("user rows changed across the second Start:\n before %+v\n after  %+v", rowsBefore, rowsAfter)
		}
		waitForProvisionedDashboard(t, after, 3*time.Minute)
	})

	t.Run("TC-1003-03 the header value admin is no server admin", func(t *testing.T) {
		code, body := grafanaGetAs(t, after, "/api/user", "admin", "Viewer")
		if code != http.StatusOK {
			t.Fatalf("/api/user as admin = %d %s\nGrafana errors:\n%s", code, body, grafanaErrorLog())
		}
		var u struct {
			ID             int64 `json:"id"`
			IsGrafanaAdmin bool  `json:"isGrafanaAdmin"`
		}
		if err := json.Unmarshal([]byte(body), &u); err != nil {
			t.Fatalf("/api/user %q: %v", body, err)
		}
		if u.ID == nameIDs["admin"] || u.IsGrafanaAdmin {
			t.Errorf("admin = id %d isGrafanaAdmin %v; want a new id (old %d) and false", u.ID, u.IsGrafanaAdmin, nameIDs["admin"])
		}
	})

	t.Run("TC-1003-11 the role header syncs the seeded Admin down to Viewer", func(t *testing.T) {
		code, body := grafanaGetAs(t, after, "/api/user", usersFuncSubject, "Viewer")
		if code != http.StatusOK {
			t.Fatalf("/api/user = %d %s\nGrafana errors:\n%s", code, body, grafanaErrorLog())
		}
		var u struct {
			ID             int64 `json:"id"`
			IsGrafanaAdmin bool  `json:"isGrafanaAdmin"`
		}
		if err := json.Unmarshal([]byte(body), &u); err != nil {
			t.Fatalf("/api/user %q: %v", body, err)
		}
		if u.ID != subjectRow.ID || u.IsGrafanaAdmin {
			t.Errorf("subject = id %d isGrafanaAdmin %v; want id %d and false", u.ID, u.IsGrafanaAdmin, subjectRow.ID)
		}
		code, body = grafanaGetAs(t, after, "/api/user/orgs", usersFuncSubject, "Viewer")
		if code != http.StatusOK {
			t.Fatalf("/api/user/orgs = %d %s\nGrafana errors:\n%s", code, body, grafanaErrorLog())
		}
		var orgs []struct {
			OrgID int64  `json:"orgId"`
			Role  string `json:"role"`
		}
		if err := json.Unmarshal([]byte(body), &orgs); err != nil {
			t.Fatalf("/api/user/orgs %q: %v", body, err)
		}
		var role string
		for _, o := range orgs {
			if o.OrgID == 1 {
				role = o.Role
			}
		}
		if role != "Viewer" {
			t.Errorf("org 1 role = %q (orgs %+v), want Viewer", role, orgs)
		}
	})
}
