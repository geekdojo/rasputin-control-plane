package identitytest

// TC-1286-33 (geekdojo/geekdojo-brain#1286; F-1286-03, conditions 2 and 4):
// on the console stack, the real rasputin-api built from this tree, started
// on a rasputin.db that already holds a custom role and a damaged
// role_operations row. The api starts, serves GET /api/roles and GET
// /api/roles/operations to an administrator and refuses a viewer, creates
// the custom role's client role on rasputin-console, and raises its
// put-back alert. Every wait is on a fact, bounded only by the test's
// deadline. It skips without the stack's prerequisites, and fails under
// RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/alerts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

const seededRole = "r-128600000002"

// seedRoles writes the custom role "Seeded" with operations 1 and 2, and a
// damaged row whose operation is text, into rasputin.db before the api first
// starts.
func seedRoles(t *testing.T, dbPath string) {
	t.Helper()
	ctx := t.Context()
	d, err := accounts.OpenDesignations(ctx, dbPath, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if _, err := d.RoleRecords().All(ctx); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	now := time.Now().UnixMilli()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO roles (id, name, description, created_at, updated_at) VALUES (?, 'Seeded', '', ?, ?)`, []any{seededRole, now, now}},
		{`INSERT INTO role_operations (role_id, operation) VALUES (?, 1), (?, 2), (?, 'x')`, []any{seededRole, seededRole, seededRole}},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
}

func TestIdentitySystemd_Roles_TC1286_33(t *testing.T) {
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{seedDB: seedRoles})
	if s == nil {
		return
	}
	const adminName, viewerName = "roles1286-admin", "roles1286-viewer"
	adminID, adminPw := s.account(t, admin, adminName, "admin")
	defer adminPw.Destroy()
	viewerID, viewerPw := s.account(t, admin, viewerName, "viewer")
	defer viewerPw.Destroy()
	t.Cleanup(func() {
		for _, id := range []string{adminID, viewerID} {
			if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+id, nil, nil); err != nil {
				t.Errorf("delete the fixture %s: %v", id, err)
			}
		}
	})
	s.awaitGrantDrained(ctx, admin, adminID)
	s.awaitGrantDrained(ctx, admin, viewerID)
	adminC := s.consoleClient(s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.2"), adminName, adminPw))
	viewerC := s.consoleClient(s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.3"), viewerName, viewerPw))

	// (1) and (2): the api started on the seeded store, damaged row and all.
	status, b := adminC.call(t, http.MethodGet, "api/roles", "")
	var roles struct {
		Roles []authz.RoleView `json:"roles"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &roles) != nil {
		t.Fatalf("GET /api/roles = %d %s, want 200", status, b)
	}
	var ids []string
	for _, r := range roles.Roles {
		ids = append(ids, r.ID)
	}
	if !slices.Equal(ids, []string{"admin", "operator", "viewer", seededRole}) ||
		!slices.Equal(roles.Roles[3].Operations, []authz.OperationRef{{No: 1, Name: "jobs.read"}, {No: 2, Name: "nodes.read"}}) {
		t.Errorf("GET /api/roles: %s", b)
	}
	// (3): the operation table.
	status, b = adminC.call(t, http.MethodGet, "api/roles/operations", "")
	var ops struct {
		Tasks      []authz.TaskInfo      `json:"tasks"`
		Operations []authz.OperationView `json:"operations"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &ops) != nil || len(ops.Operations) != len(authz.OperationList()) || len(ops.Tasks) != 15 {
		t.Errorf("GET /api/roles/operations = %d, %d operations, %d tasks", status, len(ops.Operations), len(ops.Tasks))
	}
	// (4): the viewer is refused both.
	for _, p := range []string{"api/roles", "api/roles/operations"} {
		if status, b := viewerC.call(t, http.MethodGet, p, ""); status != http.StatusForbidden {
			t.Errorf("the viewer's GET /%s = %d %s, want 403", p, status, b)
		}
	}
	// (6): the put-back alert. The drain stores its admin mark before its
	// pass ends, and the check raises the alert at the pass's end, so this
	// waits on the alert itself.
	var found []proto.Alert
	err := proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		status, b := adminC.call(t, http.MethodGet, "api/alerts", "")
		var all []proto.Alert
		if status != http.StatusOK || json.Unmarshal(b, &all) != nil {
			return false, fmt.Sprintf("GET /api/alerts = %d", status), nil
		}
		found = found[:0]
		for _, a := range all {
			if strings.HasPrefix(a.ID, alerts.ConsoleRoleRestoredID("")) {
				found = append(found, a)
			}
		}
		return len(found) > 0, fmt.Sprintf("%d alerts, none a console role put back", len(all)), nil
	}, func(last string) { s.cfg.Logger.Info("roles: waiting for the put-back alert", "last", last) })
	if err != nil {
		t.Fatal(errNamed("the api raised the console role's put-back alert", err))
	}
	if len(found) != 1 || !strings.Contains(found[0].Title, "Seeded") || found[0].Source != proto.AlertSourceSecurity {
		t.Errorf("put-back alerts %+v, want one naming Seeded", found)
	}
	// (5): the client role exists on rasputin-console.
	var clients []struct {
		ID string `json:"id"`
	}
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/clients?clientId=rasputin-console", nil, &clients); err != nil || len(clients) != 1 {
		t.Fatalf("read the console client: %v", err)
	}
	var role map[string]any
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/clients/"+clients[0].ID+"/roles/"+seededRole, nil, &role); err != nil {
		t.Errorf("the client role %s: %v", seededRole, err)
	}
}
