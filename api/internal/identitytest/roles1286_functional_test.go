package identitytest

// Roles as data (geekdojo/geekdojo-brain#1286, Identity 11.2) against the
// real identity service, on the accounts rig: the console-role integrity
// check keeps rasputin-console's client roles equal to the role table, on
// the drain as main wires it, removing a role made outside the api and
// putting back a missing one with its alert. These verify register rows T395
// and T396.

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// role1286 is the custom role the cases record.
const role1286 = "r-128600000001"

// rigRoleAlerts records each put-back alert the check raises.
type rigRoleAlerts struct {
	mu   sync.Mutex
	ids  []string
	seen []time.Time
}

func (a *rigRoleAlerts) RaiseConsoleRoleRestored(_ context.Context, id, _ string, at time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ids, a.seen = append(a.ids, id), append(a.seen, at)
	return nil
}

func (a *rigRoleAlerts) raised() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.ids)
}

// wireConsoleRoles builds the role table over the rig's rasputin.db and the
// integrity check, as main does.
func (r *accountsRig) wireConsoleRoles(t *testing.T, log *slog.Logger) {
	t.Helper()
	tab, err := accounts.LoadRoleTable(t.Context(), r.designations.RoleRecords())
	if err != nil {
		t.Fatal(err)
	}
	if r.roleTable, err = authz.NewRoles(tab); err != nil {
		t.Fatal(err)
	}
	r.roleAlerts = &rigRoleAlerts{}
	if r.consoleRoleCheck, err = accounts.NewConsoleRoleIntegrity(accounts.ConsoleRoleIntegrityDeps{Users: r.users, Roles: r.roleTable,
		Alerts: r.roleAlerts, Lock: r.lock, Now: time.Now, Log: log}); err != nil {
		t.Fatal(err)
	}
}

// roleDB is a handle on the rig's rasputin.db for the cases' own rows.
func (r *accountsRig) roleDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", r.dbPath+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// recordRole inserts role id with ops into the role store, as a role Job
// would leave it, and removes it at the end of the test.
func (r *accountsRig) recordRole(t *testing.T, id, name string, ops ...any) {
	t.Helper()
	db := r.roleDB(t)
	if _, err := r.designations.RoleRecords().All(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO roles (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)`,
		id, name, now, now); err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if _, err := db.ExecContext(t.Context(), `INSERT INTO role_operations (role_id, operation) VALUES (?, ?)`, id, op); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		// Go cancels t.Context() before cleanups run (F-1194-16, F-1286-17),
		// so every call here runs in a context that outlives the test.
		ctx := context.WithoutCancel(t.Context())
		if _, err := db.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id); err != nil {
			t.Errorf("cleanup: delete role %s: %v", id, err)
		}
		r.reloadRoles(t)
		api, _ := baselineAdminIn(t, r.env, ctx)
		cid, _ := api.clientRep(baselineConsole)
		r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/clients/"+cid+"/roles/"+url.PathEscape(id), nil)
		if status, _, out := api.do(http.MethodGet, "/clients/"+cid+"/roles/"+url.PathEscape(id), nil); status != http.StatusNotFound {
			t.Errorf("cleanup: client role %s still on %s: %d %.300s", id, baselineConsole, status, out)
		}
	})
}

// reloadRoles reads the store into the rig's role table.
func (r *accountsRig) reloadRoles(t *testing.T) {
	t.Helper()
	tab, err := accounts.LoadRoleTable(context.WithoutCancel(t.Context()), r.designations.RoleRecords())
	if err == nil {
		err = r.roleTable.Replace(tab)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// clientRoles is rasputin-console's client roles at the Admin API, sorted.
func (r *accountsRig) clientRoles(t *testing.T) []string {
	t.Helper()
	api := r.admin(t)
	cid, _ := api.clientRep(baselineConsole)
	_, out := api.must(http.StatusOK, http.MethodGet, "/clients/"+cid+"/roles?briefRepresentation=true", nil)
	var reps []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(out, &reps); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range reps {
		names = append(names, x.Name)
	}
	slices.Sort(names)
	return names
}

// userClientRoles is the account's direct client-role mappings on
// rasputin-console.
func (r *accountsRig) userClientRoles(t *testing.T, id string) []string {
	t.Helper()
	api := r.admin(t)
	cid, _ := api.clientRep(baselineConsole)
	_, out := api.must(http.StatusOK, http.MethodGet, "/users/"+id+"/role-mappings/clients/"+cid, nil)
	var reps []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(out, &reps); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range reps {
		names = append(names, x.Name)
	}
	return names
}

// restoredOrRemoved are the check's put-back and removal records so far.
func (r *accountsRig) restoredOrRemoved() int {
	n := 0
	for _, rec := range r.acctLog.AtLevel(slog.LevelWarn) {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "accounts.console_roles.restored" || ev == "accounts.console_roles.removed" {
			n++
		}
	}
	return n
}

// tc1286 is TC-1286-29 to TC-1286-32, in order: each case builds on the
// realm the one before it leaves.
func (r *accountsRig) tc1286(t *testing.T) {
	builtins := []string{"admin", "operator", "viewer"}

	// TC-1286-29: a converged realm: nothing changes, no alert.
	if got := r.clientRoles(t); !slices.Equal(got, builtins) {
		t.Fatalf("TC-1286-29: the console client's roles before %v, want %v", got, builtins)
	}
	writes := r.restoredOrRemoved()
	r.consoleRoleCheck.Check(t.Context())
	if got := r.clientRoles(t); !slices.Equal(got, builtins) || r.restoredOrRemoved() != writes || len(r.roleAlerts.raised()) != 0 {
		t.Errorf("TC-1286-29: after the check %v, %d writes, alerts %v", got, r.restoredOrRemoved()-writes, r.roleAlerts.raised())
	}

	// TC-1286-30 (T396): a role made at the Admin API is removed after its
	// CLIENT_ROLE event's pass, with no alert.
	api := r.admin(t)
	cid, _ := api.clientRep(baselineConsole)
	api.must(http.StatusCreated, http.MethodPost, "/clients/"+cid+"/roles", map[string]any{"name": "tc1286-outside"})
	t.Cleanup(func() {
		r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/clients/"+cid+"/roles/tc1286-outside", nil)
	})
	r.settle(t)
	if got := r.clientRoles(t); !slices.Equal(got, builtins) || len(r.roleAlerts.raised()) != 0 {
		t.Errorf("TC-1286-30 (T396): the console client's roles %v, alerts %v; want %v and none", got, r.roleAlerts.raised(), builtins)
	}

	// TC-1286-31: a role in the record is created, with its alert; its rows
	// are kept, the unknown numbers included.
	r.recordRole(t, role1286, "TC1286 Helpers", 1, 24, 4000)
	r.reloadRoles(t)
	r.consoleRoleCheck.Check(t.Context())
	if got := r.clientRoles(t); !slices.Contains(got, role1286) {
		t.Errorf("TC-1286-31: the console client's roles %v, want %s", got, role1286)
	}
	if got := r.roleAlerts.raised(); !slices.Equal(got, []string{role1286}) {
		t.Errorf("TC-1286-31: alerts %v, want one for %s", got, role1286)
	}
	var n int
	if err := r.roleDB(t).QueryRowContext(t.Context(), `SELECT COUNT(*) FROM role_operations WHERE role_id = ?`, role1286).Scan(&n); err != nil || n != 3 {
		t.Errorf("TC-1286-31: %d role_operations rows (%v), want 3", n, err)
	}

	// TC-1286-32 (T395): a mapped role deleted at the Admin API is put back
	// with a second alert, and the identity service dropped its mapping.
	const name = "tc1286-member"
	m, _ := r.household(t, name)
	t.Cleanup(func() { r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/users/"+m, nil) })
	_, out := api.must(http.StatusOK, http.MethodGet, "/clients/"+cid+"/roles/"+role1286, nil)
	var rep map[string]any
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatal(err)
	}
	api.must(http.StatusNoContent, http.MethodPost, "/users/"+m+"/role-mappings/clients/"+cid, []any{rep})
	if got := r.userClientRoles(t, m); !slices.Contains(got, role1286) {
		t.Fatalf("TC-1286-32: the member's mappings before %v", got)
	}
	api.must(http.StatusNoContent, http.MethodDelete, "/clients/"+cid+"/roles/"+role1286, nil)
	r.settle(t)
	if got := r.clientRoles(t); !slices.Contains(got, role1286) {
		t.Errorf("TC-1286-32: the role was not put back: %v", got)
	}
	if got := r.roleAlerts.raised(); !slices.Equal(got, []string{role1286, role1286}) {
		t.Errorf("TC-1286-32: alerts %v, want a second for %s", got, role1286)
	}
	if got := r.userClientRoles(t, m); slices.Contains(got, role1286) {
		t.Errorf("TC-1286-32 (T395): the member still holds %s after the put-back: %v", role1286, got)
	}
}
