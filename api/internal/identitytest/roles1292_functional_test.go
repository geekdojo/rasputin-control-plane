package identitytest

import (
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// geekdojo/geekdojo-brain#1292 against the pinned Keycloak: the start
// sweep's step 4 clears the retired gear-admin from the accounts, and its
// step 3 from the designations, on the roles1287 rig.

// sweep1292 runs one real start sweep and returns its done record; a sweep
// that isn't done fails the test.
func (r *accountsRig) sweep1292(t *testing.T, id string) slog.Record {
	t.Helper()
	log, rec := logkittest.New()
	s, err := accounts.NewStartSweep(accounts.StartSweepDeps{Lock: r.lock, ConsoleRoles: r.consoleRoleCheck, Groups: r.integrity,
		Record: r.groupRoles, Users: r.users, Designations: r.designations, Ready: readyNow1287{}, Now: time.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	s.PassEnded(t.Context(), 1)
	if err := s.Gate(t.Context()); err != nil {
		t.Fatalf("%s: the sweep: %v", id, err)
	}
	for _, x := range rec.Records() {
		if ev, _ := logkittest.Attr(x, "event"); ev == "accounts.sweep.done" {
			return x
		}
	}
	t.Fatalf("%s: no accounts.sweep.done record", id)
	return slog.Record{}
}

// tc1292 is TC-1292-17 (a store with nothing retired), then TC-1292-16 (an
// upgraded one).
func (r *accountsRig) tc1292(t *testing.T) {
	// TC-1292-17: nothing retired is stored; the sweep is done and writes
	// nothing.
	done := r.sweep1292(t, "TC-1292-17")
	for _, k := range []string{"network_grants_cleared", "designations_normalized"} {
		if v, _ := logkittest.Attr(done, k); v != "0" {
			t.Errorf("TC-1292-17: %s = %q, want 0", k, v)
		}
	}

	// TC-1292-16: accounts and designation rows as an older release stored
	// them.
	ctx := t.Context()
	stored := map[string][]string{
		"alone": {authz.RetiredNetworkLevel},
		"both":  {"gear-read", authz.RetiredNetworkLevel},
		"join":  {"join", authz.RetiredNetworkLevel},
		"kept":  {"join"},
	}
	ids := map[string]string{}
	for name, grants := range stored {
		id, _ := r.member1195(t, "tc1292-"+name)
		if err := r.users.SetNetwork(ctx, id, grants); err != nil {
			t.Fatalf("TC-1292-16: store %s's grants: %v", name, err)
		}
		ids[name] = id
	}
	db := r.roleDB(t)
	for _, row := range [][]any{
		{"tc1292-net", "", "", authz.RetiredNetworkLevel, "grant", 1},
		{"tc1292-con", "admin", "", authz.RetiredNetworkLevel, "grant", 2},
		{"tc1292-app", "", "admin", authz.RetiredNetworkLevel, "reset", 3},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO designations (sub, console_role, app_role, network, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)`, row...); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM designations WHERE sub LIKE 'tc1292-%'`)
	})

	done = r.sweep1292(t, "TC-1292-16")
	if v, _ := logkittest.Attr(done, "network_grants_cleared"); v != "3" {
		t.Errorf("TC-1292-16: network_grants_cleared = %q, want 3", v)
	}
	if v, _ := logkittest.Attr(done, "designations_normalized"); v != "3" {
		t.Errorf("TC-1292-16: designations_normalized = %q, want 3", v)
	}
	for name, want := range map[string][]string{"alone": nil, "both": {"gear-read"}, "join": {"join"}, "kept": {"join"}} {
		p, err := r.users.Read(ctx, ids[name])
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Sorted(slices.Values(p.Network)); !slices.Equal(got, want) {
			t.Errorf("TC-1292-16: %s's grants %v, want %v", name, got, want)
		}
	}
	rows := map[string][2]string{}
	q, err := db.QueryContext(ctx, `SELECT sub, network, COALESCE(roles, '') FROM designations WHERE sub LIKE 'tc1292-%'`)
	if err != nil {
		t.Fatal(err)
	}
	for q.Next() {
		var sub, network, roles string
		if err := q.Scan(&sub, &network, &roles); err != nil {
			t.Fatal(err)
		}
		rows[sub] = [2]string{network, roles}
	}
	_ = q.Close()
	if _, ok := rows["tc1292-net"]; ok || rows["tc1292-con"] != [2]string{"", `["admin"]`} || rows["tc1292-app"] != [2]string{"", ""} {
		t.Errorf("TC-1292-16: designations %v, want net deleted and the others' network cleared", rows)
	}

	done = r.sweep1292(t, "TC-1292-16 again")
	for _, k := range []string{"network_grants_cleared", "designations_normalized"} {
		if v, _ := logkittest.Attr(done, k); v != "0" {
			t.Errorf("TC-1292-16: the second sweep's %s = %q, want 0", k, v)
		}
	}
}
