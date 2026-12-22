package radius

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// schema91 is Identity 9.1's radius schema (#1042), as released.
const schema91 = `
CREATE TABLE IF NOT EXISTS radius_state (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    enabled       INTEGER NOT NULL DEFAULT 0,
    password_wifi INTEGER NOT NULL DEFAULT 0,
    wifi_names    TEXT NOT NULL DEFAULT '[]',
    hash          TEXT NOT NULL DEFAULT '',
    outcome       TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO radius_state (id) VALUES (1);
`

// TC-1043-34 (store half): a 9.1 database gains the two tables and keeps
// its radius_state row; a second open changes nothing.
func TestStore_UpgradeFrom91_TC1043_34(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	old, err := dbutil.Open(ctx, path, schema91, "radius")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.ExecContext(ctx, `UPDATE radius_state SET enabled = 1, password_wifi = 1, hash = 'h', outcome = 'ok' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	columns := func(s *Store, table string) []string {
		rows, err := s.db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		return out
	}
	sum := verifierSum(secret.New(verifierFor(t, rightPassword)))
	for i := range 2 {
		s, err := OpenStore(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if got := columns(s, "radius_failures"); !slices.Equal(got, []string{"account_id", "verifier_sum", "count", "last_failure_ms"}) {
			t.Errorf("open %d: radius_failures = %v", i+1, got)
		}
		if got := columns(s, "radius_cleared"); !slices.Equal(got, []string{"account_id", "username"}) {
			t.Errorf("open %d: radius_cleared = %v", i+1, got)
		}
		st, err := s.Get(ctx)
		if err != nil || !st.Enabled || !st.PasswordWiFi || st.Hash != "h" || st.Outcome != "ok" {
			t.Errorf("open %d: state = %+v, %v; want the 9.1 row kept", i+1, st, err)
		}
		if i == 0 {
			if _, err := s.Miss(ctx, aliceID, sum, t0); err != nil {
				t.Fatal(err)
			}
		} else if n, last, err := s.Failures(ctx, aliceID, sum); err != nil || n != 1 || !last.Equal(t0) {
			t.Errorf("the second open lost a failure: %d, %v, %v", n, last, err)
		}
		_ = s.Close()
	}
}
