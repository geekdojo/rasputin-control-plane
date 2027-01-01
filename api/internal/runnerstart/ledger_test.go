package runnerstart

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
)

// TC-1219-29: the ledger: a repeat claim, no runner-ID uniqueness, the row's
// columns, a closed database, and the upgrade from the previous release.
func TestLedger(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	// The previous release's database: other tables, no ledger.
	const prevSchema = `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);`
	prev, err := dbutil.Open(ctx, path, prevSchema, "previous")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prev.ExecContext(ctx, `INSERT INTO settings VALUES ('k', 'v')`); err != nil {
		t.Fatal(err)
	}
	_ = prev.Close()

	clock := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	l, err := OpenLedger(ctx, path, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ClaimAttempt(ctx, "a1", "p1"); err != nil {
		t.Fatal(err)
	}
	if err := l.ClaimAttempt(ctx, "a1", "p1"); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("second claim = %v", err)
	}
	if err := l.ClaimAttempt(ctx, "a2", "p2"); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"a1", "a2"} {
		if err := l.SetRunner(ctx, a, 77); err != nil {
			t.Fatalf("SetRunner %s: %v", a, err)
		}
		if id, ok, err := l.Runner(ctx, a); err != nil || !ok || id != 77 {
			t.Fatalf("Runner %s = %d %v %v", a, id, ok, err)
		}
	}
	if err := l.SetRunner(ctx, "a1", 78); err == nil {
		t.Error("a second runner for one attempt")
	}
	if err := l.SetRunner(ctx, "nope", 1); err == nil {
		t.Error("a runner for an unclaimed attempt")
	}
	if _, ok, _ := l.Runner(ctx, "nope"); ok {
		t.Error("an unclaimed attempt reads as claimed")
	}
	rows, err := l.db.QueryContext(ctx, `SELECT name FROM pragma_table_info('runner_registrations') ORDER BY cid`)
	if err != nil {
		t.Fatal(err)
	}
	var cols []string
	for rows.Next() {
		var c string
		_ = rows.Scan(&c)
		cols = append(cols, c)
	}
	_ = rows.Close()
	if !slices.Equal(cols, []string{"attempt_id", "pool_id", "runner_id", "created_at"}) {
		t.Errorf("columns %v", cols)
	}
	var created string
	if err := l.db.QueryRowContext(ctx, `SELECT created_at FROM runner_registrations WHERE attempt_id = 'a1'`).Scan(&created); err != nil || created != "2026-12-31T12:00:00Z" {
		t.Errorf("created_at %q, %v", created, err)
	}
	_ = l.Close()
	if err := l.ClaimAttempt(ctx, "a3", "p3"); err == nil || errors.Is(err, ErrDuplicate) {
		t.Errorf("a claim on a closed database = %v", err)
	}
	// The previous release opens the database again, and its row is there.
	prev, err = dbutil.Open(ctx, path, prevSchema, "previous")
	if err != nil {
		t.Fatalf("the previous release cannot open the database: %v", err)
	}
	defer prev.Close()
	var v string
	if err := prev.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'k'`).Scan(&v); err != nil || v != "v" {
		t.Errorf("the previous release's row: %q %v", v, err)
	}
	if _, err := OpenLedger(ctx, path, nil); err == nil {
		t.Error("OpenLedger took a nil clock")
	}
}

// TC-1219-29: a closed ledger refuses the claim; nothing is minted or
// published.
func TestStartClosedLedger(t *testing.T) {
	r := newRig(t, orgScope())
	_ = r.ledger.Close()
	_, err := r.start(testRequest("group:11"))
	if err == nil {
		t.Fatal("a start with a closed ledger succeeded")
	}
	// F-1219-21: the api's own database, at ERROR, not GitHub.
	if ref := wantCode(t, err, CodeDatabaseUnavailable); ref.Message != sentences[CodeDatabaseUnavailable] {
		t.Errorf("sentence %q", ref.Message)
	}
	if r.level("runnerstart.refused") != slog.LevelError {
		t.Error("a database failure is not ERROR")
	}
	if r.gh.count(opRegistrationToken) != 0 || r.gh.count(opGenerateJIT) != 0 || len(r.bus.subj) != 0 {
		t.Errorf("calls %v, publishes %d", r.gh.ops(), len(r.bus.subj))
	}
}
