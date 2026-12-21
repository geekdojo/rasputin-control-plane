package breakglass

import (
	"context"
	"database/sql"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// auditRig is the real audit record over a temporary rasputin.db, or, while
// down is set, a Recorder over a closed store, which fails as an unavailable
// record does.
type auditRig struct {
	t    *testing.T
	live *audit.Recorder
	dead *audit.Recorder
	db   *sql.DB
	down atomic.Bool
}

func newAuditRig(t *testing.T, log *slog.Logger) *auditRig {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	mk := func(close bool) *audit.Recorder {
		st, err := audit.OpenStore(context.Background(), path, time.Now, log)
		if err != nil {
			t.Fatal(err)
		}
		if close {
			_ = st.Close()
		} else {
			t.Cleanup(func() { _ = st.Close() })
		}
		rec, err := audit.NewRecorder(audit.RecorderDeps{Store: st, Now: time.Now, Log: log,
			Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &auditRig{t: t, live: mk(false), dead: mk(true), db: db}
}

func (a *auditRig) Record(ctx context.Context, r audit.Record) error {
	if a.down.Load() {
		return a.dead.Record(ctx, r)
	}
	return a.live.Record(ctx, r)
}

type bgRow struct{ id, outcome, actor, budget, source, detail string }

func (a *auditRig) rows(where string) []bgRow {
	a.t.Helper()
	rs, err := a.db.Query(`SELECT id, outcome, actor, budget, source, detail FROM audit_records WHERE ` + where + ` ORDER BY seq`)
	if err != nil {
		a.t.Fatal(err)
	}
	defer rs.Close()
	var out []bgRow
	for rs.Next() {
		var r bgRow
		if err := rs.Scan(&r.id, &r.outcome, &r.actor, &r.budget, &r.source, &r.detail); err != nil {
			a.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// nopRecorder takes every record and keeps none.
type nopRecorder struct{}

func (nopRecorder) Record(context.Context, audit.Record) error { return nil }

func closedWith(rows []bgRow, reason string) int {
	n := 0
	for _, r := range rows {
		if r.outcome == "closed" && r.detail == `{"reason":"`+reason+`"}` {
			n++
		}
	}
	return n
}

// TC-322-39: break-glass's records, under actor break-glass, all best
// effort.
func TestBreakGlass_TC322_39_Records(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	code := r.issue(t)
	if rs := r.audit.rows("outcome = 'succeeded'"); len(rs) != 1 || rs[0].actor != audit.ActorBreakGlass || rs[0].budget != audit.BudgetActions {
		t.Errorf("issue records %+v", rs)
	}

	// Five wrong codes are refused and recorded with their source; a sixth
	// is past maxWrong and records nothing.
	for range maxWrong + 1 {
		if _, err := r.redeem("WRONGWRONGWRONGWRONG", consoleOrigin, src); err == nil {
			t.Fatal("a wrong code redeemed")
		}
	}
	wrong := r.audit.rows("outcome = 'refused'")
	if len(wrong) != maxWrong {
		t.Fatalf("%d refused records, want %d", len(wrong), maxWrong)
	}
	for _, w := range wrong {
		if w.budget != audit.BudgetPersonal || w.source != src.String() || w.actor != audit.ActorBreakGlass {
			t.Errorf("wrong code record %+v", w)
		}
	}

	other := netip.MustParseAddr("198.51.100.8")
	cookie, err := r.redeem(code, consoleOrigin, other)
	if err != nil {
		t.Fatal(err)
	}
	if rs := r.audit.rows("outcome = 'opened'"); len(rs) != 1 || rs[0].budget != audit.BudgetActions || rs[0].source != other.String() {
		t.Errorf("opened records %+v", rs)
	}

	// newer: a second code's redemption ends the first session.
	code2 := r.issue(t)
	cookie2, err := r.redeem(code2, consoleOrigin, other)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.svc.Resolve(ctx, cookie, consoleOrigin); ok {
		t.Error("the first session outlived the newer one")
	}
	// operator: the second session ended by its operator.
	sess, ok := r.svc.Resolve(ctx, cookie2, consoleOrigin)
	if !ok {
		t.Fatal("no live session")
	}
	r.svc.End(ctx, sess)
	// admin_signin: a third session ended by an administrator's sign-in.
	if _, err := r.redeem(r.issue(t), consoleOrigin, other); err != nil {
		t.Fatal(err)
	}
	r.svc.AdminSignedIn(ctx)
	// lifetime: a fourth session past its seven days, resolved twice.
	cookie4, err := r.redeem(r.issue(t), consoleOrigin, other)
	if err != nil {
		t.Fatal(err)
	}
	r.clock.Add(auth.SessionLifetime)
	for range 2 {
		if _, ok := r.svc.Resolve(ctx, cookie4, consoleOrigin); ok {
			t.Error("a session past its lifetime resolved")
		}
	}
	closed := r.audit.rows("outcome = 'closed'")
	for _, reason := range []string{"newer", "operator", "admin_signin", "lifetime"} {
		if n := closedWith(closed, reason); n != 1 {
			t.Errorf("%d closed records for %s, want 1", n, reason)
		}
	}
	if len(closed) != 4 {
		t.Errorf("%d closed records, want 4", len(closed))
	}
	for _, c := range closed {
		if c.budget != audit.BudgetActions || c.actor != audit.ActorBreakGlass {
			t.Errorf("closed record %+v", c)
		}
	}
}

// TC-322-39: with the record down, a code still redeems and its session
// still resolves, and the failure is logged at ERROR.
func TestBreakGlass_TC322_39_BestEffort(t *testing.T) {
	r := newRig(t)
	r.audit.down.Store(true)
	code := r.issue(t)
	cookie, err := r.redeem(code, consoleOrigin, src)
	if err != nil {
		t.Fatalf("redeem with the record down: %v", err)
	}
	if _, ok := r.svc.Resolve(context.Background(), cookie, consoleOrigin); !ok {
		t.Error("the session does not resolve with the record down")
	}
	errs := 0
	for _, rec := range r.rec.Records() {
		if rec.Level == slog.LevelError && rec.Message == "audit: record not written" {
			errs++
		}
	}
	if errs < 2 {
		t.Errorf("%d ERROR records for the issue and the redeem, want 2", errs)
	}
	if rs := r.audit.rows("1"); len(rs) != 0 {
		t.Errorf("records written with the record down: %+v", rs)
	}
}
