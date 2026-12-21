package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// failingStarted is the real Store with Started failing.
type failingStarted struct{ *Store }

func (failingStarted) Started(context.Context, string) (string, string, bool, error) {
	return "", "", false, errors.New("test: started lookup down")
}

// TC-323-24: a record that joins a ref takes the started record's actor and
// budget, keeps its own with none, and refuses as unavailable when the
// lookup fails, with one ERROR that names no actor, subject or source.
func TestRecorder_TC323_24_Join(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(Record{ID: "refused", Class: ClassRoute, Outcome: OutcomeRefused, Actor: "R", Ref: "J"})
	h.record(Record{ID: "started", Class: ClassJob, Outcome: OutcomeStarted, Actor: "P", Ref: "J", Capability: "iam"})
	h.record(Record{ID: "succeeded", Class: ClassJob, Outcome: OutcomeSucceeded, Actor: "S", Ref: "J", Capability: CapabilitySelf})
	h.record(Record{ID: "joined", Class: ClassIdentityChange, Outcome: OutcomeSucceeded, Actor: ActorSystem, Ref: "J", Join: "J"})
	if a, b := h.col("joined", "actor"), h.col("joined", "budget"); a != "P" || b != BudgetActions {
		t.Errorf("joined actor %q budget %q, want P actions", a, b)
	}
	h.record(Record{ID: "alone", Class: ClassIdentityChange, Outcome: OutcomeSucceeded, Actor: ActorSystem, Ref: "K", Join: "K"})
	if a, b := h.col("alone", "actor"), h.col("alone", "budget"); a != ActorSystem || b != BudgetPersonal {
		t.Errorf("alone actor %q budget %q, want system personal", a, b)
	}

	logs := &logCapture{}
	st, err := OpenStore(context.Background(), filepath.Join(t.TempDir(), "rasputin.db"), time.Now, slog.New(logs))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, err := NewRecorder(RecorderDeps{Store: failingStarted{st}, Now: time.Now, Log: slog.New(logs),
		Tailnet: func() []netip.Prefix { return nil }, Caps: bigCaps})
	if err != nil {
		t.Fatal(err)
	}
	err = rec.Record(context.Background(), Record{ID: "x", Class: ClassIdentityChange, Outcome: OutcomeSucceeded,
		Actor: "needle-actor", Subject: "needle-subject", Source: netip.MustParseAddr("192.0.2.77"), Ref: "J", Join: "J"})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Record with a failing lookup = %v, want ErrUnavailable", err)
	}
	if rows, _ := st.Query(context.Background(), Filter{All: true}, 0, 10); len(rows) != 0 {
		t.Errorf("%d rows inserted, want 0", len(rows))
	}
	errs := logs.at(slog.LevelError)
	if len(errs) != 1 || errs[0].Message != "audit: record not written" {
		t.Fatalf("ERROR records %v, want one 'audit: record not written'", errs)
	}
	for k, v := range attrs(errs[0]) {
		for _, n := range []string{"needle-actor", "needle-subject", "192.0.2.77"} {
			if strings.Contains(v, n) {
				t.Errorf("ERROR attr %s carries %q", k, n)
			}
		}
	}
}

// TC-323-25: a non-zero At is the row's at; a zero At is the clock's.
func TestRecorder_TC323_25_At(t *testing.T) {
	h := newHarness(t, bigCaps)
	at := time.UnixMilli(1_600_000_000_123)
	h.record(Record{ID: "past", Class: ClassSignIn, Outcome: OutcomeSucceeded, At: at})
	h.record(Record{ID: "now", Class: ClassSignIn, Outcome: OutcomeSucceeded})
	if got := h.col("past", "at"); got != "1600000000123" {
		t.Errorf("past at %s, want 1600000000123", got)
	}
	// The harness's clock starts just after 1_700_000_000_000.
	if got := h.col("now", "at"); !strings.HasPrefix(got, "170000000") {
		t.Errorf("now at %s, want the injected clock's", got)
	}
}

// TC-323-26: the Recorder accepts all 11 new classes, the ten user-event
// classes default to personal, an identity-change under
// CapabilityIdentityService goes to actions, ClassCounts reports each, and
// SessionClasses holds exactly the 11.
func TestRecorder_TC323_26_NewClasses(t *testing.T) {
	want := []Class{"signin", "signin-failed", "signout", "account-created", "credential-added",
		"credential-removed", "password-changed", "credential-failed", "account-locked", "session-ended", "identity-change"}
	if !slices.Equal(SessionClasses, want) {
		t.Fatalf("SessionClasses = %v, want %v", SessionClasses, want)
	}
	h := newHarness(t, bigCaps)
	for _, c := range SessionClasses {
		r := Record{ID: "r-" + string(c), Class: c, Outcome: OutcomeSucceeded, Actor: "U", Subject: "U"}
		if c == ClassIdentityChange {
			r.Capability = CapabilityIdentityService
		}
		h.record(r)
		wantBudget := BudgetPersonal
		if c == ClassIdentityChange {
			wantBudget = BudgetActions
		}
		if got := h.col(r.ID, "budget"); got != wantBudget {
			t.Errorf("%s budget %s, want %s", c, got, wantBudget)
		}
		if n := classCount(h.rec, c); n != 1 {
			t.Errorf("ClassCounts %s = %d, want 1", c, n)
		}
	}
}

// TC-323-27: the Store adds idx_audit_records_ref to #322's table, keeps
// every row, and a second open changes nothing.
func TestStore_TC323_27_SchemaUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rasputin.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := strings.Replace(schema, "CREATE INDEX IF NOT EXISTS idx_audit_records_ref     ON audit_records(ref, seq);\n", "", 1)
	if old == schema {
		t.Fatal("the test's #322 schema still holds the ref index")
	}
	if _, err := db.Exec(old); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO audit_records (id, at, class, outcome, budget) VALUES ('a', 1, 'route', 'started', 'actions'), ('b', 2, 'job', 'started', 'personal')`); err != nil {
		t.Fatal(err)
	}
	schemaSQL := func() string {
		rows, err := db.Query(`SELECT name, sql FROM sqlite_master ORDER BY name`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var b strings.Builder
		for rows.Next() {
			var n string
			var s sql.NullString
			if err := rows.Scan(&n, &s); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s:%s\n", n, s.String)
		}
		return b.String()
	}
	var after []string
	for range 2 {
		s, err := OpenStore(context.Background(), path, time.Now, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		after = append(after, schemaSQL())
	}
	if !strings.Contains(after[0], "idx_audit_records_ref:") {
		t.Errorf("no idx_audit_records_ref after the upgrade:\n%s", after[0])
	}
	if after[0] != after[1] {
		t.Errorf("the second open changed the schema:\n%s\nthen\n%s", after[0], after[1])
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM audit_records`).Scan(&n); err != nil || n != 2 {
		t.Errorf("rows %d, %v; want 2", n, err)
	}
}

// TC-323-28: Started finds a ref's started record, reports none for a ref
// with only other outcomes, and wraps a closed database's error.
func TestStore_TC323_28_Started(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(Record{ID: "s", Class: ClassJob, Outcome: OutcomeStarted, Actor: "P", Ref: "J", Capability: "iam"})
	h.record(Record{ID: "o", Class: ClassRoute, Outcome: OutcomeRefused, Actor: "Q", Ref: "R"})
	ctx := context.Background()
	if a, b, ok, err := h.st.Started(ctx, "J"); err != nil || !ok || a != "P" || b != BudgetActions {
		t.Errorf("Started(J) = %q %q %v %v", a, b, ok, err)
	}
	if _, _, ok, err := h.st.Started(ctx, "R"); err != nil || ok {
		t.Errorf("Started(R) ok %v err %v, want false nil", ok, err)
	}
	_ = h.st.Close()
	if _, _, ok, err := h.st.Started(ctx, "J"); err == nil || ok {
		t.Errorf("Started on a closed database: ok %v err %v", ok, err)
	}
}

// TC-323-46: with Sessions, pages hold only the 11 classes, newest first,
// full but for the last, and their union is every session row once; the
// self read stays narrowed and blanks another actor's source; a reader with
// neither capability gets nothing; without Sessions every class comes back;
// a store error wraps ErrUnavailable.
func TestRecorder_TC323_46_SessionFilter(t *testing.T) {
	h := newHarness(t, bigCaps)
	home := netip.MustParseAddr("192.0.2.10")
	var session []string
	others := []Record{
		{Class: ClassJob, Outcome: OutcomeStarted, Actor: "ADM", Subject: "P", Capability: "iam"},
		{Class: ClassJob, Outcome: OutcomeSucceeded, Actor: "ADM", Subject: "P", Capability: "iam"},
		{Class: ClassTrimmed, Outcome: OutcomeSucceeded, Actor: ActorSystem},
		{Class: ClassRoute, Outcome: OutcomeStarted, Actor: "Q", Capability: "nodes"},
	}
	for i := range 22 {
		c := SessionClasses[i%len(SessionClasses)]
		acct := "P"
		if i%3 == 0 {
			acct = "Q"
		}
		r := Record{ID: fmt.Sprintf("s%02d", i), Class: c, Outcome: OutcomeSucceeded, Actor: acct, Subject: acct, Source: home}
		if i%5 == 0 {
			r.Actor = "ADM" // an administrator acting on acct
		}
		h.record(r)
		session = append(session, r.ID)
		o := others[i%len(others)]
		o.ID = fmt.Sprintf("o%02d", i)
		h.record(o)
	}
	ctx := context.Background()
	iam := Reader{Caps: caps("ADM", "admin"), Account: "ADM"}
	var got []string
	before, lastSeq := int64(0), int64(1<<62)
	for {
		p, err := h.rec.List(ctx, iam, Query{Sessions: true, Limit: 3, Before: before})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Records {
			if !slices.Contains(SessionClasses, Class(e.Class)) {
				t.Errorf("page holds %s of class %s", e.ID, e.Class)
			}
			if e.Seq >= lastSeq {
				t.Errorf("%s not newest first", e.ID)
			}
			lastSeq = e.Seq
			got = append(got, e.ID)
		}
		if p.Next == 0 {
			break
		}
		if len(p.Records) != 3 {
			t.Errorf("a non-final page holds %d", len(p.Records))
		}
		before = p.Next
	}
	slices.Sort(got)
	if !slices.Equal(got, session) {
		t.Errorf("pages hold %v, want %v", got, session)
	}

	p, err := h.rec.List(ctx, Reader{Caps: caps("P"), Account: "P"}, Query{Sessions: true, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Records) == 0 {
		t.Fatal("P's own read is empty")
	}
	for _, e := range p.Records {
		if e.Actor != "P" && e.Subject != "P" {
			t.Errorf("P's read holds %s (actor %s subject %s)", e.ID, e.Actor, e.Subject)
		}
		if !slices.Contains(SessionClasses, Class(e.Class)) {
			t.Errorf("P's read holds class %s", e.Class)
		}
		if e.Actor != "P" && (e.Source != "" || e.SourceClass != "") {
			t.Errorf("%s by %s shows its source to P", e.ID, e.Actor)
		}
		if e.Actor == "P" && e.Source != home.String() {
			t.Errorf("P's own %s lost its source", e.ID)
		}
	}
	if p, err := h.rec.List(ctx, Reader{Account: "P"}, Query{Sessions: true, Limit: 50}); err != nil || len(p.Records) != 0 {
		t.Errorf("a reader with no capability: %d records, %v", len(p.Records), err)
	}
	p, err = h.rec.List(ctx, iam, Query{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Records) != 44 {
		t.Errorf("without Sessions %d records, want 44", len(p.Records))
	}
	_ = h.st.Close()
	if _, err := h.rec.List(ctx, iam, Query{Sessions: true}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("store error = %v, want ErrUnavailable", err)
	}
}
