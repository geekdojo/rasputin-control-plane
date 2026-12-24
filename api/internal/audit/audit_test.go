package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// logCapture records every log record.
type logCapture struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recs = append(c.recs, r.Clone())
	return nil
}
func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCapture) WithGroup(string) slog.Handler      { return c }

// at returns the records at level.
func (c *logCapture) at(level slog.Level) []slog.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []slog.Record
	for _, r := range c.recs {
		if r.Level == level {
			out = append(out, r)
		}
	}
	return out
}

func attrs(r slog.Record) map[string]string {
	m := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value.String()
		return true
	})
	return m
}

// countingStore is the real Store with each call counted and Counts or
// Insert failing while told to.
type countingStore struct {
	*Store
	counts     atomic.Int32
	failCounts atomic.Bool
	failInsert atomic.Bool
}

func (c *countingStore) Counts(ctx context.Context) (map[string]int, error) {
	c.counts.Add(1)
	if c.failCounts.Load() {
		return nil, errors.New("test: counts down")
	}
	return c.Store.Counts(ctx)
}

func (c *countingStore) Insert(ctx context.Context, r Row) (bool, string, error) {
	if c.failInsert.Load() {
		return false, "", errors.New("test: insert down")
	}
	return c.Store.Insert(ctx, r)
}

type harness struct {
	t    *testing.T
	path string
	st   *countingStore
	rec  *Recorder
	logs *logCapture
	db   *sql.DB
}

var tailnet = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// newHarness is a Recorder over a real SQLite store with caps.
func newHarness(t *testing.T, caps Caps) *harness {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	return openHarness(t, path, caps)
}

func openHarness(t *testing.T, path string, caps Caps) *harness {
	t.Helper()
	logs := &logCapture{}
	var tick atomic.Int64
	now := func() time.Time { return time.UnixMilli(1_700_000_000_000 + tick.Add(1)).UTC() }
	st, err := OpenStore(context.Background(), path, now, slog.New(logs))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cs := &countingStore{Store: st}
	rec, err := NewRecorder(RecorderDeps{Store: cs, Now: now, Log: slog.New(logs),
		Tailnet: func() []netip.Prefix { return tailnet }, Caps: caps})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &harness{t: t, path: path, st: cs, rec: rec, logs: logs, db: db}
}

var bigCaps = Caps{Actions: 1000, Personal: 1000, TrimSize: 10}

func (h *harness) record(r Record) {
	h.t.Helper()
	if err := h.rec.Record(context.Background(), r); err != nil {
		h.t.Fatalf("Record(%s): %v", r.ID, err)
	}
}

func (h *harness) count(where string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRow("SELECT count(*) FROM audit_records WHERE "+where, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *harness) col(id, col string) string {
	h.t.Helper()
	var v string
	if err := h.db.QueryRow("SELECT "+col+" FROM audit_records WHERE id = ?", id).Scan(&v); err != nil {
		h.t.Fatalf("%s of %s: %v", col, id, err)
	}
	return v
}

func (h *harness) seqs(budget string) []int64 {
	h.t.Helper()
	rows, err := h.db.Query("SELECT seq FROM audit_records WHERE budget = ? ORDER BY seq", budget)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var s int64
		if err := rows.Scan(&s); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func classCount(rec *Recorder, c Class) uint64 {
	for _, cc := range rec.ClassCounts() {
		if cc.Class == c {
			return cc.Count
		}
	}
	return 0
}

func route(id string) Record {
	return Record{ID: id, Class: ClassRoute, Outcome: OutcomeStarted, Actor: "acct-a", Action: "POST /api/x", Ref: "cid", Capability: "nodes"}
}

func personal(id string) Record {
	return Record{ID: id, Class: ClassRoute, Outcome: OutcomeRefused, Action: "POST /api/x", Ref: "cid"}
}

// TC-322-01: the same id twice is one row, the second insert reports not
// inserted, and the class count rises once.
func TestRecorder_TC322_01_Idempotent(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(route("r1"))
	h.record(route("r1"))
	if n := h.count("id = 'r1'"); n != 1 {
		t.Errorf("%d rows, want 1", n)
	}
	inserted, _, err := h.st.Store.Insert(context.Background(), Row{ID: "r1", Class: "route", Outcome: "started", Budget: BudgetActions})
	if err != nil || inserted {
		t.Errorf("second Insert = %v, %v; want not inserted", inserted, err)
	}
	if c := classCount(h.rec, ClassRoute); c != 1 {
		t.Errorf("route count %d, want 1", c)
	}
}

// TC-322-02: an unknown class, an unknown outcome or an empty id is
// ErrInvalid, stores nothing, and logs one ERROR with ref, class, action,
// outcome and err and no address or name.
func TestRecorder_TC322_02_Validation(t *testing.T) {
	src := netip.MustParseAddr("192.168.1.50")
	for name, r := range map[string]Record{
		"class":   {ID: "x1", Class: "nope", Outcome: OutcomeStarted, Ref: "ref-1", Action: "a", Actor: "Alice", Source: src},
		"outcome": {ID: "x2", Class: ClassRoute, Outcome: "maybe", Ref: "ref-1", Action: "a", Actor: "Alice", Source: src},
		"id":      {Class: ClassRoute, Outcome: OutcomeStarted, Ref: "ref-1", Action: "a", Actor: "Alice", Source: src},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, bigCaps)
			err := h.rec.Record(context.Background(), r)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err %v, want ErrInvalid", err)
			}
			if n := h.count("1"); n != 0 {
				t.Errorf("%d rows stored", n)
			}
			errs := h.logs.at(slog.LevelError)
			if len(errs) != 1 {
				t.Fatalf("%d ERROR records, want 1", len(errs))
			}
			a := attrs(errs[0])
			for _, k := range []string{"ref", "class", "action", "outcome", "err"} {
				if _, ok := a[k]; !ok {
					t.Errorf("ERROR record lacks %s: %v", k, a)
				}
			}
			for _, v := range a {
				if strings.Contains(v, "192.168.1.50") || strings.Contains(v, "Alice") {
					t.Errorf("ERROR record carries an address or a name: %v", a)
				}
			}
		})
	}
}

// secretDetail is a detail that can carry a secret.Value.
type secretDetail struct {
	Code secret.Value `json:"code"`
}

func (secretDetail) auditDetail() {}

// TC-322-03: a detail holding a secret.Value or encoding to 1,025 bytes is
// refused and stores nothing; one of exactly 1,024 bytes is stored.
func TestRecorder_TC322_03_Detail(t *testing.T) {
	h := newHarness(t, bigCaps)
	ctx := context.Background()
	overhead := len(`{"reason":""}`)
	mk := func(n int) BreakGlassDetail { return BreakGlassDetail{Reason: strings.Repeat("r", n-overhead)} }
	rec := func(id string, d Detail) Record {
		return Record{ID: id, Class: ClassBreakGlass, Outcome: OutcomeClosed, Actor: ActorBreakGlass, Detail: d}
	}
	if err := h.rec.Record(ctx, rec("d1", secretDetail{Code: secret.New([]byte("x"))})); !errors.Is(err, ErrInvalid) {
		t.Errorf("secret: %v, want ErrInvalid", err)
	}
	if err := h.rec.Record(ctx, rec("d2", mk(1025))); !errors.Is(err, ErrInvalid) {
		t.Errorf("1025 bytes: %v, want ErrInvalid", err)
	}
	if n := h.count("1"); n != 0 {
		t.Errorf("%d rows after the refusals", n)
	}
	h.record(rec("d3", mk(1024)))
	if d := h.col("d3", "detail"); len(d) != 1024 {
		t.Errorf("stored detail is %d bytes, want 1024", len(d))
	}
}

// TC-322-04: no stored column exceeds its bound, and every cut value is
// valid UTF-8 (the runner's unknown-kind half is in package jobs).
func TestRecorder_TC322_04_BoundedFields(t *testing.T) {
	h := newHarness(t, bigCaps)
	long := strings.Repeat("é", 400) // two bytes a rune, so most bounds fall mid-rune
	h.record(Record{ID: strings.Repeat("i", 159) + long, Class: ClassJob, Outcome: OutcomeRefused, Action: long + "x",
		Actor: "a" + long, Subject: long, TargetKind: "k" + long, TargetID: long, Ref: "r" + long, Via: long})
	bounds := map[string]int{"id": 160, "action": 96, "actor": 64, "subject": 64, "target_kind": 32, "target_id": 96, "ref": 64, "via": 64}
	for col, max := range bounds {
		var n int
		var v string
		if err := h.db.QueryRow("SELECT length(CAST("+col+" AS BLOB)), "+col+" FROM audit_records").Scan(&n, &v); err != nil {
			t.Fatal(err)
		}
		if n > max || n == 0 {
			t.Errorf("%s is %d bytes, want 1 to %d", col, n, max)
		}
		if !utf8.ValidString(v) {
			t.Errorf("%s is not valid UTF-8 after the cut", col)
		}
	}
}

// TC-322-05: the source's class.
func TestRecorder_TC322_05_SourceClass(t *testing.T) {
	h := newHarness(t, bigCaps)
	for i, c := range []struct{ src, want string }{
		{"127.0.0.1", SourceControlPlane}, {"::1", SourceControlPlane}, {"100.64.1.2", SourcePrivate},
		{"::ffff:100.64.1.2", SourcePrivate}, {"fd7a:115c:a1e0::5", SourcePrivate}, {"192.168.1.5", SourceHome}, {"", ""},
	} {
		r := route(fmt.Sprintf("s%d", i))
		if c.src != "" {
			r.Source = netip.MustParseAddr(c.src)
		}
		h.record(r)
		if got := h.col(r.ID, "source_class"); got != c.want {
			t.Errorf("%q: class %q, want %q", c.src, got, c.want)
		}
	}
	if got := h.col("s3", "source"); got != "100.64.1.2" {
		t.Errorf("the 4-in-6 source is stored as %q, want it unmapped", got)
	}
}

// TC-322-06: the budget rule, under F-322-08.
func TestRecorder_TC322_06_Budget(t *testing.T) {
	h := newHarness(t, bigCaps)
	bg := func(id string, o Outcome) Record {
		return Record{ID: id, Class: ClassBreakGlass, Outcome: o, Actor: ActorBreakGlass}
	}
	cases := []struct {
		r    Record
		want string
	}{
		{personal("refusal"), BudgetPersonal},
		{Record{ID: "nocap", Class: ClassRoute, Outcome: OutcomeStarted}, BudgetPersonal},
		{Record{ID: "self", Class: ClassRoute, Outcome: OutcomeStarted, Capability: CapabilitySelf}, BudgetPersonal},
		{bg("wrong", OutcomeRefused), BudgetPersonal},
		{route("nonself"), BudgetActions},
		{Record{ID: "role", Class: ClassRoleEffective, Outcome: OutcomeSucceeded}, BudgetActions},
		{Record{ID: "restored", Class: ClassRestored, Outcome: OutcomeSucceeded}, BudgetActions},
		{bg("issue", OutcomeSucceeded), BudgetActions},
		{bg("redeem", OutcomeOpened), BudgetActions},
		{bg("close", OutcomeClosed), BudgetActions},
		{Record{ID: "trim-p", Class: ClassTrimmed, Outcome: OutcomeSucceeded, Detail: TrimDetail{Budget: BudgetPersonal}}, BudgetPersonal},
		{Record{ID: "trim-a", Class: ClassTrimmed, Outcome: OutcomeSucceeded, Detail: TrimDetail{Budget: BudgetActions}}, BudgetActions},
	}
	for _, c := range cases {
		h.record(c.r)
		if got := h.col(c.r.ID, "budget"); got != c.want {
			t.Errorf("%s: budget %q, want %q", c.r.ID, got, c.want)
		}
	}
	// And the trims themselves write into the budget they trimmed.
	small := newHarness(t, Caps{Actions: 2, Personal: 2, TrimSize: 1})
	for i := range 3 {
		small.record(personal(fmt.Sprintf("p%d", i)))
		small.record(route(fmt.Sprintf("a%d", i)))
	}
	if n := small.count("class = 'audit-trimmed' AND budget = 'personal'"); n != 1 {
		t.Errorf("%d personal trim records, want 1", n)
	}
	if n := small.count("class = 'audit-trimmed' AND budget = 'actions'"); n != 1 {
		t.Errorf("%d actions trim records, want 1", n)
	}
}

// TC-322-07: an outcome that follows an absent started stores nothing, errs
// nothing and counts nothing; one that follows a started takes its budget.
func TestRecorder_TC322_07_Follows(t *testing.T) {
	h := newHarness(t, bigCaps)
	out := Record{ID: "job:X:outcome", Class: ClassJob, Outcome: OutcomeSucceeded, Follows: "job:X:started", Capability: "control"}
	h.record(out)
	if n := h.count("1"); n != 0 {
		t.Errorf("%d rows with no started", n)
	}
	if c := classCount(h.rec, ClassJob); c != 0 {
		t.Errorf("job count %d, want 0", c)
	}
	for _, budget := range []string{BudgetPersonal, BudgetActions} {
		cap := CapabilitySelf
		if budget == BudgetActions {
			cap = "iam"
		}
		id := "J-" + budget
		h.record(Record{ID: JobStartedID(id), Class: ClassJob, Outcome: OutcomeStarted, Capability: cap})
		o := JobOutcome(id, true, "acct")
		o.Capability = "control" // ignored: the started's budget wins
		if budget == BudgetActions {
			o.Capability = ""
		}
		h.record(o)
		if got := h.col(o.ID, "budget"); got != budget {
			t.Errorf("outcome of a %s started is in %s", budget, got)
		}
	}
}

// trimLogs is the INFO trim records.
func trimLogs(c *logCapture) []map[string]string {
	var out []map[string]string
	for _, r := range c.at(slog.LevelInfo) {
		if r.Message == "audit: budget trimmed" {
			out = append(out, attrs(r))
		}
	}
	return out
}

// TC-322-08: the 11th record trims the budget's three oldest and writes one
// audit-trimmed into that same budget, with the removed range; the other
// budget is unchanged; each trim logs one INFO.
func TestRecorder_TC322_08_TrimIntoItsOwnBudget(t *testing.T) {
	for _, budget := range []string{BudgetPersonal, BudgetActions} {
		t.Run(budget, func(t *testing.T) {
			h := newHarness(t, Caps{Actions: 10, Personal: 10, TrimSize: 3})
			other := BudgetActions
			mk, mkOther := personal, route
			if budget == BudgetActions {
				other, mk, mkOther = BudgetPersonal, route, personal
			}
			for i := range 4 {
				h.record(mkOther(fmt.Sprintf("o%d", i)))
			}
			otherBefore := h.seqs(other)
			for i := range 10 {
				h.record(mk(fmt.Sprintf("b%d", i)))
			}
			from, to := h.col("b0", "at"), h.col("b2", "at")
			h.record(mk("b10"))
			got := h.seqs(budget)
			if len(got) != 9 {
				t.Fatalf("%s holds %d rows, want 9", budget, len(got))
			}
			for _, id := range []string{"b0", "b1", "b2"} {
				if n := h.count("id = ?", id); n != 0 {
					t.Errorf("%s survived the trim", id)
				}
			}
			var detail string
			if err := h.db.QueryRow("SELECT detail FROM audit_records WHERE class = 'audit-trimmed' AND budget = ?", budget).Scan(&detail); err != nil {
				t.Fatalf("trim record: %v", err)
			}
			var td TrimDetail
			if err := json.Unmarshal([]byte(detail), &td); err != nil {
				t.Fatal(err)
			}
			if td.Budget != budget || td.Removed != 3 || fmt.Sprint(td.From) != from || fmt.Sprint(td.To) != to {
				t.Errorf("trim detail %+v", td)
			}
			if after := h.seqs(other); !slices.Equal(after, otherBefore) {
				t.Errorf("%s changed: %v, was %v", other, after, otherBefore)
			}
			logs := trimLogs(h.logs)
			if len(logs) != 1 || logs[0]["budget"] != budget || logs[0]["removed"] != "3" || logs[0]["oldest_kept"] == "" {
				t.Errorf("trim logs %v", logs)
			}
		})
	}
}

// TC-322-09: a personal trim leaves actions as it was, and an actions trim
// runs once and writes its record into actions.
func TestRecorder_TC322_09_NoCascade(t *testing.T) {
	h := newHarness(t, Caps{Actions: 10, Personal: 10, TrimSize: 3})
	for i := range 10 {
		h.record(route(fmt.Sprintf("a%d", i)))
	}
	before := h.seqs(BudgetActions)
	for i := range 11 {
		h.record(personal(fmt.Sprintf("p%d", i)))
	}
	if after := h.seqs(BudgetActions); !slices.Equal(after, before) {
		t.Errorf("actions changed by a personal trim: %v, was %v", after, before)
	}
	h.record(route("a10"))
	if n := len(h.seqs(BudgetActions)); n != 9 {
		t.Errorf("actions holds %d, want 9 (10 + 1 - 3 + 1)", n)
	}
	if n := h.count("class = 'audit-trimmed' AND budget = 'actions'"); n != 1 {
		t.Errorf("%d actions trim records, want 1", n)
	}
	if n := h.count("class = 'audit-trimmed' AND budget = 'personal'"); n != 1 {
		t.Errorf("%d personal trim records, want 1", n)
	}
}

// TC-322-10: five times the personal cap of refusals leaves the 50 actions
// rows exactly, and every trim record is personal.
func TestRecorder_TC322_10_FloodIsolation(t *testing.T) {
	h := newHarness(t, Caps{Actions: 100, Personal: 10, TrimSize: 3})
	for i := range 50 {
		h.record(route(fmt.Sprintf("a%d", i)))
	}
	before := h.seqs(BudgetActions)
	for i := range 50 {
		h.record(personal(fmt.Sprintf("p%d", i)))
	}
	if after := h.seqs(BudgetActions); !slices.Equal(after, before) || len(after) != 50 {
		t.Errorf("actions %d rows, changed %v", len(after), !slices.Equal(after, before))
	}
	if n := h.count("class = 'audit-trimmed' AND budget != 'personal'"); n != 0 {
		t.Errorf("%d trim records outside personal", n)
	}
	if n := h.count("class = 'audit-trimmed'"); n == 0 {
		t.Error("the flood trimmed nothing")
	}
}

// TC-322-11: the counts load once, a failed load is ErrUnavailable and the
// next write loads again, and concurrent writers trim exactly once per
// crossing.
func TestRecorder_TC322_11_CountCache(t *testing.T) {
	h := newHarness(t, bigCaps)
	ctx := context.Background()
	if _, _, err := h.st.Store.Insert(ctx, Row{ID: "pre", Class: "route", Outcome: "started", Budget: BudgetActions}); err != nil {
		t.Fatal(err)
	}
	h.st.failCounts.Store(true)
	if err := h.rec.Record(ctx, route("r1")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err %v, want ErrUnavailable", err)
	}
	h.st.failCounts.Store(false)
	h.record(route("r2"))
	h.record(route("r3"))
	if n := h.st.counts.Load(); n != 2 {
		t.Errorf("Counts called %d times, want 2 (the failed load and one more)", n)
	}

	c := newHarness(t, Caps{Actions: 10, Personal: 10, TrimSize: 3})
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := c.rec.Record(ctx, personal(fmt.Sprintf("c%d", i))); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	// 11 crosses at the 11th (to 9), then every second write after it.
	if got := classCount(c.rec, ClassTrimmed); got != 5 {
		t.Errorf("%d trims, want 5", got)
	}
	if n := len(c.seqs(BudgetPersonal)); n != 10 {
		t.Errorf("personal holds %d, want 10", n)
	}
}

// TC-322-12: an insert that fails is ErrUnavailable and one ERROR with ref,
// class, action, outcome and err, and no address or name.
func TestRecorder_TC322_12_StoreDown(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(route("warm"))
	h.st.failInsert.Store(true)
	r := route("down")
	r.Source, r.Actor = netip.MustParseAddr("192.168.7.7"), "Bob Name"
	if err := h.rec.Record(context.Background(), r); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err %v, want ErrUnavailable", err)
	}
	errs := h.logs.at(slog.LevelError)
	if len(errs) != 1 {
		t.Fatalf("%d ERROR records", len(errs))
	}
	a := attrs(errs[0])
	if a["ref"] != "cid" || a["class"] != "route" || a["action"] != "POST /api/x" || a["outcome"] != "started" || a["err"] == "" {
		t.Errorf("ERROR attrs %v", a)
	}
	for _, v := range a {
		if strings.Contains(v, "192.168.7.7") || strings.Contains(v, "Bob") {
			t.Errorf("ERROR carries an address or a name: %v", a)
		}
	}
}

// F-322-17: the values a requester can shape reach the ERROR records on one
// line: OneLine removes every line break and keeps the rest.
func TestOneLine(t *testing.T) {
	if got := OneLine("POST /api/x\r\nlevel=INFO msg=forged\n"); got != "POST /api/xlevel=INFO msg=forged" {
		t.Errorf("OneLine = %q", got)
	}
}

func caps(sub string, roles ...string) authz.Set {
	return authz.For(authz.Subject{Sub: sub, Roles: roles})
}

func ids(p Page) []string {
	out := []string{}
	for _, e := range p.Records {
		out = append(out, e.ID)
	}
	slices.Sort(out)
	return out
}

// TC-322-13: List narrows and fails closed.
func TestRecorder_TC322_13_ListNarrowing(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(Record{ID: "byA", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "A"})
	h.record(Record{ID: "aboutA", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "B", Subject: "A"})
	h.record(Record{ID: "byB", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "B"})
	h.record(Record{ID: "none", Class: ClassRoute, Outcome: OutcomeRefused})
	ctx := context.Background()
	q := Query{Limit: 50}
	for name, c := range map[string]struct {
		rd   Reader
		want []string
	}{
		"iam":            {Reader{Caps: caps("X", "admin"), Account: "X"}, []string{"aboutA", "byA", "byB", "none"}},
		"iam own as A":   {Reader{Caps: caps("A", "admin"), Account: "A", Own: true}, []string{"aboutA", "byA"}},
		"self as A":      {Reader{Caps: caps("A"), Account: "A"}, []string{"aboutA", "byA"}},
		"self no acct":   {Reader{Caps: caps("A")}, []string{}},
		"no capability":  {Reader{Account: "A"}, []string{}},
		"zero reader":    {Reader{}, []string{}},
		"own no account": {Reader{Own: true}, []string{}},
	} {
		p, err := h.rec.List(ctx, c.rd, q)
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(p); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// F-322-23: List returns a record's detail as it was stored, and no detail
// for a record without one.
func TestRecorder_ListReadsTheDetail(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(Record{ID: "rs", Class: ClassRestored, Outcome: OutcomeSucceeded, Actor: ActorSystem,
		Detail: RestoredDetail{Generation: "gen-7", GenerationCreatedAt: 5, RestoreID: "rs-1"}})
	h.record(route("plain"))
	p, err := h.rec.List(context.Background(), Reader{Caps: caps("X", "admin"), Account: "X"}, Query{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range p.Records {
		got[e.ID] = string(e.Detail)
	}
	if want := `{"generation":"gen-7","generationCreatedAt":5,"restoreId":"rs-1"}`; got["rs"] != want {
		t.Errorf("rs detail %q, want %q", got["rs"], want)
	}
	if d, ok := got["plain"]; !ok || d != "" {
		t.Errorf("plain detail %q (present %v), want none", d, ok)
	}
}

// TC-322-14: pages are newest first, with no overlap and no gap.
func TestRecorder_TC322_14_Paging(t *testing.T) {
	h := newHarness(t, bigCaps)
	for i := range 120 {
		h.record(route(fmt.Sprintf("r%03d", i)))
	}
	rd := Reader{Caps: caps("X", "admin"), Account: "X"}
	var all []int64
	before := int64(0)
	for range 3 {
		p, err := h.rec.List(context.Background(), rd, Query{Before: before, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Records {
			all = append(all, e.Seq)
		}
		if p.Next == 0 {
			break
		}
		before = p.Next
	}
	if len(all) != 120 {
		t.Fatalf("%d records over the pages, want 120", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i] != all[i-1]-1 {
			t.Fatalf("seq %d follows %d: a gap or overlap", all[i], all[i-1])
		}
	}
}

// TC-322-15: in a narrowed read a record by another actor carries no source;
// the reader's own does, and an iam read without Own shows every source.
func TestRecorder_TC322_15_SourcePrivacy(t *testing.T) {
	h := newHarness(t, bigCaps)
	admin := netip.MustParseAddr("192.168.1.10")
	mine := netip.MustParseAddr("192.168.1.20")
	h.record(Record{ID: "admin-on-A", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "ADM", Subject: "A", Source: admin, Capability: "iam"})
	h.record(Record{ID: "bg-on-A", Class: ClassBreakGlass, Outcome: OutcomeSucceeded, Actor: ActorBreakGlass, Subject: "A", Source: admin})
	h.record(Record{ID: "A-own", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "A", Source: mine, Capability: CapabilitySelf})
	for name, rd := range map[string]Reader{
		"self":    {Caps: caps("A"), Account: "A"},
		"iam own": {Caps: caps("A", "admin"), Account: "A", Own: true},
	} {
		p, err := h.rec.List(context.Background(), rd, Query{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Records {
			own := e.ID == "A-own"
			if own && (e.Source != mine.String() || e.SourceClass != SourceHome) {
				t.Errorf("%s: own record lost its source: %+v", name, e)
			}
			if !own && (e.Source != "" || e.SourceClass != "") {
				t.Errorf("%s: %s shows another actor's source: %+v", name, e.ID, e)
			}
		}
		if len(p.Records) != 3 {
			t.Errorf("%s: %d records, want 3", name, len(p.Records))
		}
	}
	p, err := h.rec.List(context.Background(), Reader{Caps: caps("ADM", "admin"), Account: "ADM"}, Query{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range p.Records {
		if e.Source == "" {
			t.Errorf("iam read hides %s's source", e.ID)
		}
	}
}

// TC-322-16: one count per fixed class, zero on a fresh Recorder; two
// inserts and a duplicate total two.
func TestRecorder_TC322_16_ClassCounts(t *testing.T) {
	h := newHarness(t, bigCaps)
	got := h.rec.ClassCounts()
	want := []Class{"job", "role-effective", "route", "break-glass", "audit-trimmed", "restored", "firewall-intent",
		"signin", "signin-failed", "signout", "account-created", "credential-added", "credential-removed",
		"password-changed", "credential-failed", "account-locked", "session-ended", "identity-change",
		// geekdojo/geekdojo-brain#1289 appends the role-definition class.
		"role-definition"}
	if len(got) != len(want) {
		t.Fatalf("%d classes, want %d", len(got), len(want))
	}
	for i, c := range got {
		if c.Class != want[i] || c.Count != 0 {
			t.Errorf("class %d = %+v", i, c)
		}
	}
	h.record(route("one"))
	h.record(Record{ID: "two", Class: ClassJob, Outcome: OutcomeStarted})
	h.record(route("one"))
	var total uint64
	for _, c := range h.rec.ClassCounts() {
		total += c.Count
	}
	if total != 2 {
		t.Errorf("total %d, want 2", total)
	}
}

// TC-322-17: the constructors refuse a nil collaborator, and OpenStore adds
// the table and its indexes to a database without them, twice, leaving other
// tables' rows alone.
func TestRecorder_TC322_17_ConstructorsAndUpgrade(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	now := time.Now
	tn := func() []netip.Prefix { return nil }
	st := &Store{}
	for name, d := range map[string]RecorderDeps{
		"store":   {Now: now, Log: logger, Tailnet: tn, Caps: DefaultCaps},
		"clock":   {Store: st, Log: logger, Tailnet: tn, Caps: DefaultCaps},
		"logger":  {Store: st, Now: now, Tailnet: tn, Caps: DefaultCaps},
		"tailnet": {Store: st, Now: now, Log: logger, Caps: DefaultCaps},
		"caps":    {Store: st, Now: now, Log: logger, Tailnet: tn},
	} {
		if r, err := NewRecorder(d); err == nil || r != nil {
			t.Errorf("NewRecorder without %s = %v, %v", name, r, err)
		}
	}
	path := filepath.Join(t.TempDir(), "rasputin.db")
	if _, err := OpenStore(context.Background(), path, nil, logger); err == nil {
		t.Error("OpenStore with no clock")
	}
	if _, err := OpenStore(context.Background(), path, now, nil); err == nil {
		t.Error("OpenStore with no logger")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE jobs (id TEXT PRIMARY KEY); INSERT INTO jobs VALUES ('j1'), ('j2')`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s, err := OpenStore(context.Background(), path, now, logger)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name IN
        ('audit_records', 'idx_audit_records_budget', 'idx_audit_records_actor', 'idx_audit_records_subject')`).Scan(&n); err != nil || n != 4 {
		t.Errorf("schema objects %d, %v; want 4", n, err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM jobs`).Scan(&n); err != nil || n != 2 {
		t.Errorf("jobs rows %d, %v; want 2", n, err)
	}
}

// FromJobEvent knows role_effective only, and JobOutcome follows the one
// started id (F-322-15).
func TestFromJobEventAndJobOutcome(t *testing.T) {
	r, err := FromJobEvent("J1", 7, EventRoleEffective, "acct", json.RawMessage(`{"account":"B","before":["viewer"],"after":["admin"],"cause":"group","groupId":"g1"}`))
	if err != nil || r.ID != "job:J1:event:7" || r.Subject != "B" || r.Ref != "J1" || r.Class != ClassRoleEffective {
		t.Errorf("FromJobEvent = %+v, %v", r, err)
	}
	if _, err := FromJobEvent("J1", 7, "accounts.other", "acct", nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown type: %v", err)
	}
	if _, err := FromJobEvent("J1", 7, EventRoleEffective, "acct", json.RawMessage(`nope`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad data: %v", err)
	}
	if o := JobOutcome("J1", false, "acct"); o.Follows != JobStartedID("J1") || o.Outcome != OutcomeFailed {
		t.Errorf("JobOutcome = %+v", o)
	}
}
