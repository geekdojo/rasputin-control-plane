package history

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The fixture's personal values: none may reach a record's detail or a log.
const (
	needleUser  = "maya-needle"
	needleEmail = "maya-needle@example.test"
	needleID    = "11111111-needle-id"
	needleAddr  = "192.0.2.77"
)

// clock is a settable test clock.
type clock struct{ ms atomic.Int64 }

func (c *clock) now() time.Time { return time.UnixMilli(c.ms.Load()) }
func (c *clock) set(ms int64)   { c.ms.Store(ms) }

// fakeRecorder takes every record, returning err.
type fakeRecorder struct {
	mu   sync.Mutex
	recs []audit.Record
	err  error
}

func (f *fakeRecorder) Record(_ context.Context, r audit.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs = append(f.recs, r)
	return f.err
}

// real is a Recorder over a temporary rasputin.db, and a handle to read it.
type real struct {
	t    *testing.T
	rec  *audit.Recorder
	st   *audit.Store
	db   *sql.DB
	logs *logkittest.Recorder
}

func newReal(t *testing.T) *real {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	log, logs := logkittest.New()
	now := func() time.Time { return time.UnixMilli(1_900_000_000_000) }
	st, err := audit.OpenStore(context.Background(), path, now, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: st, Now: now, Log: log,
		Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &real{t: t, rec: rec, st: st, db: db, logs: logs}
}

// row is one stored record's columns.
type row struct {
	class, outcome, actor, subject, ref, budget, via, source, detail, targetID string
	at                                                                         int64
}

func (r *real) row(id string) row {
	r.t.Helper()
	var x row
	err := r.db.QueryRow(`SELECT class, outcome, actor, subject, ref, budget, via, source, detail, target_id, at
        FROM audit_records WHERE id = ?`, id).
		Scan(&x.class, &x.outcome, &x.actor, &x.subject, &x.ref, &x.budget, &x.via, &x.source, &x.detail, &x.targetID, &x.at)
	if err != nil {
		r.t.Fatalf("row %s: %v", id, err)
	}
	return x
}

func newSink(t *testing.T, rec Recorder, w WriteMatcher) *Sink {
	t.Helper()
	s, err := NewSink(SinkDeps{Recorder: rec, Writes: w})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func userEv(id, typ, credType string) events.UserEvent {
	return events.UserEvent{ID: id, Time: time.UnixMilli(1_800_000_000_000), Type: typ, UserID: needleID,
		ClientID: "rasputin-console", IP: netip.MustParseAddr(needleAddr), CredentialType: credType}
}

// TC-323-01: each mapped type records its class and outcome.
func TestSink_TC323_01_MappingTable(t *testing.T) {
	cases := []struct {
		typ, cred string
		class     audit.Class
		out       audit.Outcome
	}{
		{"LOGIN", "", audit.ClassSignIn, audit.OutcomeSucceeded},
		{"LOGIN_ERROR", "", audit.ClassSignInFailed, audit.OutcomeFailed},
		{"LOGOUT", "", audit.ClassSignOut, audit.OutcomeSucceeded},
		{"REGISTER", "", audit.ClassAccountCreated, audit.OutcomeSucceeded},
		{"UPDATE_CREDENTIAL", "password", audit.ClassPasswordChanged, audit.OutcomeSucceeded},
		{"UPDATE_CREDENTIAL", "otp", audit.ClassMethodAdded, audit.OutcomeSucceeded},
		{"UPDATE_CREDENTIAL", "webauthn", audit.ClassMethodAdded, audit.OutcomeSucceeded},
		{"UPDATE_CREDENTIAL", "webauthn-passwordless", audit.ClassMethodAdded, audit.OutcomeSucceeded},
		{"UPDATE_CREDENTIAL", "recovery-authn-codes", audit.ClassMethodAdded, audit.OutcomeSucceeded},
		{"REMOVE_CREDENTIAL", "otp", audit.ClassMethodRemoved, audit.OutcomeSucceeded},
		{"REMOVE_TOTP", "", audit.ClassMethodRemoved, audit.OutcomeSucceeded},
		{"USER_DISABLED_BY_TEMPORARY_LOCKOUT", "", audit.ClassAccountLocked, audit.OutcomeSucceeded},
		{"USER_DISABLED_BY_PERMANENT_LOCKOUT", "", audit.ClassAccountLocked, audit.OutcomeSucceeded},
		{"USER_SESSION_DELETED", "", audit.ClassSessionEnded, audit.OutcomeSucceeded},
		{"UPDATE_CREDENTIAL_ERROR", "password", audit.ClassMethodFailed, audit.OutcomeFailed},
	}
	r := newReal(t)
	s := newSink(t, r.rec, NewWrites(time.Now, 8))
	for i, c := range cases {
		id := fmt.Sprintf("e%02d", i)
		if err := s.RecordUser(context.Background(), userEv(id, c.typ, c.cred)); err != nil {
			t.Fatalf("%s: %v", c.typ, err)
		}
		got := r.row("kc:user:" + id)
		if got.class != string(c.class) || got.outcome != string(c.out) {
			t.Errorf("%s/%s = %s/%s, want %s/%s", c.typ, c.cred, got.class, got.outcome, c.class, c.out)
		}
	}
}

// TC-323-02: UPDATE_CREDENTIAL_ERROR is credential-failed for any type.
func TestSink_TC323_02_CredentialFailed(t *testing.T) {
	f := &fakeRecorder{}
	s := newSink(t, f, NewWrites(time.Now, 8))
	for _, ct := range []string{"password", "webauthn"} {
		if err := s.RecordUser(context.Background(), userEv(ct, "UPDATE_CREDENTIAL_ERROR", ct)); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range f.recs {
		if r.Class != audit.ClassMethodFailed || r.Outcome != audit.OutcomeFailed {
			t.Errorf("%s = %s/%s, want credential-failed/failed", r.ID, r.Class, r.Outcome)
		}
	}
	if len(f.recs) != 2 {
		t.Errorf("%d records, want 2", len(f.recs))
	}
}

// TC-323-03: the deprecated copies and an unknown type write nothing and
// return nil. The sink has no logger, so nothing can be logged.
func TestSink_TC323_03_SkippedTypes(t *testing.T) {
	f := &fakeRecorder{}
	s := newSink(t, f, NewWrites(time.Now, 8))
	for _, typ := range []string{"UPDATE_PASSWORD", "UPDATE_TOTP", "RESET_PASSWORD", "SOMETHING_NEW"} {
		if err := s.RecordUser(context.Background(), userEv(typ, typ, "password")); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	if len(f.recs) != 0 {
		t.Errorf("%d records written, want 0", len(f.recs))
	}
}

// TC-323-04: every stored type is mapped or listed as skipped.
func TestSink_TC323_04_AuditSetComplete(t *testing.T) {
	skipped := map[string]bool{}
	for _, s := range Skipped {
		skipped[s] = true
	}
	for _, typ := range converge.AuditEventTypes {
		if Mapped(typ) == skipped[typ] {
			t.Errorf("stored type %s is mapped %v and skipped %v: exactly one must hold", typ, Mapped(typ), skipped[typ])
		}
	}
}

// TC-323-05: a user record's fields, with at the event's own time and a
// detail of codes only.
func TestSink_TC323_05_UserFields(t *testing.T) {
	r := newReal(t)
	s := newSink(t, r.rec, NewWrites(time.Now, 8))
	e := userEv("E", "LOGIN", "")
	e.Error = ""
	if err := s.RecordUser(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	got := r.row("kc:user:E")
	if got.at != 1_800_000_000_000 || got.actor != needleID || got.subject != needleID ||
		got.via != "rasputin-console" || got.source != needleAddr {
		t.Errorf("row %+v", got)
	}
	e = userEv("F", "UPDATE_CREDENTIAL", "webauthn-passwordless")
	e.Error = "some_error"
	if err := s.RecordUser(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	got = r.row("kc:user:F")
	if got.detail != `{"credentialType":"passkey","error":"some_error"}` {
		t.Errorf("detail %s", got.detail)
	}
	for _, n := range []string{needleUser, needleEmail} {
		if strings.Contains(got.detail, n) {
			t.Errorf("detail holds %q", n)
		}
	}
}

// TC-323-06: a failed sign-in naming no account has no actor or subject and
// goes to personal.
func TestSink_TC323_06_NoAccount(t *testing.T) {
	r := newReal(t)
	s := newSink(t, r.rec, NewWrites(time.Now, 8))
	e := userEv("N", "LOGIN_ERROR", "")
	e.UserID, e.Error = "", "user_not_found"
	if err := s.RecordUser(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	got := r.row("kc:user:N")
	if got.actor != "" || got.subject != "" || got.budget != audit.BudgetPersonal {
		t.Errorf("row %+v", got)
	}
}

func adminEv(id, path string, ms int64) events.AdminEvent {
	return events.AdminEvent{ID: id, Time: time.UnixMilli(ms), OperationType: "UPDATE", ResourceType: "REALM_ROLE_MAPPING", ResourcePath: path}
}

// adminRig is a real Recorder and a ring on a test clock.
type adminRig struct {
	*real
	clk *clock
	w   *Writes
	s   *Sink
}

func newAdminRig(t *testing.T) *adminRig {
	r := newReal(t)
	clk := &clock{}
	clk.set(1_000)
	w := NewWrites(clk.now, 16)
	return &adminRig{real: r, clk: clk, w: w, s: newSink(t, r.rec, w)}
}

func (a *adminRig) started(id, ref, actor, capability string, class audit.Class) {
	a.t.Helper()
	if err := a.rec.Record(context.Background(), audit.Record{ID: id, Class: class, Outcome: audit.OutcomeStarted,
		Actor: actor, Ref: ref, Capability: capability}); err != nil {
		a.t.Fatal(err)
	}
}

func (a *adminRig) admin(e events.AdminEvent) row {
	a.t.Helper()
	if err := a.s.RecordAdmin(context.Background(), e); err != nil {
		a.t.Fatal(err)
	}
	return a.row("kc:admin:" + e.ID)
}

// TC-323-07: an admin event matched to a person's Job joins it.
func TestSink_TC323_07_PersonsJob(t *testing.T) {
	a := newAdminRig(t)
	a.started(audit.JobStartedID("J"), "J", "P", "iam", audit.ClassJob)
	a.started(audit.JobStartedID("S"), "S", "P", audit.CapabilitySelf, audit.ClassJob)
	ctx := jobs.ContextWithJobID(context.Background(), "J")
	end := a.w.Begin(ctx, "/admin/realms/rasputin/users/X/role-mappings/realm")
	end(true)
	got := a.admin(adminEv("1", "users/X/role-mappings/realm", 1_000))
	if got.class != "identity-change" || got.ref != "J" || got.actor != "P" || got.budget != audit.BudgetActions ||
		got.subject != "X" || got.targetID != "X" {
		t.Errorf("person's Job row %+v", got)
	}
	var action string
	_ = a.db.QueryRow(`SELECT action FROM audit_records WHERE id = 'kc:admin:1'`).Scan(&action)
	if action != "REALM_ROLE_MAPPING.UPDATE" {
		t.Errorf("action %q", action)
	}
	a.clk.set(2_000)
	end = a.w.Begin(jobs.ContextWithJobID(context.Background(), "S"), "/admin/realms/rasputin/users/X/role-mappings/realm")
	end(true)
	if got := a.admin(adminEv("2", "users/X/role-mappings/realm", 2_000)); got.ref != "S" || got.actor != "P" || got.budget != audit.BudgetPersonal {
		t.Errorf("self Job row %+v", got)
	}
}

// TC-323-08: a system Job's write is system, in actions.
func TestSink_TC323_08_SystemJob(t *testing.T) {
	a := newAdminRig(t)
	a.w.Begin(jobs.ContextWithJobID(context.Background(), "J"), "/admin/realms/rasputin/users/X")(true)
	if got := a.admin(adminEv("1", "users/X", 1_000)); got.actor != audit.ActorSystem || got.ref != "J" || got.budget != audit.BudgetActions {
		t.Errorf("row %+v", got)
	}
}

// TC-323-09: a recorded route's write joins its started record.
func TestSink_TC323_09_Route(t *testing.T) {
	a := newAdminRig(t)
	a.started("req:R:started", "R", "P", audit.CapabilitySelf, audit.ClassRoute)
	ctx := audit.WithRequest(context.Background(), audit.Request{Ref: "R"})
	a.w.Begin(ctx, "/admin/realms/rasputin/users/P")(true)
	if got := a.admin(adminEv("1", "users/P", 1_000)); got.ref != "R" || got.actor != "P" || got.budget != audit.BudgetPersonal {
		t.Errorf("row %+v", got)
	}
}

// TC-323-10: a route ref with no started record is system, personal.
func TestSink_TC323_10_RouteWithoutStarted(t *testing.T) {
	a := newAdminRig(t)
	ctx := audit.WithRequest(context.Background(), audit.Request{Ref: "R"})
	a.w.Begin(ctx, "/admin/realms/rasputin/users/P")(true)
	if got := a.admin(adminEv("1", "users/P", 1_000)); got.ref != "R" || got.actor != audit.ActorSystem || got.budget != audit.BudgetPersonal {
		t.Errorf("row %+v", got)
	}
}

// TC-323-11: the api's own write outside any Job or route is system,
// personal.
func TestSink_TC323_11_APIWrite(t *testing.T) {
	a := newAdminRig(t)
	a.w.Begin(context.Background(), "/admin/realms/rasputin/users/P")(true)
	if got := a.admin(adminEv("1", "users/P", 1_000)); got.ref != "" || got.actor != audit.ActorSystem || got.budget != audit.BudgetPersonal {
		t.Errorf("row %+v", got)
	}
}

// TC-323-12: an admin event no api write made is unattributed, in actions.
func TestSink_TC323_12_Unattributed(t *testing.T) {
	a := newAdminRig(t)
	if got := a.admin(adminEv("1", "users/X", 1_000)); got.actor != "" || got.ref != "" || got.budget != audit.BudgetActions || got.subject != "X" {
		t.Errorf("users/X row %+v", got)
	}
	if got := a.admin(adminEv("2", "clients/Y", 1_000)); got.actor != "" || got.ref != "" || got.budget != audit.BudgetActions || got.subject != "" {
		t.Errorf("clients/Y row %+v", got)
	}
}

// TC-323-13: ErrInvalid is dropped, ErrUnavailable wrapped, and NewSink
// refuses a nil collaborator.
func TestSink_TC323_13_ErrorsAndConstruction(t *testing.T) {
	for name, err := range map[string]error{"invalid": audit.ErrInvalid, "unavailable": audit.ErrUnavailable} {
		f := &fakeRecorder{err: fmt.Errorf("x: %w", err)}
		s := newSink(t, f, NewWrites(time.Now, 8))
		u := s.RecordUser(context.Background(), userEv("1", "LOGIN", ""))
		ad := s.RecordAdmin(context.Background(), adminEv("1", "users/X", 1))
		for _, got := range []error{u, ad} {
			switch name {
			case "invalid":
				if got != nil {
					t.Errorf("ErrInvalid returned %v, want nil", got)
				}
			default:
				if !errors.Is(got, audit.ErrUnavailable) {
					t.Errorf("ErrUnavailable returned %v", got)
				}
			}
		}
	}
	if s, err := NewSink(SinkDeps{Writes: NewWrites(time.Now, 1)}); err == nil || s != nil {
		t.Error("NewSink with no recorder")
	}
	if s, err := NewSink(SinkDeps{Recorder: &fakeRecorder{}}); err == nil || s != nil {
		t.Error("NewSink with no writes")
	}
}

// TC-323-14: the window holds B and E, not B-1 or E+1, also when B = E.
func TestWrites_TC323_14_Window(t *testing.T) {
	for _, c := range []struct{ b, e int64 }{{1_000, 1_500}, {2_000, 2_000}} {
		clk := &clock{}
		w := NewWrites(clk.now, 4)
		clk.set(c.b)
		end := w.Begin(context.Background(), "/admin/realms/rasputin/users/X")
		clk.set(c.e)
		end(true)
		for at, want := range map[int64]bool{c.b: true, c.e: true, c.b - 1: false, c.e + 1: false} {
			if _, ok := w.Match("users/X", time.UnixMilli(at)); ok != want {
				t.Errorf("window [%d,%d] at %d: %v, want %v", c.b, c.e, at, ok, want)
			}
		}
	}
}

// TC-323-15: the path rule, the realm root and the partial import.
func TestWrites_TC323_15_PathRule(t *testing.T) {
	clk := &clock{}
	clk.set(1_000)
	ctx := context.Background()
	matches := func(w *Writes, path string, at int64) bool {
		_, ok := w.Match(path, time.UnixMilli(at))
		return ok
	}
	post := NewWrites(clk.now, 4)
	post.Begin(ctx, "/admin/realms/rasputin/users?x=1")(true)
	if !matches(post, "users/NEW", 1_000) || matches(post, "usersX", 1_000) || matches(post, "users-foo", 1_000) {
		t.Error("POST users: want users/<new id> only")
	}
	exact := NewWrites(clk.now, 4)
	exact.Begin(ctx, "/admin/realms/rasputin/users/X/groups/G")(true)
	if !matches(exact, "users/X/groups/G", 1_000) || matches(exact, "users/X", 1_000) {
		t.Error("users/X/groups/G: want it exactly")
	}
	root := NewWrites(clk.now, 4)
	end := root.Begin(ctx, "/admin/realms/rasputin")
	if !matches(root, "", 1_000) || matches(root, "users/X", 1_000) {
		t.Error("open realm-root write: want the empty path only")
	}
	end(true)
	if !matches(root, "", 1_000) || matches(root, "users/X", 1_000) {
		t.Error("realm-root write: want the empty path only")
	}
	imp := NewWrites(clk.now, 4)
	clk.set(5_000)
	e := imp.Begin(ctx, "/admin/realms/rasputin/partialImport")
	clk.set(5_100)
	e(true)
	if !matches(imp, "users/A", 5_000) || !matches(imp, "users/B", 5_100) || matches(imp, "users/C", 5_101) || matches(imp, "users/D", 4_999) {
		t.Error("partialImport: want every event in its window and none outside it")
	}
}

// TC-323-16: of two open writes that match, the later begin wins.
func TestWrites_TC323_16_Overlap(t *testing.T) {
	clk := &clock{}
	w := NewWrites(clk.now, 4)
	clk.set(1_000)
	w.Begin(jobs.ContextWithJobID(context.Background(), "early"), "/admin/realms/rasputin/users")
	clk.set(1_001)
	w.Begin(jobs.ContextWithJobID(context.Background(), "late"), "/admin/realms/rasputin/users/X")
	if got, ok := w.Match("users/X", time.UnixMilli(1_002)); !ok || got.Ref != "late" {
		t.Errorf("Match = %+v %v, want late", got, ok)
	}
}

// TC-323-17: an event stamped while its write is in flight is attributed to
// it; one stamped before the begin is not.
func TestWrites_TC323_17_InFlight(t *testing.T) {
	a := newAdminRig(t)
	a.started(audit.JobStartedID("J"), "J", "P", "iam", audit.ClassJob)
	a.clk.set(2_000)
	_ = a.w.Begin(jobs.ContextWithJobID(context.Background(), "J"), "/admin/realms/rasputin/users/X")
	if got, ok := a.w.Match("users/X", time.UnixMilli(2_500)); !ok || got.Ref != "J" {
		t.Errorf("Match in flight = %+v %v", got, ok)
	}
	if _, ok := a.w.Match("users/X", time.UnixMilli(1_999)); ok {
		t.Error("an event stamped before the begin matched")
	}
	if got := a.admin(adminEv("1", "users/X", 2_500)); got.ref != "J" || got.actor != "P" {
		t.Errorf("in-flight row %+v", got)
	}
}

// TC-323-18: the oldest of 1,025 writes is pushed out, and a failed write
// matches nothing after its end.
func TestWrites_TC323_18_RingAndFailedWrites(t *testing.T) {
	clk := &clock{}
	w := NewWrites(clk.now, DefaultSize)
	for i := range DefaultSize + 1 {
		clk.set(int64(1_000 + i))
		w.Begin(context.Background(), fmt.Sprintf("/admin/realms/rasputin/users/U%d", i))(true)
	}
	if _, ok := w.Match("users/U0", time.UnixMilli(1_000)); ok {
		t.Error("the oldest write still matches")
	}
	if _, ok := w.Match(fmt.Sprintf("users/U%d", DefaultSize), time.UnixMilli(int64(1_000+DefaultSize))); !ok {
		t.Error("the newest write does not match")
	}
	clk.set(9_000)
	end := w.Begin(context.Background(), "/admin/realms/rasputin/users/F")
	end(false)
	if _, ok := w.Match("users/F", time.UnixMilli(9_000)); ok {
		t.Error("a failed write matches")
	}
}

// TC-323-19: Begin reads the job id first, then the request ref, else the
// api's own.
func TestWrites_TC323_19_Kinds(t *testing.T) {
	clk := &clock{}
	clk.set(1_000)
	both := audit.WithRequest(jobs.ContextWithJobID(context.Background(), "J"), audit.Request{Ref: "R"})
	for _, c := range []struct {
		ctx  context.Context
		kind Kind
		ref  string
	}{
		{both, KindJob, "J"},
		{audit.WithRequest(context.Background(), audit.Request{Ref: "R"}), KindRoute, "R"},
		{context.Background(), KindAPI, ""},
	} {
		w := NewWrites(clk.now, 2)
		w.Begin(c.ctx, "/admin/realms/rasputin/users/X")(true)
		got, ok := w.Match("users/X", time.UnixMilli(1_000))
		if !ok || got.Kind != c.kind || got.Ref != c.ref {
			t.Errorf("Match = %+v %v, want %s %q", got, ok, c.kind, c.ref)
		}
	}
}

// TC-323-43: a partial import under a system Job joins every event it stores
// inside its window; one after its end is unattributed.
func TestSink_TC323_43_PartialImport(t *testing.T) {
	a := newAdminRig(t)
	a.clk.set(3_000)
	end := a.w.Begin(jobs.ContextWithJobID(context.Background(), "J"), "/admin/realms/rasputin/partialImport")
	a.clk.set(3_050)
	end(true)
	for _, c := range []struct {
		id, path string
		ms       int64
		sub      string
	}{{"A", "users/A", 3_010, "A"}, {"B", "users/B", 3_050, "B"}} {
		e := adminEv(c.id, c.path, c.ms)
		e.OperationType, e.ResourceType = "CREATE", "USER"
		if got := a.admin(e); got.actor != audit.ActorSystem || got.ref != "J" || got.budget != audit.BudgetActions || got.subject != c.sub {
			t.Errorf("%s row %+v", c.id, got)
		}
	}
	e := adminEv("C", "users/C", 3_051)
	e.OperationType, e.ResourceType = "CREATE", "USER"
	if got := a.admin(e); got.actor != "" || got.ref != "" || got.budget != audit.BudgetActions {
		t.Errorf("C row %+v, want unattributed", got)
	}
}

// TC-323-31 (sink and Writes): the success paths, and a failure the
// Recorder logs, hold no fixture value in any log.
func TestSink_TC323_31_LogsNoPerson(t *testing.T) {
	r := newReal(t)
	w := NewWrites(time.Now, 8)
	s := newSink(t, r.rec, w)
	ctx := context.Background()
	w.Begin(audit.WithRequest(ctx, audit.Request{Ref: "R", Source: netip.MustParseAddr(needleAddr)}), "/admin/realms/rasputin/users/"+needleID)(true)
	if err := s.RecordUser(ctx, userEv("ok", "REGISTER", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAdmin(ctx, adminEv("ok", "users/"+needleID, time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	_ = r.st.Close()
	if err := s.RecordUser(ctx, userEv("down", "LOGIN", "")); !errors.Is(err, audit.ErrUnavailable) {
		t.Fatalf("closed store: %v", err)
	}
	if err := s.RecordAdmin(ctx, adminEv("down", "users/"+needleID, 1)); !errors.Is(err, audit.ErrUnavailable) {
		t.Fatalf("closed store: %v", err)
	}
	if n := len(r.logs.Matching(slog.LevelError, "audit: record not written")); n != 2 {
		t.Errorf("%d failure records, want 2", n)
	}
	text := r.logs.Text()
	for _, n := range []string{needleUser, needleEmail, needleID, needleAddr} {
		if strings.Contains(text, n) {
			t.Errorf("logs hold %q:\n%s", n, text)
		}
	}
}
