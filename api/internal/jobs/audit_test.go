package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The runner's feed of the audit record (geekdojo/geekdojo-brain#322), on
// real SQLite: the job ledger and audit_records in one rasputin.db, as main
// opens them.

type auditLogs struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (c *auditLogs) Enabled(context.Context, slog.Level) bool { return true }
func (c *auditLogs) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recs = append(c.recs, r.Clone())
	return nil
}
func (c *auditLogs) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *auditLogs) WithGroup(string) slog.Handler      { return c }

func (c *auditLogs) errors() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.recs {
		if r.Level == slog.LevelError {
			n++
		}
	}
	return n
}

// auditRig is a recorded runner over one rasputin.db.
type auditRig struct {
	t      *testing.T
	path   string
	store  *Store
	as     *audit.Store
	rec    *audit.Recorder
	logs   *auditLogs
	db     *sql.DB
	runner *Runner
}

func newAuditRig(t *testing.T, az Authorizer) *auditRig {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	logs := &auditLogs{}
	as, err := audit.OpenStore(ctx, path, time.Now, slog.New(logs))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: as, Now: time.Now, Log: slog.New(logs),
		Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	g := &auditRig{t: t, path: path, store: store, as: as, rec: rec, logs: logs, db: db}
	g.runner = g.newRunner(az, rec)
	return g
}

func (g *auditRig) newRunner(az Authorizer, rec Recorder) *Runner {
	g.t.Helper()
	r, err := NewRecordedRunner(g.store, startNATS(g.t), az, rec, slog.New(g.logs))
	if err != nil {
		g.t.Fatal(err)
	}
	return r
}

// row is one audit record's columns.
type row struct {
	ID, Class, Outcome, Actor, Via, Subject, TargetKind, TargetID, Action, Ref, Source, Budget string
}

func (g *auditRig) rows(where string, args ...any) []row {
	g.t.Helper()
	rs, err := g.db.Query(`SELECT id, class, outcome, actor, via, subject, target_kind, target_id, action, ref, source, budget
        FROM audit_records WHERE `+where+` ORDER BY seq`, args...)
	if err != nil {
		g.t.Fatal(err)
	}
	defer rs.Close()
	var out []row
	for rs.Next() {
		var r row
		if err := rs.Scan(&r.ID, &r.Class, &r.Outcome, &r.Actor, &r.Via, &r.Subject, &r.TargetKind, &r.TargetID, &r.Action,
			&r.Ref, &r.Source, &r.Budget); err != nil {
			g.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (g *auditRig) one(id string) row {
	g.t.Helper()
	rs := g.rows("id = ?", id)
	if len(rs) != 1 {
		g.t.Fatalf("%d records %s, want 1", len(rs), id)
	}
	return rs[0]
}

// broken is a Recorder whose store is closed: every write fails as the real
// Recorder fails, ErrUnavailable and one ERROR.
func (g *auditRig) broken() *audit.Recorder {
	g.t.Helper()
	as, err := audit.OpenStore(context.Background(), g.path, time.Now, slog.New(g.logs))
	if err != nil {
		g.t.Fatal(err)
	}
	_ = as.Close()
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: as, Now: time.Now, Log: slog.New(g.logs),
		Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
	if err != nil {
		g.t.Fatal(err)
	}
	return rec
}

var (
	testViewer = authz.Person(authz.Subject{Sub: "s-view", Roles: []string{"viewer"}})
	reqSource  = netip.MustParseAddr("192.168.1.9")
)

func inRequest(corr string) context.Context {
	return audit.WithRequest(context.Background(), audit.Request{Ref: corr, Via: "rasputin-console", Source: reqSource})
}

func kindPolicy(t *testing.T) *authz.KindPolicy {
	t.Helper()
	p, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func stepWorkflow(kind string, do DoFn) Workflow {
	return Workflow{Kind: kind, Steps: []WorkflowStep{{Name: "a", Timeout: time.Minute, Do: do}}}
}

// TC-322-18: four node Jobs a person submits, each with its started record
// (actor, target, ref, via and source) and its outcome in the started's
// budget: success, failure, failed by Recover, and finished by FinishDeferred.
func TestRecordedRunner_TC322_18_Lifecycle(t *testing.T) {
	g := newAuditRig(t, kindPolicy(t))
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		g.runner.Wait()
	})
	blocked := make(chan string, 2)
	block := func(sc *StepCtx) (json.RawMessage, error) {
		blocked <- sc.JobID
		<-release
		return nil, errors.New("released after the restart")
	}
	g.runner.Register(stepWorkflow("diag.ping", func(*StepCtx) (json.RawMessage, error) { return nil, nil }))
	g.runner.Register(stepWorkflow("node.reboot", func(*StepCtx) (json.RawMessage, error) { return nil, errors.New("boom") }))
	g.runner.Register(stepWorkflow("mesh.enroll_node", block))
	g.runner.Register(stepWorkflow("console.root_push", block))
	ctx := inRequest("corr-18")
	submit := func(kind string) *Job {
		j, err := g.runner.SubmitFor(ctx, testAdmin, kind, map[string]string{"nodeId": "c0" + kind[:1]}, nil)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		return j
	}
	ok, bad := submit("diag.ping"), submit("node.reboot")
	waitForStatus(t, g.store, ok.ID, StatusSucceeded, 5*time.Second)
	waitForStatus(t, g.store, bad.ID, StatusFailed, 5*time.Second)
	recovered, deferred := submit("mesh.enroll_node"), submit("console.root_push")
	<-blocked
	<-blocked

	// The api restarts: a new runner recovers the two in-flight Jobs, fails
	// one and defers the other, which a resume handler then finishes.
	r2 := g.newRunner(kindPolicy(t), g.rec)
	r2.SetRecoverDecider(func(j *Job, _ []*JobStep) RecoverDecision {
		if j.ID == deferred.ID {
			return RecoverDefer
		}
		return RecoverFail
	})
	if err := r2.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	r2.FinishDeferred(context.Background(), deferred.ID, true, "")

	for _, c := range []struct {
		j    *Job
		want audit.Outcome
	}{{ok, audit.OutcomeSucceeded}, {bad, audit.OutcomeFailed}, {recovered, audit.OutcomeFailed}, {deferred, audit.OutcomeSucceeded}} {
		st := g.one(audit.JobStartedID(c.j.ID))
		if st.Outcome != "started" || st.Actor != "s-1" || st.Ref != c.j.ID || st.Action != c.j.Kind ||
			st.TargetKind != "node" || st.TargetID == "" || st.Via != "rasputin-console" || st.Source != reqSource.String() ||
			st.Budget != audit.BudgetActions {
			t.Errorf("%s started: %+v", c.j.Kind, st)
		}
		out := g.one("job:" + c.j.ID + ":outcome")
		if out.Outcome != string(c.want) || out.Budget != st.Budget || out.Actor != "s-1" || out.Ref != c.j.ID {
			t.Errorf("%s outcome: %+v, want %s in %s", c.j.Kind, out, c.want, st.Budget)
		}
	}
}

// TC-322-19: the system's Jobs, child Jobs and the scheduler's raw-spec
// path write no job record.
func TestRecordedRunner_TC322_19_NoSystemOrChildEntries(t *testing.T) {
	g := newAuditRig(t, kindPolicy(t))
	g.runner.Register(noopWorkflow("node.reboot"))
	ctx := inRequest("corr-19")
	parent, err := g.runner.Submit(ctx, "node.reboot", map[string]string{"nodeId": "c01"}, "scheduler")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.runner.SubmitChild(ctx, "node.reboot", map[string]string{"nodeId": "c02"}, "s-1", parent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := g.runner.SubmitRawSpec(ctx, "node.reboot", json.RawMessage(`{"nodeId":"c03"}`), "scheduler"); err != nil {
		t.Fatal(err)
	}
	g.runner.Wait()
	if rs := g.rows("class = 'job'"); len(rs) != 0 {
		t.Errorf("job records for system and child Jobs: %+v", rs)
	}
}

// failingApps is an AppReader whose read fails, so the app rule cannot
// finish.
type failingApps struct{}

func (failingApps) AppFacts(context.Context, string, string) (authz.AppFacts, error) {
	return authz.AppFacts{}, errors.New("test: apps down")
}

// TC-322-20 and TC-322-04 (the runner's half): every refusal is one refused
// record in personal, keyed on the correlation id and the action, the kind
// when known and unknown otherwise; an unknown kind has no target or
// subject, however long; outside a request the id is a ULID; and a failing
// recorder leaves the refusal unchanged.
func TestRecordedRunner_TC322_20_Refusals(t *testing.T) {
	g := newAuditRig(t, kindPolicy(t))
	g.runner.Register(noopWorkflow("node.reboot"))
	g.runner.Register(noopWorkflow("app.stop"))

	if _, err := g.runner.SubmitFor(inRequest("c-known"), testViewer, "node.reboot", map[string]string{"nodeId": "c01"}, nil); err == nil {
		t.Fatal("a viewer's reboot ran")
	}
	r := g.one("req:c-known:refused:node.reboot")
	if r.Outcome != "refused" || r.Budget != audit.BudgetPersonal || r.Ref != "c-known" || r.Action != "node.reboot" ||
		r.TargetID != "c01" || r.Actor != "s-view" {
		t.Errorf("known kind refusal: %+v", r)
	}

	huge := strings.Repeat("k", 1<<20)
	if _, err := g.runner.SubmitOperatorSpec(inRequest("c-unknown"), huge, json.RawMessage(`{"accountId":"s-view","nodeId":"n"}`), testViewer); err == nil {
		t.Fatal("an unknown kind ran")
	}
	r = g.one("req:c-unknown:refused:unknown")
	if r.Action != "unknown" || r.TargetKind != "" || r.TargetID != "" || r.Subject != "" || r.Budget != audit.BudgetPersonal {
		t.Errorf("unknown kind refusal: %+v", r)
	}

	checkFails, err := authz.NewKindPolicy(failingApps{})
	if err != nil {
		t.Fatal(err)
	}
	g2 := g.newRunner(checkFails, g.rec)
	g2.Register(noopWorkflow("app.stop"))
	if _, err := g2.SubmitFor(inRequest("c-check"), testAdmin, "app.stop", map[string]string{"appId": "a1"}, nil); !errors.Is(err, authz.ErrCheckFailed) {
		t.Fatalf("check: %v, want ErrCheckFailed", err)
	}
	if r := g.one("req:c-check:refused:app.stop"); r.Budget != audit.BudgetPersonal || r.Ref != "c-check" {
		t.Errorf("failed check refusal: %+v", r)
	}

	if _, err := g.runner.SubmitFor(context.Background(), testViewer, "node.reboot", map[string]string{"nodeId": "c02"}, nil); err == nil {
		t.Fatal("ran")
	}
	rs := g.rows("target_id = 'c02'")
	if len(rs) != 1 || len(rs[0].ID) != 26 || rs[0].Ref != rs[0].ID || rs[0].Budget != audit.BudgetPersonal {
		t.Errorf("refusal outside a request: %+v, want a ULID id", rs)
	}

	gb := g.newRunner(kindPolicy(t), g.broken())
	gb.Register(noopWorkflow("node.reboot"))
	_, err = gb.SubmitFor(inRequest("c-broken"), testViewer, "node.reboot", map[string]string{"nodeId": "c03"}, nil)
	var kr *authz.KindRefusal
	if !errors.As(err, &kr) || kr.Code != authz.CodeNotPermitted || errors.Is(err, audit.ErrUnavailable) {
		t.Errorf("refusal with a failing recorder: %v, want the KindRefusal alone", err)
	}
}

// TC-322-21: a started record that fails refuses the submission with
// ErrUnavailable before prepare, with no job row or step.
func TestRecordedRunner_TC322_21_FailsClosed(t *testing.T) {
	g := newAuditRig(t, kindPolicy(t))
	r := g.newRunner(kindPolicy(t), g.broken())
	r.Register(noopWorkflow("node.reboot"))
	prepared := 0
	j, err := r.SubmitFor(inRequest("c-21"), testAdmin, "node.reboot", map[string]string{"nodeId": "c01"}, func(string) error {
		prepared++
		return nil
	})
	if j != nil || !errors.Is(err, audit.ErrUnavailable) {
		t.Fatalf("SubmitFor = %v, %v; want ErrUnavailable", j, err)
	}
	if prepared != 0 {
		t.Error("prepare ran")
	}
	if list, err := g.store.ListJobs(context.Background(), 10); err != nil || len(list) != 0 {
		t.Errorf("%d job rows (%v)", len(list), err)
	}
}

// outcomeFails is the real Recorder, failing every outcome.
type outcomeFails struct{ rec *audit.Recorder }

func (o outcomeFails) Record(ctx context.Context, r audit.Record) error {
	if strings.HasSuffix(r.ID, ":outcome") {
		return fmt.Errorf("%w: test", audit.ErrUnavailable)
	}
	return o.rec.Record(ctx, r)
}

// errComposeChanged stands in for apps.ErrComposeChanged, which package jobs
// cannot import (apps imports jobs).
var errComposeChanged = errors.New("test: the compose changed")

// TC-322-22: a prepare or a row that fails after started writes the failed
// outcome in the started's budget, and the caller gets the original error,
// also when the outcome cannot be written.
func TestRecordedRunner_TC322_22_NoOrphanedStarted(t *testing.T) {
	g := newAuditRig(t, kindPolicy(t))
	g.runner.Register(noopWorkflow("node.reboot"))
	j0 := ""
	_, err := g.runner.SubmitFor(inRequest("c-22"), testAdmin, "node.reboot", map[string]string{"nodeId": "c01"}, func(id string) error {
		j0 = id
		return errComposeChanged
	})
	if !errors.Is(err, errComposeChanged) {
		t.Fatalf("err %v, want the prepare's", err)
	}
	if out := g.one("job:" + j0 + ":outcome"); out.Outcome != "failed" || out.Budget != g.one(audit.JobStartedID(j0)).Budget {
		t.Errorf("outcome after prepare: %+v", out)
	}

	r := g.newRunner(kindPolicy(t), outcomeFails{g.rec})
	r.Register(noopWorkflow("node.reboot"))
	j1 := ""
	_, err = r.SubmitFor(inRequest("c-22b"), testAdmin, "node.reboot", map[string]string{"nodeId": "c02"}, func(id string) error {
		j1 = id
		return errComposeChanged
	})
	if !errors.Is(err, errComposeChanged) || errors.Is(err, audit.ErrUnavailable) {
		t.Errorf("err with the outcome failing: %v, want the prepare's alone", err)
	}
	if rs := g.rows("id = ?", "job:"+j1+":outcome"); len(rs) != 0 {
		t.Errorf("an outcome was written: %+v", rs)
	}

	// The row fails: the ledger is closed under a runner whose record is not.
	_ = g.store.Close()
	j2 := ""
	_, err = g.runner.SubmitFor(inRequest("c-22c"), testAdmin, "node.reboot", map[string]string{"nodeId": "c03"}, func(id string) error {
		j2 = id
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "create job") {
		t.Fatalf("err %v, want the row's", err)
	}
	if out := g.one("job:" + j2 + ":outcome"); out.Outcome != "failed" {
		t.Errorf("outcome after the row: %+v", out)
	}
}

// TC-322-23 (the runner's half): the budget follows the basis the Job passed
// on.
func TestRecordedRunner_TC322_23_BudgetByBasis(t *testing.T) {
	g := newAuditRig(t, kindPolicy(t))
	for _, k := range []string{"accounts.remove_credential", "accounts.disable", "accounts.repair_reset",
		"accounts.set_first_password", "accounts.sign_out"} {
		g.runner.Register(noopWorkflow(k))
	}
	person := authz.Person(authz.Subject{Sub: "p-1"})
	for _, c := range []struct {
		name, kind, account string
		by                  authz.Submitter
		want                string
	}{
		{"self kind, own account", "accounts.remove_credential", "p-1", person, audit.BudgetPersonal},
		{"admin, others kind", "accounts.disable", "p-1", testAdmin, audit.BudgetActions},
		{"repair session", "accounts.repair_reset", "p-1", authz.RepairSession(), audit.BudgetActions},
		{"bridge grant", "accounts.set_first_password", "b-1", authz.BridgeGrant("b-1"), audit.BudgetPersonal},
		{"admin, sign_out on self", "accounts.sign_out", "s-1", testAdmin, audit.BudgetPersonal},
	} {
		j, err := g.runner.SubmitFor(inRequest("c-23"), c.by, c.kind, map[string]string{"accountId": c.account}, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := g.one(audit.JobStartedID(j.ID)).Budget; got != c.want {
			t.Errorf("%s: budget %s, want %s", c.name, got, c.want)
		}
	}
	g.runner.Wait()
}

// TC-322-24: each started names its target, read by the kind's own field
// for bmc.power and by the fallback order otherwise.
func TestRecordedRunner_TC322_24_TargetPerKind(t *testing.T) {
	g := newAuditRig(t, allowAll{})
	for _, c := range []struct {
		kind  string
		spec  map[string]string
		tk    string
		tid   string
		subjt string
	}{
		{"bmc.power", map[string]string{"targetNodeId": "c07", "verb": "on"}, "node", "c07", ""},
		{"node.reboot", map[string]string{"nodeId": "c02"}, "node", "c02", ""},
		{"app.stop", map[string]string{"appId": "a9"}, "app", "a9", ""},
		{"accounts.disable", map[string]string{"accountId": "acct-z"}, "account", "acct-z", "acct-z"},
	} {
		g.runner.Register(noopWorkflow(c.kind))
		j, err := g.runner.SubmitFor(inRequest("c-24"), testAdmin, c.kind, c.spec, nil)
		if err != nil {
			t.Fatal(err)
		}
		st := g.one(audit.JobStartedID(j.ID))
		if st.TargetKind != c.tk || st.TargetID != c.tid || st.Subject != c.subjt {
			t.Errorf("%s: %+v", c.kind, st)
		}
	}
	g.runner.Wait()
}

// TC-322-25: a declared job event is one record per event, under the
// account or system; an undeclared one is a job event only; Register
// refuses an unknown declared type; a failing recorder lets the step go on
// and logs ERROR.
func TestRecordedRunner_TC322_25_JobEventIntake(t *testing.T) {
	g := newAuditRig(t, allowAll{})
	wf := Workflow{Kind: "accounts.set_groups", RecordedEvents: []proto.JobEventType{audit.EventRoleEffective},
		Steps: []WorkflowStep{{Name: "a", Timeout: time.Second, Do: func(sc *StepCtx) (json.RawMessage, error) {
			sc.Event(audit.EventRoleEffective, audit.RoleEffective{Account: "acct-b", Before: []string{"viewer"}, After: []string{"admin"}, Cause: "group", GroupID: "g1"})
			sc.Event("accounts.other", map[string]string{"x": "y"})
			return nil, nil
		}}}}
	g.runner.Register(wf)
	person, err := g.runner.SubmitFor(inRequest("c-25"), testAdmin, wf.Kind, map[string]string{"accountId": "acct-b"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	system, err := g.runner.Submit(context.Background(), wf.Kind, map[string]string{"accountId": "acct-b"}, "grant")
	if err != nil {
		t.Fatal(err)
	}
	g.runner.Wait()
	for _, c := range []struct {
		j     *Job
		actor string
	}{{person, "s-1"}, {system, audit.ActorSystem}} {
		evs, err := g.store.ListEvents(context.Background(), c.j.ID)
		if err != nil {
			t.Fatal(err)
		}
		var evID int64
		for _, e := range evs {
			if e.Type == string(audit.EventRoleEffective) {
				evID = e.ID
			}
		}
		r := g.one(fmt.Sprintf("job:%s:event:%d", c.j.ID, evID))
		if r.Class != "role-effective" || r.Subject != "acct-b" || r.Actor != c.actor || r.Ref != c.j.ID || r.Budget != audit.BudgetActions {
			t.Errorf("%s event record: %+v", c.actor, r)
		}
	}
	if rs := g.rows("class = 'role-effective'"); len(rs) != 2 {
		t.Errorf("%d role records, want 2 (the undeclared type records nothing)", len(rs))
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("Register took an unknown recorded event type")
			}
		}()
		g.runner.Register(Workflow{Kind: "x", RecordedEvents: []proto.JobEventType{"accounts.unknown"}})
	}()

	rb := g.newRunner(allowAll{}, g.broken())
	rb.Register(wf)
	before := g.logs.errors()
	j, err := rb.Submit(context.Background(), wf.Kind, nil, "grant")
	if err != nil {
		t.Fatal(err)
	}
	rb.Wait()
	if got, _ := g.store.GetJob(context.Background(), j.ID); got.Status != StatusSucceeded {
		t.Errorf("job with a failing recorder: %s, want succeeded", got.Status)
	}
	if g.logs.errors() == before {
		t.Error("the failing record logged no ERROR")
	}
}

// TC-322-26 (the runner's half): a person's System kind is refused with
// ErrSystemKind and recorded once in personal.
func TestRecordedRunner_TC322_26_SystemKindRefused(t *testing.T) {
	g := newAuditRig(t, allowAll{})
	wf := noopWorkflow("identity.recover_admin")
	wf.System = true
	g.runner.Register(wf)
	if _, err := g.runner.SubmitOperatorSpec(inRequest("c-26"), wf.Kind, nil, testAdmin); !errors.Is(err, ErrSystemKind) {
		t.Fatalf("err %v", err)
	}
	if r := g.one("req:c-26:refused:identity.recover_admin"); r.Budget != audit.BudgetPersonal || r.Outcome != "refused" {
		t.Errorf("%+v", r)
	}
}

// TC-322-27 (the runner's half): NewRecordedRunner refuses a nil recorder or
// logger, and a nil authorizer as NewAuthorizedRunner does.
func TestNewRecordedRunner_TC322_27_RefusesNil(t *testing.T) {
	g := newAuditRig(t, allowAll{})
	nc := startNATS(t)
	log := slog.New(slog.DiscardHandler)
	for name, f := range map[string]func() (*Runner, error){
		"recorder":   func() (*Runner, error) { return NewRecordedRunner(g.store, nc, allowAll{}, nil, log) },
		"logger":     func() (*Runner, error) { return NewRecordedRunner(g.store, nc, allowAll{}, g.rec, nil) },
		"authorizer": func() (*Runner, error) { return NewRecordedRunner(g.store, nc, nil, g.rec, log) },
	} {
		if r, err := f(); err == nil || r != nil {
			t.Errorf("nil %s: %v, %v", name, r, err)
		}
	}
}
