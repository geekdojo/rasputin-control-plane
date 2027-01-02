package runnerpools

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"
)

// workflowNamed is the registered workflow of kind.
func workflowNamed(t *testing.T, s *Service, kind string) jobs.Workflow {
	t.Helper()
	for _, w := range Workflows(s) {
		if w.Kind == kind {
			return w
		}
	}
	t.Fatalf("no workflow %s", kind)
	return jobs.Workflow{}
}

// runStep runs w's one step over spec.
func runStep(t *testing.T, w jobs.Workflow, spec string) error {
	t.Helper()
	_, err := w.Steps[0].Do(&jobs.StepCtx{Ctx: context.Background(), JobID: ulid.Make().String(), Spec: json.RawMessage(spec), Log: func(string, string) {}})
	return err
}

// The four kinds, the start's flags, and the owner steps over their specs
// (TC-1228-15, -16 and -17 through the job, as POST /api/jobs submits them).
func TestWorkflows_Shapes(t *testing.T) {
	h := newHarness(t, standardFloor())
	var kinds []string
	for _, w := range Workflows(h.svc) {
		kinds = append(kinds, w.Kind)
		if len(w.Steps) != 1 {
			t.Errorf("%s has %d steps, want 1", w.Kind, len(w.Steps))
		}
	}
	if !slices.Equal(kinds, []string{SetMembersKind, SetNetworkKind, SetLimitKind, StartKind}) {
		t.Errorf("kinds %v", kinds)
	}
	// TC-1228-12: the start step is irreversible, never retried, and system.
	// TC-1230-21: its bound is the admission's 10m, the start's 2m and 2m more.
	st := workflowNamed(t, h.svc, StartKind)
	if !st.System || !st.Steps[0].Irreversible || st.Steps[0].Retries != 0 || st.Steps[0].Timeout != 14*time.Minute || startStepTimeout != proto.RunnerWorkerAdmitWork+proto.RunnerWorkerStartWork+2*time.Minute {
		t.Errorf("TC-1228-12 start workflow %+v", st.Steps[0])
	}

	app := h.install(poolTileT)
	if err := runStep(t, workflowNamed(t, h.svc, SetMembersKind), fmt.Sprintf(`{"appId":%q,"arch":"arm64","nodeIds":[%q]}`, app.ID, armNodeA)); err != nil {
		t.Fatalf("set_members step: %v", err)
	}
	if err := runStep(t, workflowNamed(t, h.svc, SetMembersKind), fmt.Sprintf(`{"appId":%q,"arch":"arm64","nodeIds":[],"extra":1}`, app.ID)); err == nil {
		t.Error("an unknown spec field was accepted")
	}
	// TC-1228-16: a non-integer, a missing and an out-of-range limit.
	for _, spec := range []string{`"maxRunning":1.5`, `"maxRunning":"1"`, `"maxRunning":null`, `"maxRunning":-1`, `"maxRunning":65`} {
		if err := runStep(t, workflowNamed(t, h.svc, SetLimitKind), fmt.Sprintf(`{"appId":%q,%s}`, app.ID, spec)); err == nil {
			t.Errorf("TC-1228-16 set_limit %s accepted", spec)
		}
	}
	if err := runStep(t, workflowNamed(t, h.svc, SetLimitKind), fmt.Sprintf(`{"appId":%q,"maxRunning":1}`, app.ID)); err != nil {
		t.Errorf("TC-1228-16 set_limit 1: %v", err)
	}
	net := fmt.Sprintf(`{"appId":%q,"reach":{"home":true,"mesh":false,"console":false,"homeEntries":[],"meshEntries":[],"egressMode":"github","egressEntries":[]},"acknowledgeHomeNetworkWarnings":true}`, app.ID)
	if err := runStep(t, workflowNamed(t, h.svc, SetNetworkKind), net); err != nil {
		t.Errorf("TC-1228-17 set_network with the ack: %v", err)
	}
	p, _, _ := h.store.Pool(context.Background(), app.ID)
	if !p.Reach.Home || p.MaxRunning != 1 || p.Generation != 3 {
		t.Errorf("after the three jobs: %+v", p)
	}
}

// startFixture is a pool with one admitted reservation whose record is
// the fake ledger's.
func startFixture(t *testing.T) (*harness, startSpec, Pool) {
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	p := h.pool(app, 2)
	spec := startSpec{AppID: app.ID, PoolID: p.ID, AttemptID: ulid.Make().String()}
	h.ledger.record = StartRecord{PoolID: p.ID, NodeID: armNodeA, TargetKey: "group:7", JobID: "job-1", Phase: "starting",
		ComposeSHA256: app.ComposeSHA256, Generation: p.Generation, Admission: proto.RunnerWorkerAdmitCmd{Version: 1, NodeID: armNodeA, CorrelationID: "c-1"}}
	return h, spec, p
}

func specJSON(s startSpec) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TC-1228-07 (b) and (c) in the job: an attempt admitted at g, run after the
// settings moved, finishes stale_generation; one whose app changed compose
// finishes stale_grant; neither calls the Starter.
func TestWorkflows_TC1228_07_StepStaleness(t *testing.T) {
	ctx := context.Background()
	t.Run("(b) generation moved", func(t *testing.T) {
		h, spec, _ := startFixture(t)
		if _, err := h.svc.SetMaxRunning(ctx, spec.AppID, 3); err != nil {
			t.Fatal(err)
		}
		if err := runStep(t, h.svc.StartWorkflow(), specJSON(spec)); err == nil {
			t.Error("the step succeeded")
		}
		if len(h.ledger.finished) != 1 || h.ledger.finished[0].refusal.Code != RefusalStaleGeneration {
			t.Errorf("FinishStart %+v, want stale_generation", h.ledger.finished)
		}
		if h.starter.count() != 0 {
			t.Error("the Starter was called")
		}
	})
	t.Run("(c) compose changed", func(t *testing.T) {
		h, spec, _ := startFixture(t)
		h.upgrade(h.app(spec.AppID), poolTile(poolTileT, "v5b", "5").Compose, 5)
		if err := runStep(t, h.svc.StartWorkflow(), specJSON(spec)); err == nil {
			t.Error("the step succeeded")
		}
		if len(h.ledger.finished) != 1 || h.ledger.finished[0].refusal.Code != RefusalStaleGrantCode {
			t.Errorf("FinishStart %+v, want stale_grant", h.ledger.finished)
		}
		if h.starter.count() != 0 {
			t.Error("the Starter was called")
		}
	})
}

func startNATS(t *testing.T) *nats.Conn {
	t.Helper()
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// realRunner is a jobs.Runner over a temporary SQLite with the pool's
// workflows registered, and the service submitting through it.
func realRunner(t *testing.T, h *harness) (*jobs.Runner, *jobs.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "jobs.db")
	js, err := jobs.OpenStore(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	r := jobs.NewRunner(js, startNATS(t))
	for _, w := range Workflows(h.svc) {
		r.Register(w)
	}
	h.svc.d.Jobs, h.svc.d.JobStatus = r, js
	return r, js, path
}

// TC-1228-12: the step builds the request from the record alone, hands the
// Result or the Refusal to FinishStart, and no job, step, event or audit row
// holds what the start returned beyond its safe identifiers.
func TestWorkflows_TC1228_12_StartFromTheRecord(t *testing.T) {
	ctx := context.Background()
	const marker = "JITCONFIG-MARKER-b64e0c"
	for _, refused := range []bool{false, true} {
		t.Run(fmt.Sprintf("refused=%v", refused), func(t *testing.T) {
			h, spec, p := startFixture(t)
			r, _, path := realRunner(t, h)
			if refused {
				h.starter.err = &runnerstart.Refusal{Code: runnerstart.CodeMalformed, Message: "The registration is not a runner configuration.", Cause: errors.New(marker)}
			} else {
				h.starter.res = runnerstart.Result{TargetKey: "group:7", ScaleSetID: 3, RunnerID: 9, RunnerName: "r-9"}
			}
			reply, err := h.svc.Start(ctx, Caller{Node: coordNode, AppID: spec.AppID}, p.ID, p.Generation, spec.AttemptID)
			if err != nil {
				t.Fatal(err)
			}
			r.Wait()
			want := runnerstart.Request{AppID: spec.AppID, PoolID: p.ID, NodeID: armNodeA, Admission: h.ledger.record.Admission,
				AttemptID: spec.AttemptID, TargetKey: "group:7"}
			if h.starter.count() != 1 || fmt.Sprint(h.starter.reqs[0]) != fmt.Sprint(want) {
				t.Errorf("TC-1228-12 Starter got %+v, want %+v", h.starter.reqs, want)
			}
			if len(h.ledger.finished) != 1 || (h.ledger.finished[0].refusal != nil) != refused || (h.ledger.finished[0].res != nil) == refused {
				t.Errorf("TC-1228-12 FinishStart %+v", h.ledger.finished)
			}
			if got := h.ledger.beginJobs; len(got) != 1 || got[0] != reply.JobID {
				t.Errorf("TC-1228-12 BeginStart job %v, reply %s", got, reply.JobID)
			}
			if hits := grepDB(t, path, marker); len(hits) != 0 {
				t.Errorf("TC-1228-12 the marker is in %v", hits)
			}
			// A failed job's OnTerminal finishes by job; a succeeded one does not
			// (TC-1228-13 (d)).
			if wantByJob := refused; (len(h.ledger.byJob) == 1) != wantByJob {
				t.Errorf("TC-1228-13 (d) FinishStartByJob %v after refused=%v", h.ledger.byJob, refused)
			}
		})
	}
}

// grepDB is every table.column of the SQLite at path holding s.
func grepDB(t *testing.T, path, s string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	_ = rows.Close()
	var hits []string
	for _, tb := range tables {
		for _, c := range columns(t, db, tb) {
			var n int
			q := fmt.Sprintf(`SELECT COUNT(*) FROM %q WHERE CAST(%q AS TEXT) LIKE ?`, tb, c)
			if err := db.QueryRow(q, "%"+s+"%").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				hits = append(hits, tb+"."+c)
			}
		}
	}
	return hits
}

// TC-1228-13 (b)-(d): a start job left running is failed by Recover, whose
// OnTerminal finishes the row job_failed; ReconcileStarts finishes a row whose
// job is missing or ended and leaves a queued or running one alone, with a
// WARN per finished row.
func TestWorkflows_TC1228_13_NoAttemptStaysStarting(t *testing.T) {
	ctx := context.Background()
	t.Run("(b) Recover", func(t *testing.T) {
		h, _, _ := startFixture(t)
		r, js, _ := realRunner(t, h)
		id := ulid.Make().String()
		if err := js.CreateJob(ctx, &jobs.Job{ID: id, Kind: StartKind, Spec: json.RawMessage(`{}`), Status: jobs.StatusRunning, CreatedBy: "runnerpools", CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		if err := r.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(h.ledger.byJob, []string{id + " job_failed"}) {
			t.Errorf("TC-1228-13 (b) FinishStartByJob %v", h.ledger.byJob)
		}
	})
	t.Run("(c) ReconcileStarts", func(t *testing.T) {
		h, _, _ := startFixture(t)
		h.svc.d.JobStatus = fakeJobStatus{"ended": jobs.StatusFailed, "done": jobs.StatusSucceeded, "queued": jobs.StatusQueued, "running": jobs.StatusRunning}
		h.ledger.starting = []StartRecord{{JobID: "missing", PoolID: "p"}, {JobID: "ended", PoolID: "p"}, {JobID: "done", PoolID: "p"}, {JobID: "queued", PoolID: "p"}, {JobID: "running", PoolID: "p"}}
		if err := h.svc.ReconcileStarts(ctx); err != nil {
			t.Fatal(err)
		}
		if got := sortedCopy(h.ledger.byJob); !slices.Equal(got, []string{"done job_failed", "ended job_failed", "missing job_failed"}) {
			t.Errorf("TC-1228-13 (c) finished %v", got)
		}
		recs := h.log.events("runnerpools.start_reconciled")
		if len(recs) != 3 || recs[0].Level != slog.LevelWarn {
			t.Errorf("TC-1228-13 (c) %d WARN records", len(recs))
		}
	})
	t.Run("(d) a succeeded job's OnTerminal changes nothing", func(t *testing.T) {
		h, _, _ := startFixture(t)
		h.svc.StartWorkflow().OnTerminal(ctx, "job-ok", true, "")
		if len(h.ledger.byJob) != 0 {
			t.Errorf("TC-1228-13 (d) %v", h.ledger.byJob)
		}
	})
}

// A Starter failure that is not a refusal fails the job, which finishes its
// row job_failed through OnTerminal.
func TestWorkflows_StarterFailure(t *testing.T) {
	h, spec, _ := startFixture(t)
	h.starter.err = errors.New("bus down")
	if err := runStep(t, h.svc.StartWorkflow(), specJSON(spec)); err == nil || !strings.Contains(err.Error(), "bus down") {
		t.Errorf("the step = %v", err)
	}
	if len(h.ledger.finished) != 0 {
		t.Errorf("FinishStart was called: %+v", h.ledger.finished)
	}
}
