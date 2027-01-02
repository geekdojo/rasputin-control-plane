package bmc

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"
)

type holdDeps struct{}

func (holdDeps) List(context.Context) ([]*apps.App, error) { return nil, nil }
func (holdDeps) Host(context.Context) (string, error)      { return "", nil }
func (holdDeps) FormerHosts(context.Context) ([]string, error) {
	return nil, nil
}
func (holdDeps) Check(context.Context, *apps.App) (runnerpools.Binding, error) {
	return runnerpools.Binding{}, runnerpools.ErrNotRunnerPool
}

// stopTeardown is the cleanup's Teardown for these tests: Stop answers from
// answer (NodeClean and RegistrationBusy by default), after gate if set.
type stopTeardown struct {
	mu     sync.Mutex
	stops  int
	answer func() (runnerstart.TeardownResult, error)
	gate   chan struct{}
}

func (s *stopTeardown) Stop(ctx context.Context, _ runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return runnerstart.TeardownResult{}, ctx.Err()
		}
	}
	s.mu.Lock()
	s.stops++
	answer := s.answer
	s.mu.Unlock()
	if answer != nil {
		return answer()
	}
	return runnerstart.TeardownResult{NodeClean: true, RegistrationBusy: true}, nil
}

func (s *stopTeardown) stopCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stops
}

func (*stopTeardown) Release(context.Context, runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return runnerstart.TeardownResult{}, errors.New("not in these tests")
}
func (*stopTeardown) Retire(context.Context, runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return runnerstart.TeardownResult{}, errors.New("not in these tests")
}
func (*stopTeardown) RemoveRegistration(context.Context, runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return runnerstart.TeardownResult{RegistrationBusy: true}, nil
}
func (*stopTeardown) List(context.Context, string) ([]proto.RunnerWorkerOwned, error) {
	return nil, nil
}
func (*stopTeardown) DecodeExited(string, []byte) (runnerstart.ExitReport, error) {
	return runnerstart.ExitReport{}, errors.New("not in these tests")
}

// poolRig is the real runner-pool holds and cleanup over a real store, on
// one jobs runner with the cleanup's job kinds registered, and a second
// handle on the store's database.
type poolRig struct {
	h      *runnerpools.Holds
	db     *sql.DB
	td     *stopTeardown
	jst    *jobs.Store
	runner *jobs.Runner
}

func realHolds(t *testing.T, nc *nats.Conn) *poolRig {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	log := slog.New(slog.DiscardHandler)
	store, err := runnerpools.OpenStore(ctx, path, time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	jst, err := jobs.OpenStore(ctx, filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = jst.Close() })
	runner := jobs.NewRunner(jst, nc)
	td := &stopTeardown{}
	cleanup, err := runnerpools.NewCleanup(runnerpools.CleanupDeps{Ledger: store, Jobs: runner, JobStatus: jst, Teardown: td, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range cleanup.Workflows() {
		runner.Register(w)
	}
	h, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: holdDeps{}, BMC: holdDeps{}, Grant: holdDeps{}, Stop: cleanup, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &poolRig{h: h, db: db, td: td, jst: jst, runner: runner}
}

func poolRow(t *testing.T, db *sql.DB, node, phase string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO runner_pool_reservations (attempt_id, pool_id, app_id, node_id, target_key, phase,
        node_clean, generation, node_generation, compose_sha256, admission, created_at, updated_at)
        VALUES (?, 'pool-1', 'app-1', ?, 'group:1', ?, 0, 1, 1, '', '{}', 1, 1)`, ulid.Make().String(), node, phase); err != nil {
		t.Fatal(err)
	}
}

// failingHolds is holds whose read fails.
type failingHolds struct{ *runnerpools.Holds }

func (f failingHolds) HoldForBMC(ctx context.Context, node, jobID string) (map[string]runnerpools.BoardUse, error) {
	_, _ = f.Holds.HoldForBMC(ctx, node, jobID)
	return nil, errors.New("database is locked")
}

// TC-1229-39 (a, b, e, g, h, j): bmc.configure holds the new host from
// validate to its end.
func TestConfigure_TC1229_39_Hold(t *testing.T) {
	for _, c := range []struct {
		name    string
		row     string // a row on host-1 before the job
		ack     bool   // the push succeeds
		failing bool   // the hold's read fails
		nilHold bool
	}{
		{name: "(a) a free host", ack: true},
		{name: "(b) a reserved row", row: "reserved", ack: true},
		{name: "(h) a failed push", ack: false},
		{name: "(e) a store error", ack: true, failing: true},
		{name: "(j) no holds", ack: true, nilHold: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			inv := newInvStore(t)
			insertNode(t, f, inv, "host-1")
			insertNode(t, f, inv, "node-1")
			st, _ := setupStoreAt(t)
			pr := realHolds(t, f.nc)
			h, db := pr.h, pr.db
			if c.row != "" {
				poolRow(t, db, "host-1", c.row)
			}
			var pushes atomic.Int32
			var heldAtPush string
			var rowsAtPush int
			sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
				pushes.Add(1)
				heldAtPush = h.Held()["host-1"]
				_ = db.QueryRow(`SELECT COUNT(*) FROM runner_pool_reservations`).Scan(&rowsAtPush)
				var cmd proto.BMCConfigureCmd
				_ = json.Unmarshal(m.Data, &cmd)
				ack, _ := json.Marshal(proto.BMCConfigureAck{OK: c.ack, ConfigHash: cmd.ConfigHash, Detail: "refused"})
				_ = m.Respond(ack)
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sub.Unsubscribe() })
			var holds PoolHolds = h
			switch {
			case c.failing:
				holds = failingHolds{h}
			case c.nilHold:
				holds = nil
			}
			jst, runner := pr.jst, pr.runner
			runner.Register(ConfigureWorkflow(f.svc, inv, st, NewSessionManager(f.svc), nil, holds, nil))
			j, err := runner.Submit(f.ctx, "bmc.configure", ConfigureSpec{Kind: "mock", HostNodeID: "host-1",
				Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}, "test")
			if err != nil {
				t.Fatal(err)
			}
			runner.Wait()
			done, _ := jst.GetJob(f.ctx, j.ID)
			switch {
			case c.failing:
				want := "The control plane could not check whether a CI job is running on host-1; nothing was changed. Try again."
				if done.Status != jobs.StatusFailed || done.Error == "" || pushes.Load() != 0 {
					t.Errorf("TC-1229-39(e) job %s %q, %d pushes", done.Status, done.Error, pushes.Load())
				} else if !strings.Contains(done.Error, want) {
					t.Errorf("TC-1229-39(e) error %q, want %q", done.Error, want)
				}
			case c.nilHold:
				if done.Status != jobs.StatusSucceeded || pushes.Load() != 1 {
					t.Errorf("TC-1229-39(j) job %s %q", done.Status, done.Error)
				}
			default:
				if pushes.Load() != 1 || heldAtPush != "it is becoming the BMC host" || rowsAtPush != 0 {
					t.Errorf("TC-1229-39 %s: %d pushes, held at push %q (TC-1229-39(g)), rows at push %d", c.name, pushes.Load(), heldAtPush, rowsAtPush)
				}
				if (done.Status == jobs.StatusSucceeded) != c.ack {
					t.Errorf("TC-1229-39 %s: job %s %q", c.name, done.Status, done.Error)
				}
			}
			if len(h.Held()) != 0 {
				t.Errorf("TC-1229-39(h) %s: held after the job %v", c.name, h.Held())
			}
		})
	}
	t.Run("(h) a restart-failed job", func(t *testing.T) {
		f := newFixture(t)
		pr := realHolds(t, f.nc)
		h, jst := pr.h, pr.jst
		if err := jst.CreateJob(f.ctx, &jobs.Job{ID: "orphan", Kind: "bmc.configure", Spec: json.RawMessage(`{}`),
			Status: jobs.StatusRunning, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		_, _ = h.HoldForBMC(f.ctx, "host-1", "orphan")
		runner := pr.runner
		runner.Register(ConfigureWorkflow(f.svc, newInvStore(t), newSetupStore(t), NewSessionManager(f.svc), nil, h, nil))
		if err := runner.Recover(f.ctx); err != nil {
			t.Fatal(err)
		}
		runner.Wait()
		if len(h.Held()) != 0 {
			t.Errorf("TC-1229-39(h) held after Recover %v", h.Held())
		}
	})
}

// pendingHolds is holds that report each Pending StopJobs answer.
type pendingHolds struct {
	*runnerpools.Holds
	pending chan struct{}
}

func (p pendingHolds) StopJobs(ctx context.Context, node, byJob string) (runnerpools.StopOutcome, error) {
	out, err := p.Holds.StopJobs(ctx, node, byJob)
	if err == nil && out.Pending {
		select {
		case p.pending <- struct{}{}:
		default:
		}
	}
	return out, err
}

// stopCase runs bmc.configure onto host-1 over pr, with a row on host-1 in
// phase, runner 7. It answers the finished job, the pushes, and what the
// push saw: the Stop calls made and host-1's rows (node_clean, refusal code).
type stopSeen struct {
	pushes int
	stops  int
	rows   []string
}

func runStopCase(t *testing.T, f *fixture, pr *poolRig, holds PoolHolds, log *slog.Logger, phase string, during func()) (*jobs.Job, stopSeen) {
	t.Helper()
	inv := newInvStore(t)
	insertNode(t, f, inv, "host-1")
	insertNode(t, f, inv, "node-1")
	st, _ := setupStoreAt(t)
	poolRow(t, pr.db, "host-1", phase)
	if _, err := pr.db.Exec(`UPDATE runner_pool_reservations SET runner_id = 7`); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen stopSeen
	sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
		mu.Lock()
		seen.pushes++
		seen.stops = pr.td.stopCount()
		rows, _ := pr.db.Query(`SELECT node_clean, refusal_code FROM runner_pool_reservations WHERE node_id = 'host-1'`)
		for rows.Next() {
			var clean int
			var code string
			_ = rows.Scan(&clean, &code)
			seen.rows = append(seen.rows, fmt.Sprintf("%d:%s", clean, code))
		}
		_ = rows.Close()
		mu.Unlock()
		var cmd proto.BMCConfigureCmd
		_ = json.Unmarshal(m.Data, &cmd)
		ack, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	pr.runner.Register(ConfigureWorkflow(f.svc, inv, st, NewSessionManager(f.svc), nil, holds, log))
	j, err := pr.runner.Submit(f.ctx, "bmc.configure", ConfigureSpec{Kind: "mock", HostNodeID: "host-1",
		Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if during != nil {
		during()
	}
	pr.runner.Wait()
	done, _ := pr.jst.GetJob(f.ctx, j.ID)
	mu.Lock()
	defer mu.Unlock()
	return done, seen
}

// TC-1229-39 (c): a started row is stopped, and push waits for its board to
// free.
func TestConfigure_TC1229_39c_StopsTheJob(t *testing.T) {
	t.Run("started", func(t *testing.T) {
		f := newFixture(t)
		pr := realHolds(t, f.nc)
		var buf syncBuf
		done, seen := runStopCase(t, f, pr, pr.h, slog.New(slog.NewTextHandler(&buf, nil)), "started", nil)
		if done.Status != jobs.StatusSucceeded || seen.pushes != 1 || seen.stops != 1 {
			t.Fatalf("TC-1229-39(c) job %s %q, %d pushes after %d stops", done.Status, done.Error, seen.pushes, seen.stops)
		}
		// The row was freed before push, and still counts while GitHub
		// holds the registration.
		if len(seen.rows) != 1 || seen.rows[0] != "1:registration_busy" {
			t.Errorf("TC-1229-39(c) rows at push %v, want one kept registration_busy row", seen.rows)
		}
		var stopReq int
		if err := pr.db.QueryRow(`SELECT stop_requested FROM runner_pool_reservations WHERE node_id = 'host-1'`).Scan(&stopReq); err != nil || stopReq != 1 {
			t.Errorf("TC-1229-39(c) stop_requested %d (%v)", stopReq, err)
		}
		if !strings.Contains(buf.String(), "event=bmc.stop_ci_job_done") || !strings.Contains(buf.String(), "level=INFO") {
			t.Errorf("TC-1229-27 stop_ci_job_done not logged: %s", buf.String())
		}
	})
	t.Run("starting waits for the next change", func(t *testing.T) {
		f := newFixture(t)
		pr := realHolds(t, f.nc)
		ph := pendingHolds{Holds: pr.h, pending: make(chan struct{}, 1)}
		done, seen := runStopCase(t, f, pr, ph, nil, "starting", func() {
			<-ph.pending
			if pr.td.stopCount() != 0 {
				t.Error("TC-1229-39(c) a starting row was stopped")
			}
			// The start finishes; a hold released elsewhere is the change.
			if _, err := pr.db.Exec(`UPDATE runner_pool_reservations SET phase = 'started'`); err != nil {
				t.Error(err)
			}
			_, _ = pr.h.HoldForBMC(f.ctx, "elsewhere", "other-job")
			pr.h.Release("other-job")
		})
		if done.Status != jobs.StatusSucceeded || seen.pushes != 1 || seen.stops != 1 {
			t.Errorf("TC-1229-39(c) starting: job %s %q, %d pushes after %d stops", done.Status, done.Error, seen.pushes, seen.stops)
		}
	})
}

// TC-1229-39 (d): a stop whose end cannot be confirmed fails the change, and
// nothing is pushed.
func TestConfigure_TC1229_39d_Unconfirmable(t *testing.T) {
	for _, code := range []runnerstart.Code{runnerstart.CodeCleanupUnresolved, runnerstart.CodeAgentUnavailable, runnerstart.CodeUnsupported} {
		t.Run(string(code), func(t *testing.T) {
			f := newFixture(t)
			pr := realHolds(t, f.nc)
			pr.td.answer = func() (runnerstart.TeardownResult, error) {
				return runnerstart.TeardownResult{}, &runnerstart.Refusal{Code: code, CorrelationID: "corr-9"}
			}
			var buf syncBuf
			done, seen := runStopCase(t, f, pr, pr.h, slog.New(slog.NewTextHandler(&buf, nil)), "started", nil)
			var attempt string
			_ = pr.db.QueryRow(`SELECT attempt_id FROM runner_pool_reservations WHERE node_id = 'host-1'`).Scan(&attempt)
			ref := attempt // the reference the row keeps for this code
			if code == runnerstart.CodeCleanupUnresolved {
				ref = "corr-9"
			}
			want := "The CI job on host-1 could not be confirmed stopped (reference " + ref + "); nothing was changed. Try again, or resolve it on the runner pool's page."
			if done.Status != jobs.StatusFailed || !strings.Contains(done.Error, want) || seen.pushes != 0 {
				t.Errorf("TC-1229-39(d) %s: job %s %q, %d pushes", code, done.Status, done.Error, seen.pushes)
			}
			if !strings.Contains(buf.String(), "event=bmc.stop_ci_job_refused") || !strings.Contains(buf.String(), "level=WARN") ||
				!strings.Contains(buf.String(), "node_id=host-1") {
				t.Errorf("TC-1229-39(d) %s: log %s", code, buf.String())
			}
			if len(pr.h.Held()) != 0 {
				t.Errorf("TC-1229-39(h) held after a stop failure: %v", pr.h.Held())
			}
		})
	}
}

// TC-1229-39 (f): a board still unfreed when the step's bound passes fails
// the step, and nothing is pushed. The bound is the step's context: an
// expired one stands in for the fake clock past 10 minutes.
func TestConfigure_TC1229_39f_StopTimesOut(t *testing.T) {
	f := newFixture(t)
	pr := realHolds(t, f.nc)
	pr.td.gate = make(chan struct{}) // Stop never answers
	poolRow(t, pr.db, "host-1", "started")
	ctx, cancel := context.WithTimeout(f.ctx, 100*time.Millisecond)
	defer cancel()
	sc := stepCtx(ctx, f.nc, ConfigureSpec{Kind: "mock", HostNodeID: "host-1", Config: json.RawMessage(`{}`), ConfigHash: "h"})
	sc.JobID = "bmc-job"
	_, err := configureStopCIJob(pr.h, nil)(sc)
	want := "The CI job on host-1 did not stop within 10 minutes; nothing was changed"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("TC-1229-39(f) %v, want %q", err, want)
	}
	close(pr.td.gate) // let the stop's cleanup job end
	pr.runner.Wait()
}

// syncBuf is a goroutine-safe log buffer.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// failingStop is a PoolHolds whose StopJobs fails with a store error.
type failingStop struct{ PoolHolds }

var errStopStore = errors.New("runnerpools: ledger: database is locked")

func (failingStop) Changed() <-chan struct{} { return make(chan struct{}) }
func (failingStop) StopJobs(context.Context, string, string) (runnerpools.StopOutcome, error) {
	return runnerpools.StopOutcome{}, errStopStore
}

// F-1229-59: a stop_ci_job read failure is the owner's sentence alone in the
// job error; the store error goes to the log at ERROR with the job and node.
func TestConfigure_F1229_59_StopUnreadKeepsTheCauseInTheLog(t *testing.T) {
	var buf syncBuf
	sc := stepCtx(context.Background(), nil, ConfigureSpec{Kind: "mock", HostNodeID: "host-1", Config: json.RawMessage(`{}`), ConfigHash: "h"})
	sc.JobID = "bmc-job"
	_, err := configureStopCIJob(failingStop{}, slog.New(slog.NewTextHandler(&buf, nil)))(sc)
	want := "The control plane could not stop the CI job on host-1; nothing was changed. Try again."
	if err == nil || err.Error() != want {
		t.Errorf("F-1229-59 job error %v, want exactly %q", err, want)
	}
	log := buf.String()
	for _, f := range []string{"level=ERROR", "event=bmc.stop_ci_job_failed", "job_id=bmc-job", "node_id=host-1", "database is locked"} {
		if !strings.Contains(log, f) {
			t.Errorf("F-1229-59 log %q lacks %q", log, f)
		}
	}
}
