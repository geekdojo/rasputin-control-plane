package runnerpools

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Part B of geekdojo/geekdojo-brain#1229: the release, retire and stop jobs,
// resubmission, exits and recovery, over the real ledger with a fake
// Teardown and a fake job runner whose jobs the tests run by hand.

// cleanupRig is a rig with one app, a pool of armNodeA and armNodeB at limit
// 4, both live.
func cleanupRig(t *testing.T) (*rig, *apps.App, Pool) {
	t.Helper()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	return r, a, r.poolOf(a, 4, armNodeA, armNodeB)
}

// TC-1229-17: the release phase table.
func TestCleanup_TC1229_17_Release(t *testing.T) {
	ctx := context.Background()
	t.Run("starting", func(t *testing.T) {
		r, a, p := cleanupRig(t)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseStarting, false, "", "")
		seq := r.seq()
		_, err := r.svc.Release(ctx, callerOf(a), p.ID, id)
		if codeOf(err) != proto.RunnerPoolStarting {
			t.Errorf("TC-1229-17 starting: %v", err)
		}
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseStarting || r.seq() != seq || r.jobCount() != 0 {
			t.Errorf("TC-1229-17 starting row changed: %+v", row)
		}
	})
	t.Run("reserved", func(t *testing.T) {
		r, a, p := cleanupRig(t)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseReserved, false, "", "")
		seq := r.seq()
		rep, err := r.svc.Release(ctx, callerOf(a), p.ID, id)
		if _, ok := r.get(id); err != nil || ok || rep.Seq != seq+1 || r.seq() != seq+1 || r.jobCount() != 0 {
			t.Errorf("TC-1229-17 reserved: %+v, %v, row left %v, %d jobs", rep, err, ok, r.jobCount())
		}
	})
	for _, phase := range []string{proto.RunnerPoolPhaseStartRefused, proto.RunnerPoolPhaseStarted, proto.RunnerPoolPhaseExited} {
		t.Run(phase, func(t *testing.T) {
			r, a, p := cleanupRig(t)
			id := r.row(a, armNodeA, phase, false, "", "")
			seq := r.seq()
			rep, err := r.svc.Release(ctx, callerOf(a), p.ID, id)
			row, _ := r.get(id)
			if err != nil || rep.Code != proto.RunnerPoolOK || rep.Seq != seq+1 || row.Phase != proto.RunnerPoolPhaseReleasing {
				t.Fatalf("TC-1229-17 %s: %+v, %v, row %+v", phase, rep, err, row)
			}
			// The job ID was bound before the job existed: it is the one
			// the runner created, and its kind is the release job.
			if row.CleanupJobID == "" || row.CleanupJobID != r.lastJob() || r.jobs.kinds[len(r.jobs.kinds)-1] != ReleaseKind {
				t.Errorf("TC-1229-17 %s: cleanup_job_id %q, jobs %v %v", phase, row.CleanupJobID, r.jobs.created, r.jobs.kinds)
			}
		})
	}
	for name, c := range map[string]struct {
		phase string
		clean bool
	}{"releasing": {proto.RunnerPoolPhaseReleasing, false}, "releasing freed": {proto.RunnerPoolPhaseReleasing, true},
		"retiring": {proto.RunnerPoolPhaseRetiring, false}} {
		t.Run(name, func(t *testing.T) {
			r, a, p := cleanupRig(t)
			id := r.row(a, armNodeA, c.phase, c.clean, "", "")
			before, _ := r.get(id)
			seq := r.seq()
			rep, err := r.svc.Release(ctx, callerOf(a), p.ID, id)
			after, _ := r.get(id)
			if err != nil || rep.Code != proto.RunnerPoolOK || r.seq() != seq || after != before || r.jobCount() != 0 {
				t.Errorf("TC-1229-17 %s: %+v, %v; row %+v → %+v, %d jobs", name, rep, err, before, after, r.jobCount())
			}
		})
	}
	t.Run("no row, another pool's row", func(t *testing.T) {
		r, a, p := cleanupRig(t)
		b := r.install(poolTileT)
		r.poolOf(b, 2, armNodeB)
		other := r.row(b, armNodeB, proto.RunnerPoolPhaseStarted, false, "", "")
		for _, id := range []string{other, "01JZZZZZZZZZZZZZZZZZZZZZZZ"} {
			if _, err := r.svc.Release(ctx, callerOf(a), p.ID, id); codeOf(err) != proto.RunnerPoolNotFound {
				t.Errorf("TC-1229-17 %s: %v, want not_found", id, err)
			}
		}
		if row, ok := r.get(other); !ok || row.Phase != proto.RunnerPoolPhaseStarted || r.jobCount() != 0 {
			t.Errorf("TC-1229-17 the other pool's row changed: %+v", row)
		}
	})
}

// TC-1229-18: the retire phase table.
func TestCleanup_TC1229_18_Retire(t *testing.T) {
	ctx := context.Background()
	r, a, p := cleanupRig(t)
	id := r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
	rep, err := r.svc.Retire(ctx, callerOf(a), p.ID, id)
	row, _ := r.get(id)
	if err != nil || rep.Code != proto.RunnerPoolOK || row.Phase != proto.RunnerPoolPhaseRetiring || row.CleanupJobID != r.lastJob() ||
		r.jobs.kinds[len(r.jobs.kinds)-1] != RetireKind {
		t.Fatalf("TC-1229-18 started: %+v, %v, row %+v", rep, err, row)
	}
	jobsBefore := r.jobCount()
	if rep, err := r.svc.Retire(ctx, callerOf(a), p.ID, id); err != nil || rep.Code != proto.RunnerPoolOK || r.jobCount() != jobsBefore {
		t.Errorf("TC-1229-18 retiring: %+v, %v", rep, err)
	}
	for _, phase := range []string{proto.RunnerPoolPhaseReserved, proto.RunnerPoolPhaseStarting, proto.RunnerPoolPhaseStartRefused,
		proto.RunnerPoolPhaseExited, proto.RunnerPoolPhaseReleasing} {
		other := r.row(a, armNodeB, phase, false, "", "")
		_, err := r.svc.Retire(ctx, callerOf(a), p.ID, other)
		var ref *Refusal
		if !errors.As(err, &ref) || ref.Code != proto.RunnerPoolConflict || ref.Message != "Only a started runner can be retired." {
			t.Errorf("TC-1229-18 %s: %v", phase, err)
		}
		if row, _ := r.get(other); row.Phase != phase {
			t.Errorf("TC-1229-18 %s row moved to %s", phase, row.Phase)
		}
		r.set(other, "node_clean", 1)
	}
	if _, err := r.svc.Retire(ctx, callerOf(a), p.ID, "01JZZZZZZZZZZZZZZZZZZZZZZZ"); codeOf(err) != proto.RunnerPoolNotFound {
		t.Errorf("TC-1229-18 no row: %v", err)
	}
}

// bound makes a row in phase on armNodeA with runner 7 and cleanup job J
// bound: what Release or Retire leaves for the job.
func bound(r *rig, a *apps.App, phase string, clean bool, code string) string {
	id := r.row(a, armNodeA, phase, clean, code, "")
	r.set(id, "runner_id", 7)
	r.set(id, "cleanup_job_id", "J")
	return id
}

var (
	tdCleanRemoved = tdAnswer{res: runnerstart.TeardownResult{NodeClean: true, RegistrationRemoved: true}}
	tdCleanBusy    = tdAnswer{res: runnerstart.TeardownResult{NodeClean: true, RegistrationBusy: true}}
	tdCleanGitHub  = tdAnswer{res: runnerstart.TeardownResult{NodeClean: true}, err: &runnerstart.Refusal{Code: runnerstart.CodeGitHubUnavailable}}
	tdBusy         = tdAnswer{res: runnerstart.TeardownResult{RegistrationBusy: true}}
)

func tdRefused(code runnerstart.Code, corr string) tdAnswer {
	return tdAnswer{err: &runnerstart.Refusal{Code: code, CorrelationID: corr}}
}

// TC-1229-36: how the release and retire jobs settle their row (items 3,
// 6, 8 and 9; F-1229-25).
func TestCleanup_TC1229_36_Settle(t *testing.T) {
	type want struct {
		gone  bool
		phase string
		clean bool
		code  string
		corr  string
		calls []string
	}
	for name, c := range map[string]struct {
		phase    string
		clean    bool
		noRunner bool
		op       string
		answers  []tdAnswer
		want     want
	}{
		"NodeClean, removed": {phase: proto.RunnerPoolPhaseReleasing, op: "Release", answers: []tdAnswer{tdCleanRemoved},
			want: want{gone: true, calls: []string{"Release"}}},
		"no runner ID": {phase: proto.RunnerPoolPhaseReleasing, noRunner: true, op: "Release",
			answers: []tdAnswer{{res: runnerstart.TeardownResult{NodeClean: true}}}, want: want{gone: true, calls: []string{"Release"}}},
		"NodeClean, then busy": {phase: proto.RunnerPoolPhaseReleasing, op: "Release", answers: []tdAnswer{tdCleanBusy},
			want: want{phase: proto.RunnerPoolPhaseReleasing, clean: true, code: CodeRegistrationBusy, calls: []string{"Release"}}},
		"NodeClean, GitHub failure": {phase: proto.RunnerPoolPhaseReleasing, op: "Release", answers: []tdAnswer{tdCleanGitHub},
			want: want{phase: proto.RunnerPoolPhaseReleasing, clean: true, code: CodeGitHubUnavailable, calls: []string{"Release"}}},
		"Release conflict": {phase: proto.RunnerPoolPhaseReleasing, op: "Release", answers: []tdAnswer{tdRefused(runnerstart.CodeConflict, "")},
			want: want{phase: proto.RunnerPoolPhaseReleasing, code: CodeConflict, calls: []string{"Release"}}},
		"cleanup unresolved": {phase: proto.RunnerPoolPhaseReleasing, op: "Release",
			answers: []tdAnswer{tdRefused(runnerstart.CodeCleanupUnresolved, "corr-n")},
			want:    want{phase: proto.RunnerPoolPhaseReleasing, code: CodeCleanupUnresolved, corr: "corr-n", calls: []string{"Release"}}},
		"agent unavailable": {phase: proto.RunnerPoolPhaseReleasing, op: "Release", answers: []tdAnswer{tdRefused(runnerstart.CodeAgentUnavailable, "")},
			want: want{phase: proto.RunnerPoolPhaseReleasing, code: CodeAgentUnavailable, calls: []string{"Release"}}},
		"GitHub failure before NodeClean": {phase: proto.RunnerPoolPhaseReleasing, op: "Release",
			answers: []tdAnswer{tdRefused(runnerstart.CodeGitHubUnavailable, "")},
			want:    want{phase: proto.RunnerPoolPhaseReleasing, code: CodeGitHubUnavailable, calls: []string{"Release"}}},
		"unsupported": {phase: proto.RunnerPoolPhaseReleasing, op: "Release", answers: []tdAnswer{tdRefused(runnerstart.CodeUnsupported, "")},
			want: want{phase: proto.RunnerPoolPhaseReleasing, code: CodeAgentUnsupported, calls: []string{"Release"}}},
		"NodeClean with no registration outcome": {phase: proto.RunnerPoolPhaseReleasing, op: "Release",
			answers: []tdAnswer{{res: runnerstart.TeardownResult{NodeClean: true}}},
			want:    want{gone: true, calls: []string{"Release", "RemoveRegistration"}}},
		"node_clean = 1 row": {phase: proto.RunnerPoolPhaseReleasing, clean: true, op: "RemoveRegistration",
			answers: []tdAnswer{{res: runnerstart.TeardownResult{RegistrationRemoved: true}}}, want: want{gone: true, calls: []string{"RemoveRegistration"}}},
		"Retire conflict": {phase: proto.RunnerPoolPhaseRetiring, op: "Retire", answers: []tdAnswer{tdRefused(runnerstart.CodeConflict, "")},
			want: want{phase: proto.RunnerPoolPhaseStarted, code: CodeConflict, calls: []string{"Retire"}}},
		"Retire NodeClean, removed": {phase: proto.RunnerPoolPhaseRetiring, op: "Retire", answers: []tdAnswer{tdCleanRemoved},
			want: want{gone: true, calls: []string{"Retire"}}},
		"Retire NodeClean, busy": {phase: proto.RunnerPoolPhaseRetiring, op: "Retire", answers: []tdAnswer{tdCleanBusy},
			want: want{phase: proto.RunnerPoolPhaseReleasing, clean: true, code: CodeRegistrationBusy, calls: []string{"Retire"}}},
		"Retire NodeClean, GitHub failure": {phase: proto.RunnerPoolPhaseRetiring, op: "Retire", answers: []tdAnswer{tdCleanGitHub},
			want: want{phase: proto.RunnerPoolPhaseReleasing, clean: true, code: CodeGitHubUnavailable, calls: []string{"Retire"}}},
		"Retire cleanup unresolved": {phase: proto.RunnerPoolPhaseRetiring, op: "Retire",
			answers: []tdAnswer{tdRefused(runnerstart.CodeCleanupUnresolved, "corr-r")},
			want:    want{phase: proto.RunnerPoolPhaseRetiring, code: CodeCleanupUnresolved, corr: "corr-r", calls: []string{"Retire"}}},
	} {
		t.Run(name, func(t *testing.T) {
			r, a, _ := cleanupRig(t)
			id := bound(r, a, c.phase, c.clean, "")
			if c.noRunner {
				r.set(id, "runner_id", 0)
			}
			r.td.on(c.op, c.answers...)
			seq := r.seq()
			r.runJob("J", id)
			row, ok := r.get(id)
			if c.want.gone {
				if ok || r.seq() != seq+1 {
					t.Errorf("TC-1229-36 %s: row kept %+v, seq %d→%d", name, row, seq, r.seq())
				}
			} else if !ok || row.Phase != c.want.phase || row.NodeClean != c.want.clean || row.RefusalCode != c.want.code ||
				row.CorrelationID != c.want.corr {
				t.Errorf("TC-1229-36 %s: row %+v (exists %v)", name, row, ok)
			}
			if got := r.td.callLog(); !slices.Equal(got, c.want.calls) {
				t.Errorf("TC-1229-36 %s: teardown calls %v, want %v", name, got, c.want.calls)
			}
			for _, req := range r.td.reqs {
				want := int64(7)
				if c.noRunner {
					want = 0
				}
				if req.RunnerID != want || req.AttemptID != id || req.CorrelationID != id || req.NodeID != armNodeA {
					t.Errorf("TC-1229-36 %s: request %+v", name, req)
				}
			}
		})
	}
	t.Run("start_refused is released with its runner", func(t *testing.T) {
		r, a, p := cleanupRig(t)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseStartRefused, false, "cleanup_failed", "")
		r.set(id, "runner_id", 9)
		if _, err := r.svc.Release(context.Background(), callerOf(a), p.ID, id); err != nil {
			t.Fatal(err)
		}
		r.runJob(r.lastJob(), id)
		if len(r.td.reqs) != 1 || r.td.reqs[0].RunnerID != 9 || r.td.calls[0] != "Release" {
			t.Errorf("TC-1229-36 start_refused: %v %+v", r.td.calls, r.td.reqs)
		}
	})
	t.Run("another job bound", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		id := bound(r, a, proto.RunnerPoolPhaseReleasing, false, "")
		r.runJob("other", id)
		if _, ok := r.get(id); !ok || len(r.td.callLog()) != 0 {
			t.Errorf("TC-1229-36 a job that is not bound acted: %v", r.td.callLog())
		}
	})
	t.Run("a crash before commit leaves it retiring", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		id := bound(r, a, proto.RunnerPoolPhaseRetiring, false, "")
		unlock := r.lockDB()
		r.td.on("Retire", tdCleanBusy)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := r.cleanup.teardown(ctx, "J", id)
		cancel()
		unlock()
		if row, _ := r.get(id); err == nil || row.Phase != proto.RunnerPoolPhaseRetiring || row.NodeClean {
			t.Errorf("TC-1229-36 crash: %v, row %+v", err, row)
		}
	})
	t.Run("logs", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		id := bound(r, a, proto.RunnerPoolPhaseReleasing, false, "")
		r.td.on("Release", tdCleanBusy)
		r.runJob("J", id)
		kept := r.log.events("runnerpools.kept")
		if len(kept) != 2 || kept[1].Level != slog.LevelWarn || attrsOf(kept[1])["runner_id"] != "7" ||
			attrsOf(kept[1])["refusal_code"] != CodeRegistrationBusy {
			t.Errorf("TC-1229-27 kept row: %v", r.log.text())
		}
		id2 := r.row(a, armNodeB, proto.RunnerPoolPhaseReleasing, false, "", "")
		r.set(id2, "cleanup_job_id", "K")
		r.td.on("Release", tdRefused(runnerstart.CodeCleanupUnresolved, "corr-z"))
		r.runJob("K", id2)
		un := r.log.events("runnerpools.cleanup_unresolved")
		if len(un) == 0 || un[len(un)-1].Level != slog.LevelError || attrsOf(un[len(un)-1])["correlation_id"] != "corr-z" {
			t.Errorf("TC-1229-27 cleanup_unresolved: %v", r.log.text())
		}
	})
}

// TC-1229-49: Capacity resubmits kept rows whose job has ended, once each,
// and a busy answer writes nothing.
func TestCleanup_TC1229_49_CapacityResubmits(t *testing.T) {
	ctx := context.Background()
	r, a, _ := cleanupRig(t)
	running := r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, true, CodeRegistrationBusy, "")
	ended := r.row(a, armNodeB, proto.RunnerPoolPhaseReleasing, true, CodeGitHubUnavailable, "")
	for _, id := range []string{running, ended} {
		r.set(id, "runner_id", 7)
	}
	r.set(running, "cleanup_job_id", "JR")
	r.set(ended, "cleanup_job_id", "JE")
	r.jstat.set("JR", jobs.StatusRunning)
	r.jstat.set("JE", jobs.StatusFailed)
	r.td.on("RemoveRegistration", tdBusy)
	before, _ := r.get(ended)
	seq := r.seq()
	woke := r.store.note.changed()
	for i := 0; i < 3; i++ {
		if _, err := r.svc.Capacity(ctx, callerOf(a)); err != nil {
			t.Fatal(err)
		}
		// The bound job runs, and GitHub still counts the runner.
		if j := r.lastJob(); j != "" {
			r.runJob(j, ended)
		}
	}
	if r.jobCount() != 3 || slices.Contains(r.jobs.specs, `{"attemptId":"`+running+`"}`) {
		t.Errorf("TC-1229-49 jobs %v (%d), want one per Capacity for the ended row only", r.jobs.specs, r.jobCount())
	}
	after, _ := r.get(ended)
	after.CleanupJobID = before.CleanupJobID
	var updated int64
	if err := r.store.db.QueryRow(`SELECT updated_at FROM runner_pool_reservations WHERE attempt_id = ?`, ended).Scan(&updated); err != nil {
		t.Fatal(err)
	}
	if after != before || r.seq() != seq || updated != 1 {
		t.Errorf("TC-1229-49 the busy answers wrote: %+v → %+v, seq %d→%d, updated_at %d", before, after, seq, r.seq(), updated)
	}
	select {
	case <-woke:
		t.Error("TC-1229-49 a busy answer woke a List")
	default:
	}
	if n := len(r.log.events("runnerpools.kept")); n != 0 {
		t.Errorf("TC-1229-27 a RegistrationBusy resubmission logged: %v", r.log.text())
	}
	r.td.on("RemoveRegistration", tdAnswer{res: runnerstart.TeardownResult{RegistrationRemoved: true}})
	if _, err := r.svc.Capacity(ctx, callerOf(a)); err != nil {
		t.Fatal(err)
	}
	r.runJob(r.lastJob(), ended)
	if _, ok := r.get(ended); ok || r.seq() != seq+1 {
		t.Errorf("TC-1229-49 removed: row kept %v, seq %d→%d", ok, seq, r.seq())
	}
}

// exitEvent is node's exit event for attempt of pool.
func exitEvent(t *testing.T, node, pool, attempt string, code int) (string, []byte) {
	t.Helper()
	b, err := json.Marshal(proto.RunnerWorkerExited{Version: proto.RunnerWorkerOpVersion, NodeID: node, CorrelationID: attempt,
		Scope: proto.RunnerWorkerScope{PoolID: pool, Generation: 1, AttemptID: attempt},
		Exit:  proto.RunnerWorkerExit{ExitCode: code, OOMKilled: true, RefusalReason: "oom"}})
	if err != nil {
		t.Fatal(err)
	}
	return "rasputin.node." + node + ".evt." + proto.RunnerWorkerExitedEvent, b
}

func exitFactsOf(t *testing.T, r *rig, id string) (int, bool, string) {
	t.Helper()
	var code int
	var oom bool
	var reason string
	if err := r.store.db.QueryRow(`SELECT COALESCE(exit_code, -1), oom_killed, refusal_reason FROM runner_pool_reservations WHERE attempt_id = ?`, id).
		Scan(&code, &oom, &reason); err != nil {
		t.Fatal(err)
	}
	return code, oom, reason
}

// TC-1229-22: worker exits (item 1).
func TestCleanup_TC1229_22_Exits(t *testing.T) {
	ctx := context.Background()
	r, a, p := cleanupRig(t)
	id := r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
	seq := r.seq()
	subj, body := exitEvent(t, armNodeA, p.ID, id, 137)
	r.cleanup.OnExit(ctx, subj, body)
	row, _ := r.get(id)
	if code, oom, reason := exitFactsOf(t, r, id); row.Phase != proto.RunnerPoolPhaseExited || code != 137 || !oom || reason != "oom" || r.seq() != seq+1 {
		t.Errorf("TC-1229-22 started: %+v, facts %d %v %q, seq %d→%d", row, code, oom, reason, seq, r.seq())
	}
	for _, phase := range []string{proto.RunnerPoolPhaseReleasing, proto.RunnerPoolPhaseRetiring} {
		r.set(id, "phase", phase)
		subj, body := exitEvent(t, armNodeA, p.ID, id, 3)
		r.cleanup.OnExit(ctx, subj, body)
		row, _ := r.get(id)
		if code, _, _ := exitFactsOf(t, r, id); row.Phase != phase || code != 3 {
			t.Errorf("TC-1229-22 %s: phase %s, exit %d", phase, row.Phase, code)
		}
	}
	// A body naming another node is refused by DecodeExited; an unknown
	// attempt changes nothing and logs DEBUG.
	seq = r.seq()
	_, other := exitEvent(t, armNodeB, p.ID, id, 1)
	r.cleanup.OnExit(ctx, subj, other)
	us, ub := exitEvent(t, armNodeA, p.ID, "01JZZZZZZZZZZZZZZZZZZZZZZZ", 1)
	r.cleanup.OnExit(ctx, us, ub)
	if r.seq() != seq {
		t.Errorf("TC-1229-22 a refused or unknown exit changed the ledger")
	}
	unknown := r.log.events("runnerpools.exit_unknown")
	if len(unknown) != 2 || unknown[0].Level != slog.LevelDebug || unknown[1].Level != slog.LevelDebug {
		t.Errorf("TC-1229-27 unknown exits: %v", r.log.text())
	}
}

// TC-1229-50: a release conflict is resubmitted on its exit (item 6).
func TestCleanup_TC1229_50_ConflictOnExit(t *testing.T) {
	ctx := context.Background()
	r, a, p := cleanupRig(t)
	conflict := r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, false, CodeConflict, "")
	r.set(conflict, "cleanup_job_id", "J1")
	r.jstat.set("J1", jobs.StatusSucceeded)
	subj, body := exitEvent(t, armNodeA, p.ID, conflict, 0)
	r.cleanup.OnExit(ctx, subj, body)
	row, _ := r.get(conflict)
	if code, _, _ := exitFactsOf(t, r, conflict); r.jobCount() != 1 || row.CleanupJobID != r.lastJob() || code != 0 {
		t.Errorf("TC-1229-50 conflict: %d jobs, row %+v", r.jobCount(), row)
	}
	// A row without conflict, whose job is in flight, gets no extra job.
	inflight := r.row(a, armNodeB, proto.RunnerPoolPhaseReleasing, false, "", "")
	r.set(inflight, "cleanup_job_id", "J2")
	r.jstat.set("J2", jobs.StatusRunning)
	subj, body = exitEvent(t, armNodeB, p.ID, inflight, 0)
	r.cleanup.OnExit(ctx, subj, body)
	if r.jobCount() != 1 {
		t.Errorf("TC-1229-50 an in-flight row got a job: %d", r.jobCount())
	}
	// A conflict row with stop_requested is resubmitted at once, by the
	// stop, without waiting for the exit.
	r.set(conflict, "node_clean", 1)
	stop := r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, false, CodeConflict, "")
	r.set(stop, "cleanup_job_id", "J3")
	r.jstat.set("J3", jobs.StatusSucceeded)
	if _, err := r.cleanup.StopJobs(ctx, armNodeA, "bmc-job"); err != nil {
		t.Fatal(err)
	}
	row, _ = r.get(stop)
	if !row.StopRequested || r.jobCount() != 2 || row.CleanupJobID != r.lastJob() {
		t.Errorf("TC-1229-50 stop_requested conflict: %+v, %d jobs", row, r.jobCount())
	}
	r.td.on("Stop", tdCleanRemoved)
	r.runJob(row.CleanupJobID, stop)
	if calls := r.td.callLog(); !slices.Equal(calls, []string{"Stop"}) {
		t.Errorf("TC-1229-50 the stop's job called %v", calls)
	}
}

// TC-1229-64 (the runnerpools half), TC-1229-39 (c): StopJobs, the one stop
// path, by phase.
func TestCleanup_StopJobs(t *testing.T) {
	ctx := context.Background()
	for _, phase := range []string{proto.RunnerPoolPhaseStarted, proto.RunnerPoolPhaseExited, proto.RunnerPoolPhaseStartRefused} {
		r, a, _ := cleanupRig(t)
		id := r.row(a, armNodeA, phase, false, "", "")
		out, err := r.holds.StopJobs(ctx, armNodeA, "update-now")
		row, _ := r.get(id)
		if err != nil || out.Freed || out.Pending || out.Unconfirmable || !row.StopRequested || row.Phase != proto.RunnerPoolPhaseReleasing ||
			row.CleanupJobID != r.lastJob() || r.jobCount() != 1 {
			t.Errorf("TC-1229-64 %s: %+v, %v, row %+v", phase, out, err, row)
		}
		if ev := r.log.events("runnerpools.stop_requested"); len(ev) < 2 || attrsOf(ev[len(ev)-1])["job_id"] != "update-now" ||
			attrsOf(ev[len(ev)-1])["node_id"] != armNodeA || !strings.Contains(attrsOf(ev[len(ev)-1])["attempts"], id) {
			t.Errorf("TC-1229-27 stop_requested: %v", r.log.text())
		}
		r.runJob(row.CleanupJobID, id)
		if calls := r.td.callLog(); !slices.Equal(calls, []string{"Stop"}) {
			t.Errorf("TC-1229-64 %s: the job called %v, want Stop", phase, calls)
		}
	}
	t.Run("releasing, job ended and job running", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseRetiring, false, "", "")
		r.set(id, "cleanup_job_id", "J")
		r.jstat.set("J", jobs.StatusRunning)
		if _, err := r.holds.StopJobs(ctx, armNodeA, "x"); err != nil {
			t.Fatal(err)
		}
		if row, _ := r.get(id); !row.StopRequested || r.jobCount() != 0 || row.CleanupJobID != "J" {
			t.Errorf("TC-1229-64 running job resubmitted: %+v", row)
		}
		r.jstat.set("J", jobs.StatusSucceeded)
		if _, err := r.holds.StopJobs(ctx, armNodeA, "x"); err != nil {
			t.Fatal(err)
		}
		if row, _ := r.get(id); r.jobCount() != 1 || row.CleanupJobID != r.lastJob() || r.jobs.kinds[0] != RetireKind {
			t.Errorf("TC-1229-64 ended job not resubmitted: %+v, %v", row, r.jobs.kinds)
		}
	})
	t.Run("starting, unconfirmable, free", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseStarting, false, "", "")
		seq := r.seq()
		if out, err := r.holds.StopJobs(ctx, armNodeA, "x"); err != nil || !out.Pending || r.seq() != seq || r.jobCount() != 0 {
			t.Errorf("TC-1229-64 starting: %+v, %v", out, err)
		}
		r.set(id, "node_clean", 1)
		for _, code := range []string{CodeCleanupUnresolved, CodeAgentUnavailable, CodeAgentUnsupported} {
			u := r.row(a, armNodeB, proto.RunnerPoolPhaseReleasing, false, code, "corr-u")
			out, err := r.holds.StopJobs(ctx, armNodeB, "x")
			if err != nil || !out.Unconfirmable || out.CorrelationID != "corr-u" || r.jobCount() != 0 {
				t.Errorf("TC-1229-39 (d) %s: %+v, %v", code, out, err)
			}
			r.set(u, "node_clean", 1)
		}
		if out, err := r.holds.StopJobs(ctx, armNodeB, "x"); err != nil || !out.Freed {
			t.Errorf("TC-1229-64 free board: %+v, %v", out, err)
		}
	})
}

// TC-1229-23: recovery on each registration, single-flight (item 2).
func TestCleanup_TC1229_23_Recover(t *testing.T) {
	ctx := context.Background()
	t.Run("Recover", func(t *testing.T) {
		r, a, p := cleanupRig(t)
		exited := r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
		absent := r.row(a, armNodeB, proto.RunnerPoolPhaseStarted, false, "", "")
		r.set(absent, "node_clean", 1) // one unfreed row per board: park it
		running := r.row(a, armNodeB, proto.RunnerPoolPhaseStarted, false, "", "")
		cleanupEnded := r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, true, CodeRegistrationBusy, "")
		r.set(cleanupEnded, "cleanup_job_id", "JE")
		r.jstat.set("JE", jobs.StatusFailed)
		r.td.owned = []proto.RunnerWorkerOwned{
			{Scope: proto.RunnerWorkerScope{PoolID: p.ID, AttemptID: exited}, State: proto.RunnerWorkerOwnedExited, Exit: &proto.RunnerWorkerExit{ExitCode: 2}},
			{Scope: proto.RunnerWorkerScope{PoolID: p.ID, AttemptID: running}, State: proto.RunnerWorkerOwnedRunning},
		}
		if err := r.cleanup.Recover(ctx, armNodeA); err != nil {
			t.Fatal(err)
		}
		if err := r.cleanup.Recover(ctx, armNodeB); err != nil {
			t.Fatal(err)
		}
		for id, want := range map[string]string{exited: proto.RunnerPoolPhaseExited, absent: proto.RunnerPoolPhaseExited,
			running: proto.RunnerPoolPhaseStarted} {
			if row, _ := r.get(id); row.Phase != want {
				t.Errorf("TC-1229-23 %s: %s, want %s", id, row.Phase, want)
			}
		}
		if code, _, _ := exitFactsOf(t, r, exited); code != 2 {
			t.Errorf("TC-1229-23 the listed exit facts: %d", code)
		}
		if row, _ := r.get(cleanupEnded); r.jobCount() != 1 || row.CleanupJobID != r.lastJob() {
			t.Errorf("TC-1229-23 the ended cleanup was not resubmitted: %+v", row)
		}
		// A node with no rows makes no List call.
		lists := r.td.lists
		if err := r.cleanup.Recover(ctx, "arm-h"); err != nil || r.td.lists != lists {
			t.Errorf("TC-1229-23 a node with no rows was asked: %v", err)
		}
	})
	t.Run("a missing list verb warns once per node", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
		r.td.listErr = &runnerstart.Refusal{Code: runnerstart.CodeUnsupported}
		for i := 0; i < 3; i++ {
			if err := r.cleanup.Recover(ctx, armNodeA); err != nil {
				t.Fatal(err)
			}
		}
		if ev := r.log.events("runnerpools.list_unsupported"); len(ev) != 1 || ev[0].Level != slog.LevelWarn {
			t.Errorf("TC-1229-27 missing list verb: %v", r.log.text())
		}
	})
	t.Run("the Recoverer", func(t *testing.T) {
		var calls, live, maxLive atomic.Int32
		var mu sync.Mutex
		var perNode = map[string]int{}
		release := make(chan struct{})
		entered := make(chan struct{}, 16)
		logs := newLogRec()
		rec, err := NewRecoverer(RecovererDeps{Ctx: ctx, Log: logs.logger(), Recover: func(_ context.Context, node string) error {
			n := live.Add(1)
			for {
				m := maxLive.Load()
				if n <= m || maxLive.CompareAndSwap(m, n) {
					break
				}
			}
			calls.Add(1)
			mu.Lock()
			perNode[node]++
			mu.Unlock()
			entered <- struct{}{}
			<-release
			live.Add(-1)
			if node == "bad" {
				return errors.New("node down")
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		x := &proto.Node{ID: "X"}
		rec.OnRegistered(ctx, x) // before Start: nothing
		time.Sleep(20 * time.Millisecond)
		if calls.Load() != 0 {
			t.Fatal("TC-1229-23 a registration before Start ran a recovery")
		}
		rec.Start()
		// OnRegistered returns while its Recover is still blocked on
		// release: a fact, not a wall-clock bound (F-1233-84). The bound
		// only catches an OnRegistered that waits for the Recover.
		returned := make(chan struct{})
		go func() { rec.OnRegistered(ctx, x); close(returned) }() // added
		<-entered
		select {
		case <-returned:
		case <-time.After(10 * time.Second):
			t.Fatal("TC-1229-23 OnRegistered did not return while Recover blocks")
		}
		rec.OnRegistered(ctx, x) // online, during the run
		rec.OnRegistered(ctx, x) // updated, during the run: still one more
		release <- struct{}{}
		<-entered
		release <- struct{}{}
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		if perNode["X"] != 2 || maxLive.Load() != 1 {
			t.Errorf("TC-1229-23 X recovered %d times, %d at once; want 2, 1", perNode["X"], maxLive.Load())
		}
		mu.Unlock()
		rec.OnRegistered(ctx, &proto.Node{ID: "bad"})
		<-entered
		release <- struct{}{}
		time.Sleep(20 * time.Millisecond)
		if ev := logs.events("runnerpools.recover_failed"); len(ev) != 1 || ev[0].Level != slog.LevelWarn || attrsOf(ev[0])["node_id"] != "bad" {
			t.Errorf("TC-1229-23 recover_failed: %v", logs.text())
		}
	})
	t.Run("a registration between the dirty check and the clear still runs", func(t *testing.T) {
		var runs atomic.Int32
		var rec *Recoverer
		var err error
		rec, err = NewRecoverer(RecovererDeps{Ctx: ctx, Log: slog.New(slog.DiscardHandler), Recover: func(context.Context, string) error {
			if runs.Add(1) == 1 {
				// Inject a registration right at the end of the run: it
				// either sets dirty on the live entry or starts a new run.
				go rec.OnRegistered(ctx, &proto.Node{ID: "Y"})
				time.Sleep(5 * time.Millisecond)
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		rec.Start()
		rec.OnRegistered(ctx, &proto.Node{ID: "Y"})
		deadline := time.Now().Add(2 * time.Second)
		for runs.Load() < 2 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if runs.Load() != 2 {
			t.Errorf("TC-1229-23 the injected registration was lost: %d runs", runs.Load())
		}
	})
}

// TC-1229-53: Recover at api start, before agents are admitted.
func TestCleanup_TC1229_53_StartPass(t *testing.T) {
	ctx := context.Background()
	r, a, _ := cleanupRig(t)
	unfreed := r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, false, "", "")
	kept := r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, true, CodeRegistrationBusy, "")
	started := r.row(a, armNodeB, proto.RunnerPoolPhaseStarted, false, "", "")
	for _, id := range []string{unfreed, kept} {
		r.set(id, "cleanup_job_id", "J-"+id)
		r.jstat.set("J-"+id, jobs.StatusFailed)
	}
	r.td.listErr = &runnerstart.Refusal{Code: runnerstart.CodeAgentUnavailable}
	if err := r.cleanup.RecoverAll(ctx); err != nil {
		t.Fatal(err)
	}
	if r.jobCount() != 2 {
		t.Errorf("TC-1229-53 %d jobs, want one per cleanup row", r.jobCount())
	}
	if row, _ := r.get(started); row.Phase != proto.RunnerPoolPhaseStarted {
		t.Errorf("TC-1229-53 a started row changed: %s", row.Phase)
	}
	if len(r.log.events("runnerpools.recover_no_responder")) != 2 || len(r.log.events("runnerpools.recover_failed")) != 0 {
		t.Errorf("TC-1229-53 logs: %v", r.log.text())
	}
	for _, rec := range r.log.events("runnerpools.recover_no_responder") {
		if rec.Level != slog.LevelDebug {
			t.Errorf("TC-1229-27 recover_no_responder at %s", rec.Level)
		}
	}
	// Another List error still resubmits, and logs one WARN.
	for _, id := range []string{unfreed, kept} {
		row, _ := r.get(id)
		r.jstat.set(row.CleanupJobID, jobs.StatusFailed)
	}
	r.td.listErr = errors.New("bus down")
	if err := r.cleanup.RecoverAll(ctx); err != nil {
		t.Fatal(err)
	}
	if r.jobCount() != 4 || len(r.log.events("runnerpools.recover_failed")) != 2 {
		t.Errorf("TC-1229-53 another List error: %d jobs, %v", r.jobCount(), r.log.text())
	}
	// A later registration applies the worker list.
	r.td.listErr = nil
	if err := r.cleanup.Recover(ctx, armNodeB); err != nil {
		t.Fatal(err)
	}
	if row, _ := r.get(started); row.Phase != proto.RunnerPoolPhaseExited {
		t.Errorf("TC-1229-53 the later registration left %s", row.Phase)
	}
}

// TC-1229-51: item 10 across a restart. Every TC-1229-08 state, one with its
// job running; the restart fails that job, then ReconcileStarts and Recover
// run: the count, Eligible and the row set are unchanged, and the failed
// job's row keeps its facts and is resubmitted.
func TestCleanup_TC1229_51_Restart(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	members := append([]string{armNodeA, armNodeB}, rigBoards...)
	r.live(members...)
	r.poolOf(a, 16, members...)
	states := []struct {
		phase, code string
		clean       bool
	}{
		{proto.RunnerPoolPhaseReserved, "", false}, {proto.RunnerPoolPhaseStarted, "", false},
		{proto.RunnerPoolPhaseStartRefused, "", false}, {proto.RunnerPoolPhaseExited, "", false},
		{proto.RunnerPoolPhaseReleasing, "", false}, {proto.RunnerPoolPhaseRetiring, "", false},
		{proto.RunnerPoolPhaseReleasing, CodeCleanupUnresolved, false}, {proto.RunnerPoolPhaseReleasing, CodeRegistrationBusy, true},
		{proto.RunnerPoolPhaseReleasing, CodeGitHubUnavailable, true}, {proto.RunnerPoolPhaseReleasing, CodeConflict, false},
	}
	var releasing string
	next := 0
	for _, st := range states {
		node := armNodeA // a freed row holds no board
		if !st.clean {
			node, next = members[next], next+1
		}
		id := r.row(a, node, st.phase, st.clean, st.code, "")
		if st.phase == proto.RunnerPoolPhaseReleasing && st.code == "" {
			releasing = id
			r.set(id, "cleanup_job_id", "JOB")
			r.jstat.set("JOB", jobs.StatusRunning)
		}
	}
	snapshot := func() ([]resRow, int) {
		rows := r.rowsOf(a)
		for i := range rows {
			rows[i].CleanupJobID = ""
		}
		n, _, err := r.svc.Eligible(ctx, r.settings(a))
		if err != nil {
			t.Fatal(err)
		}
		return rows, n
	}
	beforeRows, beforeN := snapshot()
	// The restart: the process's holds are gone, jobs.Runner.Recover fails
	// the job, then the start pass.
	r.jstat.set("JOB", jobs.StatusFailed)
	if err := r.svc.ReconcileStarts(ctx); err != nil {
		t.Fatal(err)
	}
	r.td.listErr = &runnerstart.Refusal{Code: runnerstart.CodeAgentUnavailable}
	if err := r.cleanup.RecoverAll(ctx); err != nil {
		t.Fatal(err)
	}
	afterRows, afterN := snapshot()
	if beforeN != afterN || len(beforeRows) != len(afterRows) {
		t.Errorf("TC-1229-51 Eligible %d→%d, rows %d→%d", beforeN, afterN, len(beforeRows), len(afterRows))
	}
	for i := range beforeRows {
		if beforeRows[i] != afterRows[i] {
			t.Errorf("TC-1229-51 row changed across the restart: %+v → %+v", beforeRows[i], afterRows[i])
		}
	}
	if row, _ := r.get(releasing); row.CleanupJobID == "JOB" || row.CleanupJobID == "" {
		t.Errorf("TC-1229-51 the failed job's row was not resubmitted: %q", row.CleanupJobID)
	}
}
