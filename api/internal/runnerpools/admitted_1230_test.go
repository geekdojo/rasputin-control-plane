package runnerpools

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// startingRow is a row of a's pool on node, starting under job.
func (r *rig) startingRow(a *apps.App, node, job string) string {
	r.t.Helper()
	id := r.row(a, node, proto.RunnerPoolPhaseStarting, false, "", "")
	if _, err := r.store.db.Exec(`UPDATE runner_pool_reservations SET job_id = ? WHERE attempt_id = ?`, job, id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

var sentenceRE = regexp.MustCompile(`^[A-Z][^\n]*\.$`)

// TC-1230-19: Admitted on the real SQLLedger.
func TestLedger_TC1230_19_Admitted(t *testing.T) {
	ctx := context.Background()
	t.Run("starting under J moves to admitted", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		p := r.poolOf(a, 4, armNodeA)
		id := r.startingRow(a, armNodeA, "J")
		before := r.seq()
		if err := r.led.Admitted(ctx, p.ID, id, "J"); err != nil {
			t.Fatal(err)
		}
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseAdmitted || row.JobID != "J" || r.seq() != before+1 {
			t.Errorf("row %+v, seq %d→%d", row, before, r.seq())
		}
		if ev := r.log.events("runnerpools.admitted"); len(ev) != 1 {
			t.Errorf("%d admitted records", len(ev))
		}
	})
	t.Run("a held board finishes held", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		p := r.poolOf(a, 4, armNodeA)
		r.hold(HoldUpdate, "update-job", armNodeA)
		id := r.startingRow(a, armNodeA, "J")
		err := r.led.Admitted(ctx, p.ID, id, "J")
		var ref *runnerstart.Refusal
		if !errors.As(err, &ref) || ref.Code != RefusalHeld || !sentenceRE.MatchString(ref.Message) {
			t.Fatalf("Admitted = %v, want a held refusal with a sentence", err)
		}
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseStartRefused || row.RefusalCode != "held" {
			t.Errorf("row %+v", row)
		}
		recs := r.log.events("runnerpools.start_refused")
		if len(recs) != 1 || attrsOf(recs[0])["refusal_code"] != "held" {
			t.Errorf("start_refused records %d", len(recs))
		}
	})
	t.Run("a moved generation finishes stale_generation", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		p := r.poolOf(a, 4, armNodeA)
		id := r.startingRow(a, armNodeA, "J")
		if _, err := r.store.SetMaxRunning(ctx, a.ID, 5, time.Now()); err != nil {
			t.Fatal(err)
		}
		err := r.led.Admitted(ctx, p.ID, id, "J")
		var ref *runnerstart.Refusal
		if !errors.As(err, &ref) || ref.Code != RefusalStaleGeneration || !sentenceRE.MatchString(ref.Message) {
			t.Fatalf("Admitted = %v", err)
		}
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseStartRefused || row.RefusalCode != string(RefusalStaleGeneration) {
			t.Errorf("row %+v", row)
		}
	})
	for _, c := range []struct {
		name  string
		phase string
		job   string
		want  error
	}{
		{"job K", proto.RunnerPoolPhaseStarting, "K", ErrPastStarting},
		{"a reserved row", proto.RunnerPoolPhaseReserved, "J", ErrPastStarting},
		{"a started row", proto.RunnerPoolPhaseStarted, "J", ErrPastStarting},
	} {
		t.Run(c.name+" is refused with no change", func(t *testing.T) {
			r := newRig(t)
			a := r.install(poolTileT)
			p := r.poolOf(a, 4, armNodeA)
			id := r.startingRow(a, armNodeA, "J")
			r.set(id, "phase", c.phase)
			before := r.seq()
			if err := r.led.Admitted(ctx, p.ID, id, c.job); !errors.Is(err, c.want) {
				t.Errorf("Admitted = %v, want %v", err, c.want)
			}
			if row, _ := r.get(id); row.Phase != c.phase || r.seq() != before {
				t.Errorf("row %+v, seq %d→%d", row, before, r.seq())
			}
		})
	}
	t.Run("no row", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		p := r.poolOf(a, 4, armNodeA)
		if err := r.led.Admitted(ctx, p.ID, "01HZZZZZZZZZZZZZZZZZZZZZZZ", "J"); !errors.Is(err, ErrNoReservation) {
			t.Errorf("Admitted = %v", err)
		}
	})
}

// TC-1230-20: an admitted row is owned by the start job.
func TestLedger_TC1230_20_AdmittedOwnedByTheStartJob(t *testing.T) {
	ctx := context.Background()
	admitted := func(t *testing.T) (*rig, *apps.App, Pool, string) {
		t.Helper()
		r := newRig(t)
		a := r.install(poolTileT)
		r.live(armNodeA, armNodeB)
		p := r.poolOf(a, 4, armNodeA, armNodeB)
		id := r.startingRow(a, armNodeA, "J")
		if err := r.led.Admitted(ctx, p.ID, id, "J"); err != nil {
			t.Fatal(err)
		}
		return r, a, p, id
	}
	t.Run("BeginStart answers already starting", func(t *testing.T) {
		r, _, p, id := admitted(t)
		if _, err := r.led.BeginStart(ctx, p.ID, id, "K"); !errors.Is(err, ErrAlreadyStarting) {
			t.Errorf("BeginStart = %v", err)
		}
	})
	t.Run("Release answers starting and creates no job", func(t *testing.T) {
		r, _, p, id := admitted(t)
		jobsBefore := r.jobCount()
		if _, err := r.cleanup.Release(ctx, p.ID, id); !errors.Is(err, ErrAlreadyStarting) {
			t.Errorf("Release = %v", err)
		}
		if r.jobCount() != jobsBefore {
			t.Error("Release created a job")
		}
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseAdmitted {
			t.Errorf("row %+v", row)
		}
	})
	t.Run("a hold's stop answers pending, and the board's job runs", func(t *testing.T) {
		r, _, _, _ := admitted(t)
		out, err := r.holds.StopJobs(ctx, armNodeA, "update-job")
		if err != nil || !out.Pending || r.jobCount() != 0 {
			t.Errorf("StopJobs = %+v, %v, %d jobs", out, err, r.jobCount())
		}
		if use := r.hold(HoldUpdate, "update-job", armNodeA); !use[armNodeA].JobRunning() {
			t.Errorf("BoardUse %+v: JobRunning is false", use[armNodeA])
		}
	})
	t.Run("FinishStart moves it to started", func(t *testing.T) {
		r, _, _, id := admitted(t)
		if err := r.led.FinishStart(ctx, id, &runnerstart.Result{RunnerID: 7, ScaleSetID: 3}, nil); err != nil {
			t.Fatal(err)
		}
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseStarted || row.RunnerID != 7 || row.ScaleSetID != 3 {
			t.Errorf("row %+v", row)
		}
	})
	t.Run("ReconcileStarts finishes it job_failed for a dead job", func(t *testing.T) {
		r, _, _, id := admitted(t)
		r.svc.d.JobStatus = r.jstat // J is absent: its job is gone
		if err := r.svc.ReconcileStarts(ctx); err != nil {
			t.Fatal(err)
		}
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseStartRefused || row.RefusalCode != CodeJobFailed {
			t.Errorf("row %+v", row)
		}
	})
	t.Run("OnTerminal finishes it job_failed", func(t *testing.T) {
		r, _, _, id := admitted(t)
		r.svc.StartWorkflow().OnTerminal(ctx, "J", false, "")
		if row, _ := r.get(id); row.Phase != proto.RunnerPoolPhaseStartRefused || row.RefusalCode != CodeJobFailed {
			t.Errorf("row %+v", row)
		}
	})
	t.Run("Eligible counts it once", func(t *testing.T) {
		r, a, _, _ := admitted(t)
		n, excl, err := r.svc.Eligible(ctx, r.settings(a))
		if err != nil || n != 2 || len(r.rowsOf(a)) != 1 {
			t.Errorf("Eligible %d, %v, %v; want 2 with one row", n, excl, err)
		}
	})
}
