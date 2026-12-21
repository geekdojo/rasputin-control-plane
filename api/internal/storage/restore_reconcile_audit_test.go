package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// geekdojo/geekdojo-brain#322, F-322-09: a backup run a person started and
// the restore boot settled gets its outcome in the audit record, after its
// started record.

const manualBy = "acct-manual"

// seedManual is seedCaptured for a run a person started: the job is theirs,
// and its started record is in personal, as the runner writes it.
func (f *reconcileFixture) seedManual(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	started := f.at.Add(-5 * time.Minute)
	if err := f.js.CreateJob(ctx, &jobs.Job{ID: recJobID, Kind: RunJobKind, Spec: json.RawMessage(`{}`), Status: jobs.StatusRunning,
		CreatedBy: manualBy, CreatedAt: started, StartedAt: &started}); err != nil {
		t.Fatal(err)
	}
	if err := f.js.CreateStep(ctx, &jobs.JobStep{JobID: recJobID, Seq: 0, Name: "snapshot_db", Status: jobs.StepRunning, StartedAt: &started}); err != nil {
		t.Fatal(err)
	}
	f.seedRunRow(t, recJobID)
	if err := f.rec.Record(ctx, audit.Record{ID: audit.JobStartedID(recJobID), Class: audit.ClassJob, Outcome: audit.OutcomeStarted,
		Actor: manualBy, Action: RunJobKind, Ref: recJobID, Capability: audit.CapabilitySelf}); err != nil {
		t.Fatal(err)
	}
}

type outcomeRow struct{ outcome, actor, budget string }

func (f *reconcileFixture) outcomes(t *testing.T) []outcomeRow {
	t.Helper()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rs, err := db.Query(`SELECT outcome, actor, budget FROM audit_records WHERE id = ?`, "job:"+recJobID+":outcome")
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var out []outcomeRow
	for rs.Next() {
		var r outcomeRow
		if err := rs.Scan(&r.outcome, &r.actor, &r.budget); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// TC-322-44: the settled run's outcome follows its started record: once,
// under the job's submitter, in the started's budget; a scheduled run with
// none gets none; a failing record leaves the run settled and logs ERROR;
// and the constructor refuses a nil recorder.
func TestReconcile_TC322_44_RestoredRunOutcome(t *testing.T) {
	ok := volReport(1, appVol("app-vw", "vaultwarden", "vaultwarden-data", "critical", true, false, ""))
	failed := volReport(2,
		appVol("app-vw", "vaultwarden", "vaultwarden-data", "critical", true, false, ""),
		appVol("app-im", "immich", "immich-upload", "state", false, true, "node n-x is OFFLINE"))
	for name, c := range map[string]struct {
		vols AppVolumeReport
		want string
	}{"success": {ok, "succeeded"}, "failure": {failed, "failed"}} {
		t.Run(name, func(t *testing.T) {
			f := newReconcileFixture(t, recNow())
			f.claimTarget(t)
			f.seedManual(t)
			for range 2 {
				if err := f.rc.Reconcile(context.Background(), f.report(c.vols)); err != nil {
					t.Fatal(err)
				}
			}
			got := f.outcomes(t)
			if len(got) != 1 || got[0] != (outcomeRow{c.want, manualBy, audit.BudgetPersonal}) {
				t.Errorf("outcomes %+v, want one %s by %s in personal", got, c.want, manualBy)
			}
		})
	}

	t.Run("scheduled", func(t *testing.T) {
		f := newReconcileFixture(t, recNow())
		f.seedCaptured(t)
		if err := f.rc.Reconcile(context.Background(), f.report(ok)); err != nil {
			t.Fatal(err)
		}
		if got := f.outcomes(t); len(got) != 0 {
			t.Errorf("a scheduled run got an outcome: %+v", got)
		}
	})

	t.Run("record down", func(t *testing.T) {
		f := newReconcileFixture(t, recNow())
		f.seedManual(t)
		logger := slog.New(slog.NewJSONHandler(f.logs, nil))
		as, err := audit.OpenStore(context.Background(), f.path, time.Now, logger)
		if err != nil {
			t.Fatal(err)
		}
		_ = as.Close()
		dead, err := audit.NewRecorder(audit.RecorderDeps{Store: as, Now: time.Now, Log: logger,
			Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
		if err != nil {
			t.Fatal(err)
		}
		rc, err := NewRestoredRunReconciler(f.st, f.js, dead, logger, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := rc.Reconcile(context.Background(), f.report(ok)); err != nil {
			t.Fatalf("Reconcile with the record down: %v", err)
		}
		snap := f.snapshot(t, recJobID)
		if snap.Run.Status != RunSucceeded || snap.Job.Status != jobs.StatusSucceeded {
			t.Errorf("run %s, job %s; want both settled", snap.Run.Status, snap.Job.Status)
		}
		f.record(t, "ERROR", "audit: record not written")
	})

	f := newReconcileFixture(t, recNow())
	if rc, err := NewRestoredRunReconciler(f.st, f.js, nil, slog.New(slog.DiscardHandler), time.Now); err == nil || rc != nil {
		t.Errorf("NewRestoredRunReconciler(nil recorder) = %v, %v", rc, err)
	}
}
