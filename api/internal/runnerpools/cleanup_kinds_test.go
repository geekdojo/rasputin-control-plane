package runnerpools

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// kindRunner is the api's job runner as main builds it: a recorded runner
// deciding by the real kind table (authz.NewKindPolicy over the apps store
// and the catalog), with the cleanup's workflows registered and the cleanup
// submitting through it. The other cleanup tests use fakeJobs
// (helpers_test.go), which checks no kind.
func kindRunner(t *testing.T, r *rig) (*jobs.Runner, *jobs.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	tiers, err := apps.NewTierReader(r.apps, r.cat.GetVersioned)
	if err != nil {
		t.Fatal(err)
	}
	kinds, err := authz.NewKindPolicy(tiers)
	if err != nil {
		t.Fatal(err)
	}
	auditLog := slog.New(slog.DiscardHandler)
	as, err := audit.OpenStore(ctx, filepath.Join(dir, "audit.db"), time.Now, auditLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: as, Now: time.Now, Log: auditLog, Tailnet: mesh.TailnetPrefixes, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}
	js, err := jobs.OpenStore(ctx, filepath.Join(dir, "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	run, err := jobs.NewRecordedRunner(js, startNATS(t), kinds, rec, r.log.logger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.Wait)
	for _, w := range r.cleanup.Workflows() {
		run.Register(w)
	}
	r.cleanup.d.Jobs, r.cleanup.d.JobStatus = run, js
	return run, js
}

// jobKind is the kind of the job row r's attempt id is bound to.
func jobKind(t *testing.T, r *rig, js *jobs.Store, id string) string {
	t.Helper()
	row, _ := r.get(id)
	if row.CleanupJobID == "" {
		t.Fatalf("no cleanup job bound to %s: %+v", id, row)
	}
	j, err := js.GetJob(context.Background(), row.CleanupJobID)
	if err != nil || j == nil {
		t.Fatalf("job %s: %v", row.CleanupJobID, err)
	}
	return j.Kind
}

// F-1229-65: the system's release, retire and stop submissions pass the
// real kind table, and a person cannot submit either kind.
func TestCleanupKinds_F1229_65(t *testing.T) {
	ctx := context.Background()
	t.Run("release", func(t *testing.T) {
		r, a, p := cleanupRig(t)
		_, js := kindRunner(t, r)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
		if _, err := r.svc.Release(ctx, callerOf(a), p.ID, id); err != nil {
			t.Fatal(err)
		}
		if k := jobKind(t, r, js, id); k != ReleaseKind {
			t.Errorf("kind %q", k)
		}
	})
	t.Run("retire", func(t *testing.T) {
		r, a, p := cleanupRig(t)
		_, js := kindRunner(t, r)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
		if _, err := r.svc.Retire(ctx, callerOf(a), p.ID, id); err != nil {
			t.Fatal(err)
		}
		if k := jobKind(t, r, js, id); k != RetireKind {
			t.Errorf("kind %q", k)
		}
	})
	t.Run("stop, release", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		_, js := kindRunner(t, r)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
		if _, err := r.holds.StopJobs(ctx, armNodeA, "update-now"); err != nil {
			t.Fatal(err)
		}
		if k := jobKind(t, r, js, id); k != ReleaseKind {
			t.Errorf("kind %q", k)
		}
	})
	t.Run("stop, retire resubmitted", func(t *testing.T) {
		r, a, _ := cleanupRig(t)
		_, js := kindRunner(t, r)
		id := r.row(a, armNodeA, proto.RunnerPoolPhaseRetiring, false, "", "")
		r.set(id, "stop_requested", 1)
		if _, err := r.holds.StopJobs(ctx, armNodeA, "update-now"); err != nil {
			t.Fatal(err)
		}
		if k := jobKind(t, r, js, id); k != RetireKind {
			t.Errorf("kind %q", k)
		}
	})
	t.Run("an administrator is refused", func(t *testing.T) {
		r, _, _ := cleanupRig(t)
		run, _ := kindRunner(t, r)
		admin := authz.Person(authz.Subject{Sub: "s-admin", Roles: []string{"admin"}})
		for _, kind := range []string{ReleaseKind, RetireKind} {
			spec := cleanupSpec{AttemptID: "01JZZZZZZZZZZZZZZZZZZZZZZZ"}
			raw, _ := json.Marshal(spec)
			// POST /api/jobs: the System workflow is refused before the
			// table, and the handler answers it job_system_only.
			if _, err := run.SubmitOperatorSpec(ctx, kind, raw, admin); !errors.Is(err, jobs.ErrSystemKind) {
				t.Errorf("%s operator spec: %v, want ErrSystemKind", kind, err)
			}
			// Any other path a person's submission takes: the kind table
			// itself refuses it system_only.
			_, err := run.SubmitFor(ctx, admin, kind, spec, nil)
			var kr *authz.KindRefusal
			if !errors.As(err, &kr) || kr.Code != authz.CodeSystemOnly {
				t.Errorf("%s: %v, want %s", kind, err, authz.CodeSystemOnly)
			}
		}
	})
}
