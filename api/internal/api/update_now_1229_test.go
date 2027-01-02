package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
)

// waitingClaims is node claims whose run "run" waits on x for its CI job,
// recording the stop path's calls.
type waitingClaims struct {
	fakeNodeClaims
	mu     sync.Mutex
	stop   runnerpools.StopOutcome
	stops  []string
	forced []string
}

func (w *waitingClaims) Waiting(string) []string            { return []string{"x"} }
func (w *waitingClaims) UpdateHolder(string, string) string { return "" }
func (w *waitingClaims) StopJobs(_ context.Context, node, byJob string) (runnerpools.StopOutcome, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stops = append(w.stops, byJob+":"+node)
	return w.stop, nil
}
func (w *waitingClaims) Force(jobID, node string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.forced = append(w.forced, jobID+":"+node)
	return true
}

// openRun puts runID in the jobs store as a running system.update whose
// plan stashed result.
func openRun(t *testing.T, f *apiFixture, runID, result string) {
	t.Helper()
	if err := f.jobsStore.CreateJob(f.ctx, &jobs.Job{ID: runID, Kind: "system.update", Spec: json.RawMessage(`{}`),
		Status: jobs.StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.jobsStore.CreateStep(f.ctx, &jobs.JobStep{JobID: runID, Seq: 0, Name: "plan", Status: jobs.StepRunning}); err != nil {
		t.Fatal(err)
	}
	if err := f.jobsStore.MarkStepSucceeded(f.ctx, runID, 0, 1, json.RawMessage(result), time.Now()); err != nil {
		t.Fatal(err)
	}
}

const waitingPlan = `{"targets":[{"nodeId":"x","tier":"compute","waitsForJob":true}]}`

// TC-1229-64 (the route): POST .../update-now needs system.update, is
// audited by the route gate, and takes the one stop path.
func TestUpdateNow_TC1229_64_Route(t *testing.T) {
	f := newAPIFixture(t)
	path := "/api/updates/system/run/nodes/x/update-now"
	if w := f.do(t, http.MethodPost, path, "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("TC-1229-64 no session = %d", w.Code)
	}
	if w := f.do(t, http.MethodPost, path, "", f.authenticateAs(t, "s-viewer", "viewer", "viewer")); w.Code != http.StatusForbidden {
		t.Errorf("TC-1229-64 without system.update = %d", w.Code)
	}
	openRun(t, f, "run", waitingPlan)
	claims := &waitingClaims{fakeNodeClaims: fakeNodeClaims{busy: map[string]runnerpools.BoardUse{"x": {Phase: "started"}}}}
	f.srv.SetNodeClaims(claims)
	admin := f.authenticate(t)
	w := f.do(t, http.MethodPost, path, "", admin)
	if w.Code != http.StatusNoContent || len(claims.stops) != 1 || claims.stops[0] != "run:x" || len(claims.forced) != 1 {
		t.Fatalf("TC-1229-64 update now = %d %s; stops %v, forced %v", w.Code, w.Body, claims.stops, claims.forced)
	}
	if rows := f.auditRows(t, "action LIKE ? AND actor = ?", "%update-now%", "sub-alice"); len(rows) != 2 || rows[0].Outcome != "started" ||
		rows[1].Outcome != "succeeded" || rows[1].TargetID != "run" {
		t.Errorf("TC-1229-64 audit rows %+v", rows)
	}
	claims.stop = runnerpools.StopOutcome{Pending: true}
	w = f.do(t, http.MethodPost, path, "", admin)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "The runner on x is still starting; try Update now again in a moment.") ||
		len(claims.forced) != 1 {
		t.Errorf("TC-1229-64 starting = %d %s, forced %v", w.Code, w.Body, claims.forced)
	}
	w = f.do(t, http.MethodPost, "/api/updates/system/run/nodes/y/update-now", "", admin)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "y is not waiting in this run.") || len(claims.stops) != 2 {
		t.Errorf("TC-1229-64 not waiting = %d %s, stops %v", w.Code, w.Body, claims.stops)
	}
	// The one stop path: Update now and the BMC stop both call StopJobs,
	// and only runnerpools' Cleanup sets stop_requested.
	for _, file := range []string{"../updater/fleet_hold.go", "../bmc/configure.go"} {
		src, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(src), "holds.StopJobs(") && !strings.Contains(string(src), "Holds.StopJobs(") {
			t.Errorf("TC-1229-64 %s does not call StopJobs (%v)", file, err)
		}
	}
}

// F-1229-51: a failed read of the waiting view answers a fixed sentence,
// and the cause is logged with the run ID and correlation id.
func TestFleetWaiting_F1229_51_FailedRead(t *testing.T) {
	f := newAPIFixture(t)
	openRun(t, f, "bad-run", `{"targets":5}`)
	f.srv.SetNodeClaims(&waitingClaims{})
	w := f.do(t, http.MethodGet, "/api/updates/system/bad-run/waiting", "", f.authenticate(t))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "The boards this run waits on could not be read. Try again.") ||
		strings.Contains(w.Body.String(), "unmarshal") || strings.Contains(w.Body.String(), "plan result") {
		t.Errorf("F-1229-51 = %d %s", w.Code, w.Body)
	}
	recs := f.logs.withAttr("code", "fleet_waiting_unread")
	if len(recs) != 1 || recs[0].Level != slog.LevelError {
		t.Fatalf("F-1229-51 logged %v", recs)
	}
	attrs := map[string]string{}
	recs[0].Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.String(); return true })
	if attrs["run_id"] != "bad-run" || attrs["correlation_id"] == "" || !strings.Contains(attrs["err"], "plan result") {
		t.Errorf("F-1229-51 record %v", attrs)
	}
}
