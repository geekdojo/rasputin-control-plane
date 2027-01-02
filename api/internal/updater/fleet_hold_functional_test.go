package updater

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/alerts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1229-41 (a, b) and TC-1229-60 (a), on the regression net's real sagas
// and bus: a compute tier of 4 boards, one running a pool's CI job, k=1 and
// a budget of 1. The run holds all 4, updates the 3 free boards first, then
// the busy one once its row is freed, with no failure; every hold and start
// mark is gone after the run.
func TestFleetFunctional_BusyBoardWaitsThenUpdates(t *testing.T) {
	f := newFleet(t, computeFleet(4, "arm64"), osBundles(fleetVersion))
	f.holds.row("c02", "started", "", "")

	k, budget := proto.Int(1), proto.Int(1)
	spec := releaseSpec(fleetVersion)
	spec.MaxInFlight, spec.MaxFailures = &k, &budget

	// Free c02 once the three free boards have updated, checking on the way
	// that the run holds all four while c02 waits.
	heldAll := make(chan map[string]string, 1)
	go func() {
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			done := 0
			for _, id := range []string{"c01", "c03", "c04"} {
				if f.node(t, id).precheckCount() > 0 && f.holds.Held()[id] == "" {
					done++
				}
			}
			if done == 3 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		heldAll <- f.holds.Held()
		f.holds.free("c02")
	}()
	run := f.run(spec)

	if run.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1229-41(a) parent = %s (%s); grid %s", run.Status, run.Error, formatGrid(run))
	}
	if got := strings.Join(run.startOrder(), ","); got != "c01,c03,c04,c02" {
		t.Errorf("TC-1229-41(a) start order %s, want the free boards first, then c02", got)
	}
	if held := <-heldAll; held["c02"] == "" || len(held) != 1 {
		t.Errorf("TC-1229-41(b) while c02 waited, held %v: want only c02, the free boards released after their own updates", held)
	}
	if len(run.Skipped) != 0 || len(run.withOutcome(proto.NodeOutcomeFailed)) != 0 {
		t.Errorf("TC-1229-41(a) skipped %v, failed %v", run.Skipped, run.withOutcome(proto.NodeOutcomeFailed))
	}
	if held := f.holds.Held(); len(held) != 0 {
		t.Errorf("TC-1229-60(a) held after the run: %v", held)
	}
	for _, id := range []string{"c01", "c02", "c03", "c04"} {
		if other := f.holds.UpdateHolder(id, "another-run"); other != "" {
			t.Errorf("TC-1229-60(a) %s still has %s's start mark or update hold", id, other)
		}
	}
}

// TC-1229-66 (the job and its alert): a run whose wait expired ends failed
// through summarize with the wait sentence as its error, and the alert list
// shows exactly one alert for it, the existing failed-job alert.
func TestFleetFunctional_WaitExpiryFailsTheRunWithOneAlert(t *testing.T) {
	f := newFleet(t, computeFleet(1, "arm64"), osBundles(fleetVersion))
	ctx := context.Background()
	res := cascadeResult{Remaining: []string{"c01"}, WaitExpired: []string{"c01"},
		Results: []proto.NodeResult{{NodeID: "c01", Tier: proto.RoleCompute, Outcome: proto.NodeOutcomeNotAttempted, Detail: msgWaitExpired}}}
	runner := jobs.NewRunner(f.jobStore, f.nc)
	runner.Register(jobs.Workflow{Kind: "system.update", Steps: []jobs.WorkflowStep{
		{Name: "plan", Timeout: time.Second, Do: func(*jobs.StepCtx) (json.RawMessage, error) {
			return json.Marshal(systemPlanState{Targets: computeTargets("c01")})
		}},
		{Name: "cascade", Timeout: time.Second, Do: func(*jobs.StepCtx) (json.RawMessage, error) { return json.Marshal(res) }},
		{Name: "summarize", Timeout: 5 * time.Second, Do: systemSummarize(f.jobStore, f.nc)},
	}})
	job, err := runner.Submit(ctx, "system.update", proto.SystemUpdateSpec{Version: fleetVersion}, "test")
	if err != nil {
		t.Fatal(err)
	}
	runner.Wait()
	j, _ := f.jobStore.GetJob(ctx, job.ID)
	want := "The run waited 5 days 1 hour for CI jobs and stopped: 1 board(s) were still waiting (c01); 1 node(s) untouched."
	if j.Status != jobs.StatusFailed || !strings.Contains(j.Error, want) {
		t.Fatalf("TC-1229-66 job %s, error %q; want failed with %q", j.Status, j.Error, want)
	}
	dir := t.TempDir()
	as, err := apps.OpenStore(ctx, filepath.Join(dir, "apps.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	ss, err := setup.OpenStore(ctx, filepath.Join(dir, "setup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	no := func(context.Context) (bool, error) { return false, nil }
	svc := alerts.New(f.inv, f.jobStore, as, setup.NewService(ss, setup.Probes{HasUsers: no, ConsoleRootSet: no}, "", "", ""), nil, nil, true)
	list, err := svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ours []proto.Alert
	for _, a := range list {
		if strings.Contains(a.ID, job.ID) || strings.Contains(a.Detail, "CI job") {
			ours = append(ours, a)
		}
	}
	if len(ours) != 1 || ours[0].ID != "job-failed:"+job.ID || ours[0].Detail != j.Error {
		t.Errorf("TC-1229-66 alerts for the run %+v, want the one job-failed alert with its error", ours)
	}
}
