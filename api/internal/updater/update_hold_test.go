package updater

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1229-40: a single-node update holds its board from validate to its
// end, whatever runs there.
func TestUpdateHold_TC1229_40(t *testing.T) {
	for _, c := range []struct {
		name, phase, code string
		kept              bool
	}{
		{"(a) a started row", "started", "", true},
		{"(a) an unresolved row", "releasing", "cleanup_unresolved", true},
		{"(b) a reserved row", "reserved", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newPoolHolds(t)
			r := newSagaRig(t, map[string]proto.NodeRole{"n1": proto.RoleCompute}, Config{Holds: h})
			h.row("n1", c.phase, c.code, "")
			var during map[string]string
			var rowsDuring int
			r.onInstall = func() {
				during = h.Held()
				_ = h.db.QueryRow(`SELECT COUNT(*) FROM runner_pool_reservations`).Scan(&rowsDuring)
			}
			j := r.run(t, "n1")
			if r.installs.Load() != 1 {
				t.Fatalf("TC-1229-40 %s: the update did not go ahead (job %s %s)", c.name, j.Status, j.Error)
			}
			if during["n1"] != "it is being updated" {
				t.Errorf("TC-1229-40 %s: held mid-update %v", c.name, during)
			}
			if (rowsDuring == 1) != c.kept {
				t.Errorf("TC-1229-40 %s: %d rows mid-update, kept %v", c.name, rowsDuring, c.kept)
			}
			// (c) the install failed the job: its OnTerminal released the hold.
			if j.Status != jobs.StatusFailed || len(h.Held()) != 0 {
				t.Errorf("TC-1229-40(c) job %s, held after %v", j.Status, h.Held())
			}
		})
	}
	t.Run("(d) a blocked read", func(t *testing.T) {
		h := newPoolHolds(t)
		r := newSagaRig(t, map[string]proto.NodeRole{"n1": proto.RoleCompute}, Config{Holds: h})
		unlock := h.lockDB()
		var during map[string]string
		r.onInstall = func() { during = h.Held() }
		start := time.Now()
		j, err := r.runner.Submit(context.Background(), "node.update", UpdateSpec{NodeID: "n1", BundleSHA256: sagaSHA}, "tester")
		if err != nil {
			t.Fatal(err)
		}
		within(t, "validate done", func() bool {
			steps, _ := r.jobStore.ListSteps(context.Background(), j.ID)
			return len(steps) > 0 && steps[0].Status == jobs.StepSucceeded
		})
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("TC-1229-40(d) validate took %s", d)
		}
		unlock()
		r.runner.Wait()
		if r.installs.Load() != 1 || during["n1"] == "" {
			t.Errorf("TC-1229-40(d) installs %d, held mid-update %v", r.installs.Load(), during)
		}
		if ev := h.log.events("runnerpools.hold_unread"); len(ev) != 1 || ev[0]["level"] != "ERROR" || ev[0]["kind"] != "update" {
			t.Errorf("TC-1229-40(d) hold_unread %v", ev)
		}
	})
	t.Run("(c) an orphan failed by Recover", func(t *testing.T) {
		h := newPoolHolds(t)
		r := newSagaRig(t, map[string]proto.NodeRole{"n1": proto.RoleCompute}, Config{Holds: h})
		ctx := context.Background()
		const jid = "orphan-1"
		if err := r.jobStore.CreateJob(ctx, &jobs.Job{ID: jid, Kind: "node.update", Spec: json.RawMessage(specJSON("n1", sagaSHA)),
			Status: jobs.StatusRunning, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.HoldForUpdate(ctx, "n1", jid); err != nil {
			t.Fatal(err)
		}
		if err := r.runner.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		r.runner.Wait()
		if len(h.Held()) != 0 {
			t.Errorf("TC-1229-40(c) held after Recover %v", h.Held())
		}
	})
}

// TC-1229-60 (a): system.update's OnTerminal releases every hold and mark
// of the run, on success, failure and a restart-failed run alike.
func TestUpdateHold_TC1229_60_SystemOnTerminal(t *testing.T) {
	h := newPoolHolds(t)
	wf := SystemUpdateWorkflow(nil, nil, nil, nil, nil, SystemUpdateConfig{Holds: h})
	for _, success := range []bool{true, false} {
		_, _ = h.HoldForFleet(context.Background(), []string{"a", "b"}, "run")
		h.MarkStart("a", "run")
		wf.OnTerminal(context.Background(), "run", success, "")
		if len(h.Held()) != 0 || h.UpdateHolder("a", "x") != "" {
			t.Errorf("TC-1229-60(a) success=%v: held %v", success, h.Held())
		}
	}
	if wf := SystemUpdateWorkflow(nil, nil, nil, nil, nil, SystemUpdateConfig{}); wf.OnTerminal == nil {
		t.Error("TC-1229-29 system.update registers no OnTerminal")
	} else {
		wf.OnTerminal(context.Background(), "run", true, "") // nil holds: nothing to release
	}
}
