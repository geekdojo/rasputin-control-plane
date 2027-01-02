package runnerpools

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1230-21: startStep runs Admit, then Admitted, then Start, then
// FinishStart; a refused or unanswered admission finishes the row without a
// Start, and the board's worker path hears of it as the refusal says. (The
// coordinator's release of the finished row is TC-1230-14's.)
func TestWorkflows_TC1230_21_StartStep(t *testing.T) {
	t.Run("the order", func(t *testing.T) {
		h, spec, _ := startFixture(t)
		h.starter.order = func(v string) { h.ledger.note("starter." + v) }
		h.starter.res = runnerstart.Result{TargetKey: "group:7", RunnerID: 9, ScaleSetID: 3}
		if err := runStep(t, h.svc.StartWorkflow(), specJSON(spec)); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range h.ledger.callList() {
			if slices.Contains([]string{"starter.Admit", "Admitted", "starter.Start", "FinishStart"}, c) {
				got = append(got, c)
			}
		}
		if want := []string{"starter.Admit", "Admitted", "starter.Start", "FinishStart"}; !slices.Equal(got, want) {
			t.Errorf("calls %v, want %v", got, want)
		}
		if len(h.starter.admits) != 1 || !reflect.DeepEqual(h.starter.admits[0], h.ledger.record.Admission) {
			t.Errorf("Admit got %+v, want the record's admission", h.starter.admits)
		}
		if len(h.workers.failed)+len(h.workers.forgot) != 0 {
			t.Errorf("a clean start told the worker path %v %v", h.workers.failed, h.workers.forgot)
		}
	})
	refused := func(code runnerstart.Code) *runnerstart.Refusal {
		return &runnerstart.Refusal{Code: code, Message: "The node refused the start.", Spent: true}
	}
	for _, c := range []struct {
		name     string
		ack      proto.RunnerWorkerRefusal
		err      error
		wantCode runnerstart.Code
		forget   bool
		fail     string
	}{
		{"a node refusal", proto.RunnerWorkerNetworkPolicyUnavailable, refused(runnerstart.CodeNodeRefused), runnerstart.CodeNodeRefused, false, string(proto.RunnerWorkerNetworkPolicyUnavailable)},
		{"no responder", "", refused(runnerstart.CodeAgentUnavailable), runnerstart.CodeAgentUnavailable, false, string(runnerstart.CodeAgentUnavailable)},
		{"a bus failure that is not a refusal", "", errors.New("bus down"), runnerstart.CodeAgentUnavailable, false, string(runnerstart.CodeAgentUnavailable)},
		{"image_not_present", proto.RunnerWorkerImageNotPresent, refused(runnerstart.CodeNodeRefused), runnerstart.CodeNodeRefused, true, ""},
		{"arch_mismatch", proto.RunnerWorkerArchMismatch, refused(runnerstart.CodeNodeRefused), runnerstart.CodeNodeRefused, true, ""},
		{"stale_generation", proto.RunnerWorkerStaleGeneration, refused(runnerstart.CodeNodeRefused), runnerstart.CodeNodeRefused, false, ""},
	} {
		t.Run("admission: "+c.name, func(t *testing.T) {
			h, spec, _ := startFixture(t)
			h.starter.admitAck, h.starter.admitErr = proto.RunnerWorkerAdmitAck{Refusal: c.ack}, c.err
			if err := runStep(t, h.svc.StartWorkflow(), specJSON(spec)); err == nil {
				t.Fatal("the step succeeded")
			}
			if len(h.ledger.finished) != 1 || h.ledger.finished[0].refusal == nil || h.ledger.finished[0].refusal.Code != c.wantCode {
				t.Errorf("FinishStart %+v, want %s", h.ledger.finished, c.wantCode)
			}
			if h.starter.count() != 0 || slices.Contains(h.ledger.callList(), "Admitted") {
				t.Errorf("Start %d times, calls %v", h.starter.count(), h.ledger.callList())
			}
			if wantForget := c.forget; (len(h.workers.forgot) == 1 && h.workers.forgot[0] == armNodeA) != wantForget || len(h.workers.forgot) > 1 {
				t.Errorf("Forget %v, want forget=%v", h.workers.forgot, c.forget)
			}
			switch {
			case c.fail == "" && len(h.workers.failed) != 0:
				t.Errorf("Fail %v, want none", h.workers.failed)
			case c.fail != "" && (len(h.workers.failed) != 1 || h.workers.failed[0] != failCall{armNodeA, spec.AttemptID, c.fail}):
				t.Errorf("Fail %v, want one for %s", h.workers.failed, c.fail)
			}
		})
	}
	t.Run("a node_refused from the start's delivery", func(t *testing.T) {
		h, spec, _ := startFixture(t)
		h.starter.err = refused(runnerstart.CodeNodeRefused)
		if err := runStep(t, h.svc.StartWorkflow(), specJSON(spec)); err == nil {
			t.Fatal("the step succeeded")
		}
		if len(h.workers.failed) != 1 || h.workers.failed[0] != (failCall{armNodeA, spec.AttemptID, string(runnerstart.CodeNodeRefused)}) || len(h.workers.forgot) != 0 {
			t.Errorf("Fail %v, Forget %v", h.workers.failed, h.workers.forgot)
		}
	})
	t.Run("another start refusal tells the worker path nothing", func(t *testing.T) {
		h, spec, _ := startFixture(t)
		h.starter.err = refused(runnerstart.CodeGitHubUnavailable)
		_ = runStep(t, h.svc.StartWorkflow(), specJSON(spec))
		if len(h.workers.failed)+len(h.workers.forgot) != 0 {
			t.Errorf("Fail %v, Forget %v", h.workers.failed, h.workers.forgot)
		}
	})
	t.Run("an Admitted refusal never calls Start", func(t *testing.T) {
		h, spec, _ := startFixture(t)
		h.ledger.admittedErr = &runnerstart.Refusal{Code: RefusalHeld, Message: msgHeld}
		err := runStep(t, h.svc.StartWorkflow(), specJSON(spec))
		var or *OwnerRefusal
		if !errors.As(err, &or) || or.Error() != msgHeld {
			t.Fatalf("the step = %v", err)
		}
		if h.starter.count() != 0 || len(h.ledger.finished) != 0 {
			t.Errorf("Start %d, FinishStart %+v", h.starter.count(), h.ledger.finished)
		}
	})
	t.Run("an Admitted failure fails the job", func(t *testing.T) {
		h, spec, _ := startFixture(t)
		h.ledger.admittedErr = errors.New("database is locked")
		if err := runStep(t, h.svc.StartWorkflow(), specJSON(spec)); err == nil || h.starter.count() != 0 {
			t.Fatalf("the step = %v, Start %d", err, h.starter.count())
		}
	})
}
