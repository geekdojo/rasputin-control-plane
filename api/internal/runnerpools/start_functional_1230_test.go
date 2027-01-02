package runnerpools

// TC-1230-14 (geekdojo/geekdojo-brain#1230), criterion 1 on the api side.
//
// What it proves: on the real Service, SQLLedger, Holds and Preloader, with
// the jobs runner running runner_pool.start, and only the bus, the
// PreloadSender and the Starter faked, six verified boards at a limit of 6
// take six reservations on six distinct boards; an attempt whose start
// delivery is held stays admitted and counted; an attempt whose admission
// is refused finishes start_refused with no start; and a seventh
// reservation is refused until the refused attempt is released and its
// cleanup job's remove is verified, when it lands on the freed board.
//
// What it does not prove: the agent's admission (agent/internal/runnerworker)
// or the coordinator driving these calls (TC-1230-13).

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// waitPhase waits until attemptID's row is in phase; the bound only marks a
// row that never gets there.
func (r *rig) waitPhase(t *testing.T, attemptID, phase string) {
	t.Helper()
	deadline := time.Now().Add(preloadBound)
	for {
		if row, ok := r.get(attemptID); ok && row.Phase == phase {
			return
		}
		if time.Now().After(deadline) {
			row, _ := r.get(attemptID)
			t.Fatalf("the row of %s never reached %s: %+v", attemptID, phase, row)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStart_TC1230_14_DistinctBoardsAndTheLimit(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	boards := []string{armNodeA, armNodeB, "arm-c", "arm-d", "arm-e", "arm-f"}
	r.live(boards...)
	p := r.poolOf(a, 6, boards...)
	_, _, settled := r.withPreloader(t)
	runner, _, _ := realRunner(t, r.harness)
	r.capacity(t, a)
	waitSettled(t, settled, len(boards))
	if c := r.capacity(t, a); c.Eligible != 6 {
		t.Fatalf("eligible %d with six verified boards, want 6", c.Eligible)
	}

	var mu sync.Mutex
	var heldAttempt, refusedNode string
	hold, holding := make(chan struct{}), make(chan struct{})
	r.starter.admitFor = func(node string) (proto.RunnerWorkerAdmitAck, error) {
		mu.Lock()
		defer mu.Unlock()
		if node == refusedNode {
			return proto.RunnerWorkerAdmitAck{Refusal: proto.RunnerWorkerImageNotPresent},
				&runnerstart.Refusal{Code: runnerstart.CodeNodeRefused, Message: "The node refused the start.", Spent: true}
		}
		return proto.RunnerWorkerAdmitAck{OK: true}, nil
	}
	r.starter.onStart = func(req runnerstart.Request) {
		mu.Lock()
		held := req.AttemptID == heldAttempt
		mu.Unlock()
		if held {
			close(holding)
			<-hold
		}
	}
	r.starter.res = runnerstart.Result{TargetKey: "group:1", RunnerID: 9, ScaleSetID: 3}

	var ids, nodes []string
	for i := 0; i < 6; i++ {
		got := r.mustReserve(a, "group:1")
		id, node := got.Reservation.AttemptID, got.Reservation.NodeID
		mu.Lock()
		switch i {
		case 0:
			heldAttempt = id
		case 1:
			refusedNode = node
		}
		mu.Unlock()
		if _, err := r.svc.Start(ctx, callerOf(a), p.ID, p.Generation, id); err != nil {
			t.Fatalf("Start %d: %v", i, err)
		}
		ids, nodes = append(ids, id), append(nodes, node)
	}
	if sorted := slices.Sorted(slices.Values(nodes)); len(slices.Compact(sorted)) != 6 {
		t.Errorf("the six reservations are on %v, not six distinct boards", nodes)
	}
	<-holding
	r.waitPhase(t, ids[0], proto.RunnerPoolPhaseAdmitted)
	r.waitPhase(t, ids[1], proto.RunnerPoolPhaseStartRefused)
	for _, id := range ids[2:] {
		r.waitPhase(t, id, proto.RunnerPoolPhaseStarted)
	}
	r.starter.mu.Lock()
	for _, req := range r.starter.reqs {
		if req.AttemptID == ids[1] {
			t.Error("Start was called for the refused attempt")
		}
	}
	r.starter.mu.Unlock()
	if n := len(r.rowsOf(a)); n != 6 {
		t.Errorf("%d rows, want six: the held attempt counts", n)
	}

	refusedTill := func(t *testing.T, when string) {
		t.Helper()
		_, err := r.reserve(a, "group:1")
		var ref *Refusal
		if !errors.As(err, &ref) || (ref.Code != proto.RunnerPoolAtLimit && ref.Code != proto.RunnerPoolNoEligibleNode) {
			t.Fatalf("the seventh Reserve %s = %v, want at_limit or no_eligible_node", when, err)
		}
	}
	refusedTill(t, "before the release")
	if _, err := r.cleanup.Release(ctx, p.ID, ids[1]); err != nil {
		t.Fatalf("Release: %v", err)
	}
	refusedTill(t, "before the cleanup's remove")
	r.runJob(r.lastJob(), ids[1])
	// The refusal named a missing image, so the board was forgotten: it is
	// preloaded again before it takes the seventh reservation.
	r.capacity(t, a)
	waitSettled(t, settled, 1)
	got, err := r.reserve(a, "group:1")
	if err != nil || got.Reservation.NodeID != refusedNode {
		t.Errorf("the seventh Reserve after the cleanup = %+v, %v; want it on %s", got.Reservation, err, refusedNode)
	}
	close(hold)
	runner.Wait()
}
