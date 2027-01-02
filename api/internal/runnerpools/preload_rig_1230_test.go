package runnerpools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// withPreloader makes r's worker path a real Preloader over a fakeSender on
// r's clock, and returns the sender and the channel of settled preloads.
func (r *rig) withPreloader(t *testing.T) (*Preloader, *fakeSender, chan string) {
	t.Helper()
	s := newFakeSender()
	p, err := NewPreloader(PreloaderDeps{Sender: s, Ctx: context.Background(), Now: r.clock.Now, Log: r.log.logger()})
	if err != nil {
		t.Fatal(err)
	}
	settled := make(chan string, 100)
	p.afterRun = func(n string) { settled <- n }
	r.svc.d.Workers = p
	return p, s, settled
}

func waitSettled(t *testing.T, settled chan string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-settled:
		case <-time.After(preloadBound):
			t.Fatalf("only %d of %d preloads settled", i, n)
		}
	}
}

func (r *rig) capacity(t *testing.T, a *apps.App) proto.RunnerPoolCapacity {
	t.Helper()
	got, err := r.svc.Capacity(context.Background(), callerOf(a))
	if err != nil || got.Capacity == nil {
		t.Fatalf("Capacity: %+v, %v", got, err)
	}
	return *got.Capacity
}

// TC-1230-16 and the ledger half of TC-1230-18: through the real
// Service.Capacity, eligible is 0 until a preload ack arrives, then counts
// only the boards whose ack was OK; while the preloads are in flight the
// ledger holds no row.
func TestService_TC1230_16_NoCapacityUntilVerified(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	boards := []string{armNodeA, armNodeB, "arm-c"}
	r.live(boards...)
	r.poolOf(a, 6, boards...)
	_, s, settled := r.withPreloader(t)
	s.gate = make(chan struct{})
	s.answer = func(node string) (proto.RunnerWorkerPreloadAck, error) {
		if node == armNodeB {
			return proto.RunnerWorkerPreloadAck{Refusal: proto.RunnerWorkerInsufficientDisk}, nil
		}
		return proto.RunnerWorkerPreloadAck{OK: true}, nil
	}
	if c := r.capacity(t, a); c.Eligible != 0 {
		t.Fatalf("before any ack: eligible %d, want 0", c.Eligible)
	}
	if n := r.rowCount(); n != 0 {
		t.Errorf("TC-1230-18 %d ledger rows while the preloads are in flight", n)
	}
	for range boards {
		s.gate <- struct{}{}
	}
	waitSettled(t, settled, len(boards))
	if c := r.capacity(t, a); c.Eligible != 2 {
		t.Errorf("after the acks: eligible %d, want 2 (arm-b answered OK:false)", c.Eligible)
	}
}

// TC-1230-28 (api half): a node advertising only runner-worker.v1 is
// excluded with "its agent cannot run workers." and is never preloaded or
// reserved.
func TestService_TC1230_28_OldAgentExcluded(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	r.node(armNodeB, func(n *proto.Node) { n.Capabilities = []string{"runner-worker.v1"} })
	r.poolOf(a, 4, armNodeA, armNodeB)
	_, s, settled := r.withPreloader(t)
	r.capacity(t, a)
	waitSettled(t, settled, 1)
	_, excl, err := r.svc.Eligible(context.Background(), r.settings(a))
	if err != nil {
		t.Fatal(err)
	}
	if got := reasonsOf(excl)[armNodeB]; got != "Node arm-b is not eligible now: its agent cannot run workers." {
		t.Errorf("arm-b's exclusion %q", got)
	}
	r.mustReserve(a, "group:1")
	if _, err := r.reserve(a, "group:1"); err == nil {
		t.Error("a second reservation landed: the v1 node was reserved")
	}
	if n := s.count(armNodeB); n != 0 {
		t.Errorf("the v1 node was preloaded %d times", n)
	}
	for _, row := range r.rowsOf(a) {
		if row.NodeID == armNodeB {
			t.Errorf("the v1 node holds a row: %+v", row)
		}
	}
}

// TC-1230-31 (api half): a database from the previous release (a pool and
// no rows, when no board had a worker path) opens; Capacity answers 0 until
// the preloads verify, then counts the verified boards; a stored admission
// carrying the previous release's zero budget object decodes.
func TestService_TC1230_31_Upgrade(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	r.poolOf(a, 4, armNodeA, armNodeB)
	var err error
	if r.store, err = OpenStore(ctx, r.dbPath, time.Now, r.log.logger()); err != nil {
		t.Fatalf("the previous release's database does not open: %v", err)
	}
	t.Cleanup(func() { _ = r.store.Close() })
	r.svc.d.Store, r.holds.d.Store, r.led.d.Store = r.store, r.store, r.store
	_, s, settled := r.withPreloader(t)
	s.gate = make(chan struct{})
	if c := r.capacity(t, a); c.Eligible != 0 {
		t.Fatalf("before the preloads: eligible %d", c.Eligible)
	}
	s.gate <- struct{}{}
	s.gate <- struct{}{}
	waitSettled(t, settled, 2)
	if c := r.capacity(t, a); c.Eligible != 2 {
		t.Errorf("after the preloads: eligible %d, want 2", c.Eligible)
	}
	id := r.row(a, armNodeA, proto.RunnerPoolPhaseReserved, false, "", "")
	old := `{"version":1,"nodeId":"arm-a","correlationId":"c-old","scope":{"poolId":"p","generation":1,"attemptId":"` + id + `"},` +
		`"image":{"repository":"` + proto.RunnerWorkerRepository + `","arch":"arm64","digest":"` + digest("a") + `"},` +
		`"budget":{"cpuMillis":0,"memoryBytes":0,"pids":0,"minFreeDiskBytes":0,"scratch":{"homeBytes":0,"workBytes":0,"tmpBytes":0,"diagBytes":0,"credBytes":0}},` +
		`"reach":{"egressMode":"github"}}`
	if _, err := r.store.db.Exec(`UPDATE runner_pool_reservations SET admission = ? WHERE attempt_id = ?`, old, id); err != nil {
		t.Fatal(err)
	}
	rec, err := r.led.StartRecord(ctx, id)
	if err != nil || rec.Admission.CorrelationID != "c-old" || rec.Admission.Reach.EgressMode != "github" {
		t.Errorf("the stored admission: %+v, %v", rec.Admission, err)
	}
	if b, _ := json.Marshal(rec.Admission); strings.Contains(string(b), "budget") {
		t.Errorf("the admission still carries a budget: %s", b)
	}
}

// TC-1230-32: a board that keeps refusing admission is not looped: after one
// refused attempt the next reservation lands on the other board; the first
// is not reserved again within preloadRetryAfter, with one start job and one
// cleanup job for it in that window and one WARN board_failed; after the
// window it is preloaded again before it is reserved.
func TestService_TC1230_32_RefusingBoardNotLooped(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	p := r.poolOf(a, 2, armNodeA, armNodeB)
	_, s, settled := r.withPreloader(t)
	r.starter.admitFor = func(node string) (proto.RunnerWorkerAdmitAck, error) {
		if node == armNodeA {
			return proto.RunnerWorkerAdmitAck{Refusal: proto.RunnerWorkerNetworkPolicyUnavailable},
				&runnerstart.Refusal{Code: runnerstart.CodeNodeRefused, Message: "The node refused the start.", Spent: true}
		}
		return proto.RunnerWorkerAdmitAck{OK: true}, nil
	}
	r.starter.res = runnerstart.Result{TargetKey: "group:1", RunnerID: 9, ScaleSetID: 3}
	r.capacity(t, a)
	waitSettled(t, settled, 2)
	startJobs := func() int {
		r.jobs.mu.Lock()
		defer r.jobs.mu.Unlock()
		n := 0
		for _, k := range r.jobs.kinds {
			if k == StartKind {
				n++
			}
		}
		return n
	}
	// start reserves a board and runs its start job's step, as the
	// coordinator and the jobs runner do.
	start := func(t *testing.T) (string, string) {
		t.Helper()
		got := r.mustReserve(a, "group:1")
		id := got.Reservation.AttemptID
		if _, err := r.svc.Start(ctx, callerOf(a), p.ID, p.Generation, id); err != nil {
			t.Fatalf("Start: %v", err)
		}
		_ = r.svc.startStep(ctx, r.lastJob(), startSpec{AppID: a.ID, PoolID: p.ID, AttemptID: id})
		return id, got.Reservation.NodeID
	}
	first, node := start(t)
	if node != armNodeA {
		t.Fatalf("the first reservation is on %s, want %s", node, armNodeA)
	}
	if row, _ := r.get(first); row.Phase != proto.RunnerPoolPhaseStartRefused {
		t.Fatalf("the refused attempt's row %+v", row)
	}
	// The coordinator releases it, and the cleanup frees the board.
	if _, err := r.cleanup.Release(ctx, p.ID, first); err != nil {
		t.Fatalf("Release: %v", err)
	}
	r.runJob(r.lastJob(), first)
	second, node := start(t)
	if node != armNodeB {
		t.Fatalf("the next reservation is on %s, want %s", node, armNodeB)
	}
	if row, _ := r.get(second); row.Phase != proto.RunnerPoolPhaseStarted {
		t.Errorf("the second attempt's row %+v", row)
	}
	r.clock.advance(preloadRetryAfter - time.Minute)
	if _, err := r.reserve(a, "group:1"); err == nil {
		t.Error("the refusing board was reserved again within the window")
	}
	if n := s.count(armNodeA); n != 1 {
		t.Errorf("the refusing board was preloaded %d times within the window, want 1", n)
	}
	if n := startJobs(); n != 2 {
		t.Errorf("%d start jobs, want one per board", n)
	}
	if n := r.jobCount() - startJobs(); n != 1 {
		t.Errorf("%d cleanup jobs, want one for the refusing board", n)
	}
	ev := r.log.events("runnerpools.board_failed")
	if len(ev) != 1 {
		t.Fatalf("%d board_failed records, want 1", len(ev))
	}
	if at := attrsOf(ev[0]); at["node_id"] != armNodeA || at["attempt_id"] != first ||
		at["refusal"] != string(proto.RunnerWorkerNetworkPolicyUnavailable) || at["retry_after"] == "" {
		t.Errorf("board_failed %v", at)
	}
	// After the window the board is preloaded again, and only then reserved.
	r.clock.advance(time.Minute)
	if _, err := r.reserve(a, "group:1"); err == nil {
		t.Fatal("the board was reserved before it was preloaded again")
	}
	waitSettled(t, settled, 1)
	if n := s.count(armNodeA); n != 2 {
		t.Errorf("the board was preloaded %d times after the window, want 2", n)
	}
	r.starter.admitFor = nil
	got, err := r.reserve(a, "group:1")
	var ref *Refusal
	if errors.As(err, &ref) || got.Reservation.NodeID != armNodeA {
		t.Errorf("after the preload: %+v, %v; want a reservation on %s", got.Reservation, err, armNodeA)
	}
}
