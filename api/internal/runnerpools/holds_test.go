package runnerpools

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// TC-1229-33: what a hold does to each state of a board, against a real
// store; its answer is Busy's for the same boards, and no hold refuses.
func TestHolds_TC1229_33_Outcomes(t *testing.T) {
	ctx := context.Background()
	t.Run("(a) a free board", func(t *testing.T) {
		r := newRig(t)
		before := r.seq()
		if use := r.hold(HoldUpdate, "j", armNodeA); len(use) != 0 || r.seq() != before || r.holds.Held()[armNodeA] == "" {
			t.Errorf("TC-1229-33(a) use %v, seq %d→%d, held %v", use, before, r.seq(), r.holds.Held())
		}
	})
	t.Run("(b) a reserved row", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		r.live(armNodeA)
		r.poolOf(a, 2, armNodeA)
		r.mustReserve(a, "group:1")
		before := r.seq()
		if use := r.hold(HoldBMC, "j", armNodeA); len(use) != 0 || r.rowCount() != 0 || r.seq() != before+1 {
			t.Errorf("TC-1229-33(b) use %v, rows %d, seq %d→%d", use, r.rowCount(), before, r.seq())
		}
		ev := r.log.events("runnerpools.hold_freed_idle")
		if len(ev) != 1 || attrsOf(ev[0])["node_id"] != armNodeA || attrsOf(ev[0])["kind"] != "bmc" {
			t.Errorf("TC-1229-27 hold_freed_idle %v", ev)
		}
	})
	t.Run("(c) only freed rows", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		r.poolOf(a, 2, armNodeA)
		r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, true, "registration_busy", "")
		before := r.seq()
		if use := r.hold(HoldFleet, "run", armNodeA); len(use) != 0 || r.rowCount() != 1 || r.seq() != before {
			t.Errorf("TC-1229-33(c) use %v, rows %d, seq %d→%d", use, r.rowCount(), before, r.seq())
		}
	})
	for _, ph := range []string{proto.RunnerPoolPhaseStarting, proto.RunnerPoolPhaseStarted, proto.RunnerPoolPhaseExited,
		proto.RunnerPoolPhaseStartRefused, proto.RunnerPoolPhaseReleasing, proto.RunnerPoolPhaseRetiring} {
		t.Run("(d) "+ph, func(t *testing.T) {
			r := newRig(t)
			a := r.install(poolTileT)
			r.poolOf(a, 2, armNodeA)
			id := r.row(a, armNodeA, ph, false, "", "")
			use := r.hold(HoldUpdate, "j", armNodeA)
			if u, ok := use[armNodeA]; !ok || u.AttemptID != id || u.Phase != ph || r.rowCount() != 1 {
				t.Errorf("TC-1229-33(d) %s: use %v", ph, use)
			}
			if ev := r.log.events("runnerpools.hold_on_busy_board"); len(ev) != 1 || attrsOf(ev[0])["phase"] != ph || attrsOf(ev[0])["attempt_id"] != id {
				t.Errorf("TC-1229-27 hold_on_busy_board %v", ev)
			}
		})
	}
	t.Run("(e) an unresolved row", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		r.poolOf(a, 2, armNodeA)
		r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, false, CodeCleanupUnresolved, "corr")
		use := r.hold(HoldUpdate, "j", armNodeA)
		if u := use[armNodeA]; !u.Unconfirmable() || u.CorrelationID != "corr" {
			t.Errorf("TC-1229-33(e) use %+v", u)
		}
	})
	t.Run("(f) a fleet hold over every state, (g) two holds", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		r.live(armNodeA)
		r.poolOf(a, 5, armNodeA, armNodeB, "arm-c", "arm-d")
		r.mustReserve(a, "group:1") // on arm-a (first free)
		r.row(a, armNodeB, proto.RunnerPoolPhaseStarted, false, "", "")
		r.row(a, "arm-c", proto.RunnerPoolPhaseReleasing, false, CodeCleanupUnresolved, "c")
		r.row(a, "arm-d", proto.RunnerPoolPhaseReleasing, true, "registration_busy", "")
		nodes := []string{armNodeA, armNodeB, "arm-c", "arm-d", "arm-e"}
		use := r.hold(HoldFleet, "run-1", nodes...)
		busy, err := r.holds.Busy(ctx, nodes)
		if err != nil || !reflect.DeepEqual(use, busy) || len(use) != 2 {
			t.Errorf("TC-1229-33(f) hold %v, Busy %v, %v", use, busy, err)
		}
		r.hold(HoldFleet, "run-2", armNodeB)
		r.holds.Release("run-1")
		if r.holds.Held()[armNodeB] == "" || r.holds.Held()[armNodeA] != "" {
			t.Errorf("TC-1229-33(g) after one release: %v", r.holds.Held())
		}
	})
}

// TC-1229-40(d), the holds half: a hold whose transaction is blocked past
// its context logs ERROR hold_unread with its kind and node count, keeps
// the hold, and returns inside its bound. That the 1 s context ended it is
// read from the error, not a wall clock (F-1233-84): a hold that ignored its
// context would answer SQLITE_BUSY at the store's 5 s busy timeout. The
// 10 s bound only catches a hang.
func TestHolds_TC1229_40_Unread(t *testing.T) {
	r := newRig(t)
	unlock := r.lockDB()
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() { _, err := r.holds.HoldForUpdate(ctx, armNodeA, "upd"); errc <- err }()
	var err error
	select {
	case err = <-errc:
	case <-time.After(10 * time.Second):
		t.Fatal("TC-1229-40(d) the blocked hold did not return")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("TC-1229-40(d) %v, want its context's deadline", err)
	}
	if r.holds.Held()[armNodeA] != reasonUpdateHold {
		t.Errorf("TC-1229-40(d) the hold was not kept: %v", r.holds.Held())
	}
	ev := r.log.events("runnerpools.hold_unread")
	if len(ev) != 1 || ev[0].Level.String() != "ERROR" || attrsOf(ev[0])["kind"] != "update" || attrsOf(ev[0])["nodes"] != "1" {
		t.Errorf("TC-1229-27 hold_unread %v", ev)
	}
}

// TC-1229-59: a hold racing Reserve, and racing BeginStart, never leaves a
// reserved row on the board; any unfreed row the board keeps is in the map
// the hold returned, and no row is made on it after the hold returns.
func TestHolds_TC1229_59_AtomicWithReserve(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA)
	p := r.poolOf(a, 2, armNodeA)
	for i := 0; i < 30; i++ {
		var use map[string]BoardUse
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = r.reserve(a, "group:1") }()
		go func() { defer wg.Done(); use = r.hold(HoldFleet, "run", armNodeA) }()
		wg.Wait()
		_, _ = r.reserve(a, "group:1") // after the hold returned
		if rows := r.rowsOf(a); len(rows) != 0 {
			t.Fatalf("TC-1229-59 vs Reserve, run %d: rows %+v, hold answered %v", i, rows, use)
		}
		r.holds.Release("run")
	}
	for i := 0; i < 30; i++ {
		got := r.mustReserve(a, "group:1")
		var use map[string]BoardUse
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = r.led.BeginStart(ctx, p.ID, got.Reservation.AttemptID, "start") }()
		go func() { defer wg.Done(); use = r.hold(HoldFleet, "run", armNodeA) }()
		wg.Wait()
		for _, row := range r.rowsOf(a) {
			if row.Phase == proto.RunnerPoolPhaseReserved {
				t.Fatalf("TC-1229-59 vs BeginStart, run %d: a reserved row is left", i)
			}
			if use[row.NodeID].AttemptID != row.AttemptID {
				t.Fatalf("TC-1229-59 vs BeginStart, run %d: row %+v is not in the hold's answer %v", i, row, use)
			}
		}
		r.holds.Release("run")
		_, _ = r.store.db.Exec(`DELETE FROM runner_pool_reservations`)
	}
}

// TC-1229-72 and TC-1229-73 (the holds half): each job's hold and start mark
// is its own; a release removes only that job's; BeginUpdate is the one
// compare-and-set and signals nothing; MarkStart never blocks on an
// unwaited mark and refuses another run's waited one.
func TestHolds_TC1229_72_73_StartPoint(t *testing.T) {
	r := newRig(t)
	h := r.holds
	r.hold(HoldFleet, "A", "x")
	r.hold(HoldFleet, "B", "x")
	h.Release("A", "x")
	if h.Held()["x"] != reasonFleetHold {
		t.Fatalf("TC-1229-72 B's hold went with A's: %v", h.Held())
	}
	ch := h.Changed()
	if !h.BeginUpdate("x", "B") {
		t.Fatal("TC-1229-73 B's BeginUpdate on a free board")
	}
	select {
	case <-ch:
		t.Error("TC-1229-73(e) BeginUpdate signalled Changed")
	default:
	}
	if h.Changed() != ch {
		t.Error("TC-1229-73(e) BeginUpdate replaced Changed's channel")
	}
	if h.BeginUpdate("x", "C") || h.UpdateHolder("x", "C") != "B" {
		t.Errorf("TC-1229-70 a second run passed the start point; holder %q", h.UpdateHolder("x", "C"))
	}
	if h.MarkStart("x", "C") {
		t.Error("TC-1229-74 an unwaited mark was added over B's waited mark")
	}
	r.hold(HoldUpdate, "child-of-B", "x")
	h.Release("B", "x")
	if h.UpdateHolder("x", "C") != "child-of-B" || h.BeginUpdate("x", "C") {
		t.Errorf("TC-1229-71 the update hold does not keep the start point: holder %q", h.UpdateHolder("x", "C"))
	}
	ch = h.Changed()
	h.Release("child-of-B")
	select {
	case <-ch:
	default:
		t.Error("TC-1229-73(a) the update hold's release did not signal Changed")
	}
	if !h.BeginUpdate("x", "C") {
		t.Error("TC-1229-73(a) C cannot start once B's update ended")
	}
	// Unwaited marks never block each other.
	if !h.MarkStart("y", "D") || !h.MarkStart("y", "E") {
		t.Error("TC-1229-42 two unwaited marks blocked each other")
	}
	h.Release("D")
	h.Release("E")
	h.Release("C")
	h.mu.Lock()
	left := len(h.starting) + len(h.holds)
	h.mu.Unlock()
	if left != 0 {
		t.Errorf("TC-1229-73(d) marks or holds leaked: %v %v", h.starting, h.holds)
	}
}

// TC-1229-54: what runs on each board, for a caller with apps.read.
func TestHolds_TC1229_54_ApplyRunning(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	coord := r.install(poolTileT) // on coordNode, granted
	pending := r.install(poolTileT)
	withApp := func(name, node string) *apps.App {
		now := time.Now().UTC()
		a := &apps.App{ID: ulid.Make().String(), Name: name, ComposeYAML: "services:\n  x:\n    image: " + name + "\n", TargetNode: node,
			LastStatus: proto.AppStatusStopped, CreatedAt: now, UpdatedAt: now}
		if err := r.apps.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	zeta, gitea := withApp("zeta", armNodeA), withApp("gitea", armNodeA)
	r.poolOf(coord, 3, armNodeA, armNodeB, "arm-d", "arm-e", "arm-f")
	r.row(coord, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
	r.row(coord, "arm-d", proto.RunnerPoolPhaseExited, false, "", "")
	r.row(coord, "arm-e", proto.RunnerPoolPhaseReleasing, false, CodeCleanupUnresolved, "c")
	r.row(coord, "arm-f", proto.RunnerPoolPhaseReleasing, true, "registration_busy", "")
	r.row(coord, "arm-c", proto.RunnerPoolPhaseStarting, false, "", "") // left the pool, job still running
	r.row(coord, armNodeB, proto.RunnerPoolPhaseReserved, false, "", "")
	r.bmc.set(amdNode, nil)
	// pending's record is not saved yet: it is still a coordinator.
	r.holds.d.Grant = fakeGrant{coord.ID: nil, pending.ID: &GrantRefusal{Err: ErrRecordPending, Reason: "pending"}}
	nodes := func() []*proto.Node {
		ns, _ := r.inv.List(ctx)
		return ns
	}
	read := authz.TaskOperations(authz.TaskView)
	ns := nodes()
	if err := r.holds.ApplyRunning(ctx, read, ns); err != nil {
		t.Fatal(err)
	}
	by := map[string][]proto.NodeWorkload{}
	for _, n := range ns {
		by[n.ID] = n.Running
	}
	wantA := []proto.NodeWorkload{{Kind: "app", AppID: gitea.ID, Name: "gitea"}, {Kind: "app", AppID: zeta.ID, Name: "zeta"},
		{Kind: "runner-pool", AppID: coord.ID, Name: coord.Name, JobRunning: true}}
	if !reflect.DeepEqual(by[armNodeA], wantA) {
		t.Errorf("TC-1229-54 %s\n got %+v\nwant %+v", armNodeA, by[armNodeA], wantA)
	}
	for _, id := range []string{armNodeB, "arm-d", "arm-e", "arm-f"} {
		if want := []proto.NodeWorkload{{Kind: "runner-pool", AppID: coord.ID, Name: coord.Name}}; !reflect.DeepEqual(by[id], want) {
			t.Errorf("TC-1229-54 %s (reserved, exited, unresolved, freed) shows %+v", id, by[id])
		}
	}
	if want := []proto.NodeWorkload{{Kind: "runner-pool", AppID: coord.ID, Name: coord.Name, JobRunning: true}}; !reflect.DeepEqual(by["arm-c"], want) {
		t.Errorf("TC-1229-54 a board running a job for a pool it left: %+v", by["arm-c"])
	}
	if want := []proto.NodeWorkload{{Kind: "bmc-host"}}; !reflect.DeepEqual(by[amdNode], want) {
		t.Errorf("TC-1229-54 the BMC host: %+v", by[amdNode])
	}
	// A board the read covered with nothing on it is listed empty, not left
	// unset: [] on the wire, not "not listed".
	for _, id := range []string{"arm-g", "arm-h"} {
		if got, ok := by[id]; !ok || got == nil || len(got) != 0 {
			t.Errorf("TC-1229-54 the idle board %s: %#v (present %v), want an empty non-nil list", id, got, ok)
		}
	}
	coords := 0
	for _, w := range by[coordNode] {
		if w.Kind == proto.NodeWorkloadRunnerPoolCoordinator {
			coords++
		}
	}
	if coords != 2 {
		t.Errorf("TC-1229-54 coordinator node: %+v, want two coordinators (granted and record pending)", by[coordNode])
	}
	// Without apps.read nothing is read or set.
	ns = nodes()
	r.bmc.set("", errors.New("must not be read"))
	if err := r.holds.ApplyRunning(ctx, authz.Set{}, ns); err != nil {
		t.Errorf("TC-1229-54 no apps.read: %v", err)
	}
	for _, n := range ns {
		if n.Running != nil {
			t.Errorf("TC-1229-54 no apps.read set %s: %+v", n.ID, n.Running)
		}
	}
	// A failed read is an error and sets nothing: the apps, the BMC host.
	r.bmc.set("", nil)
	r.holds.d.Apps = failingApps{}
	ns = nodes()
	if err := r.holds.ApplyRunning(ctx, read, ns); err == nil {
		t.Error("TC-1229-54 an Apps.List failure was not an error")
	}
	for _, n := range ns {
		if n.Running != nil {
			t.Errorf("TC-1229-54 a failed apps read set %s", n.ID)
		}
	}
	r.holds.d.Apps = r.apps
	r.bmc.set("", errors.New("must not be read"))
	ns = nodes()
	if err := r.holds.ApplyRunning(ctx, read, ns); err == nil || !strings.Contains(err.Error(), "BMC") {
		t.Errorf("TC-1229-54 BMC failure: %v", err)
	}
	for _, n := range ns {
		if n.Running != nil {
			t.Errorf("TC-1229-54 a failed read set %s", n.ID)
		}
	}
}

// fakeGrant grants the apps it maps to nil, refuses those it maps to a
// refusal with it, and refuses every other app as not a runner pool.
type fakeGrant map[string]*GrantRefusal

func (f fakeGrant) Check(_ context.Context, a *apps.App) (Binding, error) {
	r, ok := f[a.ID]
	switch {
	case !ok:
		return Binding{}, &GrantRefusal{Err: ErrNotRunnerPool, Reason: "not a runner pool"}
	case r != nil:
		return Binding{}, r
	}
	return Binding{}, nil
}

type failingApps struct{}

func (failingApps) List(context.Context) ([]*apps.App, error) {
	return nil, errors.New("apps store down")
}
