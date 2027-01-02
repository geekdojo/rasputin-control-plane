package runnerpools

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// TC-1229-01: a pool whose only member fails exactly one check has no
// eligible board; Reserve answers no_eligible_node, and the exclusion names
// the check. A member that runs the coordinator or ordinary apps is a free
// candidate.
func TestLedger_TC1229_01_Exclusions(t *testing.T) {
	cases := []struct {
		name   string
		member string
		setup  func(r *rig, a, other string)
		reason string
	}{
		{"no inventory row", "ghost", func(*rig, string, string) {}, "is not a node of this cluster"},
		{"firewall role", fwNode, func(r *rig, _, _ string) { r.live(fwNode) }, "a runner pool takes compute nodes only"},
		{"controlplane role", "arm-c", func(r *rig, _, _ string) {
			r.live("arm-c")
			r.node("arm-c", func(n *proto.Node) { n.Role = proto.RoleControlPlane })
		}, "a runner pool takes compute nodes only"},
		{"storage role", "arm-c", func(r *rig, _, _ string) {
			r.live("arm-c")
			r.node("arm-c", func(n *proto.Node) { n.Role = proto.RoleStorage })
		}, "a runner pool takes compute nodes only"},
		{"the BMC host", armNodeA, func(r *rig, _, _ string) { r.live(armNodeA); r.bmc.set(armNodeA, nil) }, "is the cluster's BMC host"},
		{"no architecture", noArch, func(r *rig, _, _ string) { r.live(noArch) }, "has not reported its architecture"},
		{"another architecture", amdNode, func(r *rig, _, _ string) { r.live(amdNode) }, "is an amd64 node"},
		{"stale", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.lastSeen(armNodeA, 45*time.Second)
		}, "it is stale"},
		{"offline", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.lastSeen(armNodeA, 10*time.Minute)
		}, "it is offline"},
		{"image unconfirmed", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.node(armNodeA, func(n *proto.Node) { n.ImageVersionConfirmedAt = nil })
		}, reasonImageUnconfirmed},
		{"no worker capability", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.node(armNodeA, func(n *proto.Node) { n.Capabilities = nil })
		}, reasonNoWorkerCap},
		{"runner image not ready", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.workers.notReady = map[string]bool{armNodeA: true}
		}, reasonImageNotReady},
		{"a bmc hold", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.hold(HoldBMC, "bmc-job", armNodeA)
		}, reasonBMCHold},
		{"an update hold", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.hold(HoldUpdate, "update-job", armNodeA)
		}, reasonUpdateHold},
		{"an open fleet hold", armNodeA, func(r *rig, _, _ string) {
			r.live(armNodeA)
			r.hold(HoldFleet, "fleet-run", armNodeA)
		}, reasonFleetHold},
		{"another pool's unfreed row", armNodeA, func(r *rig, _, other string) {
			r.live(armNodeA)
			oa := r.app(other)
			r.poolOf(oa, 2, armNodeA)
			r.row(oa, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
		}, reasonOtherPool},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			ctx := context.Background()
			a := r.install(poolTileT)
			other := r.install(poolTileT)
			r.poolOf(a, 2, c.member)
			c.setup(r, a.ID, other.ID)
			n, excl, err := r.svc.Eligible(ctx, r.settings(a))
			if err != nil || n != 0 {
				t.Errorf("TC-1229-01 %s: Eligible = %d, %v; want 0", c.name, n, err)
			}
			if got := reasonsOf(excl)[c.member]; !strings.Contains(got, c.reason) {
				t.Errorf("TC-1229-01 %s: exclusion %q, want it to name %q", c.name, got, c.reason)
			}
			before := len(r.rowsOf(a))
			_, err = r.reserve(a, "group:1")
			var ref *Refusal
			if !errors.As(err, &ref) || ref.Code != proto.RunnerPoolNoEligibleNode || !strings.Contains(ref.Message, "no free eligible board") {
				t.Errorf("TC-1229-01 %s: Reserve = %v, want no_eligible_node with \"no free eligible board\"", c.name, err)
			}
			if got := len(r.rowsOf(a)); got != before {
				t.Errorf("TC-1229-01 %s: %d rows after a refused Reserve, want %d", c.name, got, before)
			}
		})
	}
	// The coordinator's own node, a node with two ordinary apps, and one with
	// both, are free candidates.
	for _, c := range []struct {
		name string
		prep func(r *rig)
	}{
		{"runs the coordinator", func(*rig) {}},
		{"runs two apps", func(r *rig) {
			r.installCompose("", "services:\n  a:\n    image: a\n", 0)
			r.installCompose("", "services:\n  b:\n    image: b\n", 0)
		}},
		{"runs both", func(r *rig) { r.installCompose("", "services:\n  a:\n    image: a\n", 0) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			a := r.install(poolTileT) // on coordNode
			c.prep(r)                 // ordinary apps land on coordNode too
			r.live(coordNode)
			r.poolOf(a, 2, coordNode)
			if n, _, err := r.svc.Eligible(context.Background(), r.settings(a)); err != nil || n != 1 {
				t.Errorf("TC-1229-01 %s: Eligible = %d, %v; want 1", c.name, n, err)
			}
			got, err := r.reserve(a, "group:1")
			if err != nil || got.Reservation == nil || got.Reservation.NodeID != coordNode {
				t.Errorf("TC-1229-01 %s: Reserve = %+v, %v; want a reservation on %s", c.name, got.Reservation, err, coordNode)
			}
		})
	}
}

// TC-1229-02: a member passing every check is reserved: phase reserved,
// node_clean 0, the caller's target key and the settings generation, shown
// by List, with seq risen.
func TestLedger_TC1229_02_Reserve(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a := r.install(poolTileT)
	p := r.poolOf(a, 2, armNodeA)
	r.live(armNodeA)
	before := r.seq()
	got, err := r.reserve(a, "repo:42")
	if err != nil {
		t.Fatal(err)
	}
	res := got.Reservation
	if res.NodeID != armNodeA || res.Phase != proto.RunnerPoolPhaseReserved || res.NodeClean || res.TargetKey != "repo:42" || res.Generation != p.Generation {
		t.Errorf("TC-1229-02 reservation %+v", res)
	}
	if got.Seq <= before || r.seq() != got.Seq {
		t.Errorf("TC-1229-02 seq %d → %d (reply %d)", before, r.seq(), got.Seq)
	}
	seq, rows, err := r.led.List(ctx, p.ID, 0)
	if err != nil || seq != got.Seq || len(rows) != 1 || rows[0] != *res {
		t.Errorf("TC-1229-02 List = %d, %+v, %v", seq, rows, err)
	}
	if ev := r.log.events("runnerpools.reserved"); len(ev) != 1 || attrsOf(ev[0])["node_id"] != armNodeA || attrsOf(ev[0])["phase"] != "reserved" {
		t.Errorf("TC-1229-27 reserved log: %v", ev)
	}
}

// TC-1229-03: each row and board is counted once: an own started row on a
// board that goes offline, is held or leaves the pool still counts once.
func TestLedger_TC1229_03_CountedOnce(t *testing.T) {
	members := append([]string{armNodeA, armNodeB}, rigBoards[:4]...)
	for _, c := range []struct {
		name string
		edit func(r *rig, a string) []string
	}{
		{"offline", func(r *rig, _ string) []string {
			r.lastSeen(armNodeA, 10*time.Minute)
			return members
		}},
		{"fleet hold", func(r *rig, _ string) []string {
			r.hold(HoldFleet, "run", armNodeA)
			return members
		}},
		{"removed from the members", func(*rig, string) []string { return append([]string{armNodeB}, rigBoards[:4]...) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			a := r.install(poolTileT)
			r.live(append(members, rigBoards...)...)
			r.poolOf(a, 6, members...)
			r.row(a, armNodeA, proto.RunnerPoolPhaseStarted, false, "", "")
			now := c.edit(r, a.ID)
			r.poolOf(a, 6, now...)
			n, _, err := r.svc.Eligible(context.Background(), r.settings(a))
			if err != nil || n != 6 {
				t.Errorf("TC-1229-03 %s: Eligible %d, %v; want 6", c.name, n, err)
			}
			if capacity := min(6, n) - len(r.rowsOf(a)); capacity != 5 {
				t.Errorf("TC-1229-03 %s: capacity %d, want 5", c.name, capacity)
			}
		})
	}
	t.Run("a freed kept row", func(t *testing.T) {
		r := newRig(t)
		a := r.install(poolTileT)
		r.live(members...)
		r.poolOf(a, 6, members...)
		r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, true, "registration_busy", "")
		n, _, err := r.svc.Eligible(context.Background(), r.settings(a))
		if err != nil || n != 7 || len(r.rowsOf(a)) != 1 || min(6, n)-1 != 5 {
			t.Errorf("TC-1229-03 freed kept row: Eligible %d, %v; want 7, with capacity 5", n, err)
		}
	})
}

// TC-1229-04: an offline and a stale member are never counted or picked.
func TestLedger_TC1229_04_NoPhantomCapacity(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB, "arm-c")
	r.lastSeen(armNodeA, 10*time.Minute)
	r.lastSeen(armNodeB, 45*time.Second)
	r.poolOf(a, 5, armNodeA, armNodeB, "arm-c")
	if n, _, _ := r.svc.Eligible(context.Background(), r.settings(a)); n != 1 {
		t.Errorf("TC-1229-04 Eligible %d, want 1", n)
	}
	for i := 0; i < 3; i++ {
		_, _ = r.reserve(a, "group:1")
	}
	if got := nodesOf(r.rowsOf(a)); !reflect.DeepEqual(got, []string{"arm-c"}) {
		t.Errorf("TC-1229-04 reserved on %v, want only arm-c", got)
	}
}

// TC-1229-06: a version with no worker digest for the pool's architecture
// has nothing eligible, and Reserve says so.
func TestLedger_TC1229_06_NoWorkerImage(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA)
	r.poolOf(a, 2, armNodeA)
	set := r.settings(a)
	set.Binding.Worker.Platforms = set.Binding.Worker.Platforms[1:] // amd64 only
	if n, _, err := r.svc.Eligible(context.Background(), set); n != 0 || !errors.Is(err, errNoWorkerImage) {
		t.Errorf("TC-1229-06 Eligible %d, %v", n, err)
	}
	if n, err := r.svc.eligibleCount(context.Background(), set); n != 0 || err != nil {
		t.Errorf("TC-1229-06 capacity count %d, %v; want 0", n, err)
	}
	_, _, err := r.led.Reserve(context.Background(), ReserveRequest{AppID: a.ID, TargetKey: "group:1", Settings: set, Candidates: []string{armNodeA}})
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Code != proto.RunnerPoolNoEligibleNode || !strings.Contains(ref.Message, "no worker image for arm64") {
		t.Errorf("TC-1229-06 Reserve = %v", err)
	}
}

// TC-1229-07: one limit across scale sets.
func TestLedger_TC1229_07_OneLimit(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB, "arm-c")
	r.poolOf(a, 2, armNodeA, armNodeB, "arm-c")
	var codes []string
	var last error
	for _, k := range []string{"group:1", "group:2", "group:1"} {
		_, last = r.reserve(a, k)
		codes = append(codes, codeOf(last))
	}
	var ref *Refusal
	if !reflect.DeepEqual(codes, []string{"ok", "ok", proto.RunnerPoolAtLimit}) || !errors.As(last, &ref) ||
		ref.Message != "The pool is at its running-job limit of 2." || len(r.rowsOf(a)) != 2 {
		t.Errorf("TC-1229-07 codes %v, last %v, rows %d", codes, last, len(r.rowsOf(a)))
	}
}

// TC-1229-08: every row counts against the limit, whatever its phase or
// refusal.
func TestLedger_TC1229_08_EveryRowInTheLimit(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	states := []struct {
		phase string
		clean bool
		code  string
	}{
		{proto.RunnerPoolPhaseReserved, false, ""}, {proto.RunnerPoolPhaseStarting, false, ""}, {proto.RunnerPoolPhaseStarted, false, ""},
		{proto.RunnerPoolPhaseStartRefused, false, ""}, {proto.RunnerPoolPhaseExited, false, ""}, {proto.RunnerPoolPhaseReleasing, false, ""},
		{proto.RunnerPoolPhaseRetiring, false, ""}, {proto.RunnerPoolPhaseReleasing, false, CodeCleanupUnresolved},
		{proto.RunnerPoolPhaseReleasing, true, "registration_busy"}, {proto.RunnerPoolPhaseReleasing, true, "github_unavailable"},
		{proto.RunnerPoolPhaseReleasing, false, "conflict"},
	}
	nodes := []string{}
	for i := range states {
		id := "n" + string(rune('a'+i))
		nodes = append(nodes, id)
		if err := r.inv.Insert(context.Background(), &proto.Node{ID: id, Role: proto.RoleCompute, Architecture: "arm64", FirstSeen: time.Now(), LastSeen: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	r.live(append(nodes, "arm-c")...)
	r.poolOf(a, len(states), append(nodes, "arm-c")...)
	for i, s := range states {
		r.row(a, nodes[i], s.phase, s.clean, s.code, "")
	}
	before := r.rowsOf(a)
	if _, err := r.reserve(a, "group:1"); codeOf(err) != proto.RunnerPoolAtLimit {
		t.Errorf("TC-1229-08 Reserve: %s, want at_limit", codeOf(err))
	}
	if !reflect.DeepEqual(r.rowsOf(a), before) {
		t.Error("TC-1229-08 the rows changed")
	}
}

// TC-1229-09: lowering the limit below the live rows refuses Reserve and
// keeps every row's phase.
func TestLedger_TC1229_09_CapBelowDemand(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB, "arm-c", "arm-d")
	r.poolOf(a, 4, armNodeA, armNodeB, "arm-c", "arm-d")
	for i := 0; i < 3; i++ {
		if _, err := r.reserve(a, "group:1"); err != nil {
			t.Fatal(err)
		}
	}
	p, _, _ := r.store.Pool(ctx, a.ID)
	_, before, _ := r.led.List(ctx, p.ID, 0)
	if _, err := r.svc.SetMaxRunning(ctx, a.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reserve(a, "group:1"); codeOf(err) != proto.RunnerPoolAtLimit {
		t.Errorf("TC-1229-09 Reserve: %s", codeOf(err))
	}
	if _, after, _ := r.led.List(ctx, p.ID, 0); !reflect.DeepEqual(before, after) || len(after) != 3 {
		t.Errorf("TC-1229-09 rows %v → %v", before, after)
	}
}

// TC-1229-10 and TC-1229-11: the limit and generation are read inside the
// transaction: 0 answers paused, and a change committed after the snapshot
// answers stale_generation with the new generation; neither writes a row.
func TestLedger_TC1229_10_11_PausedAndStale(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	r.poolOf(a, 2, armNodeA, armNodeB)
	set := r.settings(a)
	req := ReserveRequest{AppID: a.ID, TargetKey: "group:1", Settings: set, Candidates: []string{armNodeA}}
	g, _ := r.svc.SetMaxRunning(ctx, a.ID, 0)
	req.Settings.Generation = g
	if _, _, err := r.led.Reserve(ctx, req); codeOf(err) != proto.RunnerPoolPaused {
		t.Errorf("TC-1229-10 limit 0: %s", codeOf(err))
	}
	for name, change := range map[string]func() uint64{
		"SetMaxRunning": func() uint64 { g, _ := r.svc.SetMaxRunning(ctx, a.ID, 2); return g },
		"SetMembers": func() uint64 {
			p, _ := r.store.SetMembers(ctx, a.ID, "", "arm64", []string{armNodeA, armNodeB}, time.Now())
			return p.Generation
		},
	} {
		snap := r.settings(a)
		now := change()
		_, _, err := r.led.Reserve(ctx, ReserveRequest{AppID: a.ID, TargetKey: "group:1", Settings: snap, Candidates: []string{armNodeA}})
		var ref *Refusal
		if !errors.As(err, &ref) || ref.Code != proto.RunnerPoolStaleGeneration || ref.CurrentGeneration != now || now != snap.Generation+1 {
			t.Errorf("TC-1229-11 %s: %v (current %d), want stale_generation with %d", name, err, ref.CurrentGeneration, snap.Generation+1)
		}
	}
	if r.rowCount() != 0 {
		t.Errorf("TC-1229-10/11 %d rows written", r.rowCount())
	}
}

// TC-1229-12: one unfreed attempt per board, across pools; a freed kept row
// lets another pool reserve the board.
func TestLedger_TC1229_12_OneUnfreedPerNode(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a, b := r.install(poolTileT), r.install(poolTileT)
	r.live(armNodeA)
	r.poolOf(a, 2, armNodeA)
	r.poolOf(b, 2, armNodeA)
	if _, err := r.reserve(a, "group:1"); err != nil {
		t.Fatal(err)
	}
	if n, excl, _ := r.svc.Eligible(ctx, r.settings(b)); n != 0 || !strings.Contains(reasonsOf(excl)[armNodeA], reasonOtherPool) {
		t.Errorf("TC-1229-12 B's Eligible %d, %v", n, excl)
	}
	if _, err := r.reserve(b, "group:1"); codeOf(err) != proto.RunnerPoolNoEligibleNode {
		t.Errorf("TC-1229-12 B's Reserve: %s", codeOf(err))
	}
	insert := func() error {
		_, err := r.store.db.Exec(`INSERT INTO runner_pool_reservations (attempt_id, pool_id, app_id, node_id, target_key, phase,
            generation, node_generation, compose_sha256, admission, created_at, updated_at) VALUES (?, 'p', 'a', ?, 'group:1', 'reserved', 1, 1, '', '{}', 1, 1)`,
			ulid.Make().String(), armNodeA)
		return err
	}
	if err := insert(); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Errorf("TC-1229-12 a second unfreed insert: %v, want the partial unique index to refuse it", err)
	}
	r.free(armNodeA)
	if _, err := r.reserve(b, "group:1"); err != nil {
		t.Errorf("TC-1229-12 B after A's row freed: %v", err)
	}
	var freed, unfreed int
	_ = r.store.db.QueryRow(`SELECT COUNT(*) FILTER (WHERE node_clean = 1), COUNT(*) FILTER (WHERE node_clean = 0) FROM runner_pool_reservations WHERE node_id = ?`, armNodeA).Scan(&freed, &unfreed)
	if freed != 1 || unfreed != 1 {
		t.Errorf("TC-1229-12 rows on X: %d freed, %d unfreed", freed, unfreed)
	}
	if err := insert(); err == nil {
		t.Error("TC-1229-12 a further unfreed insert was accepted")
	}
}

// TC-1229-13: node generations rise strictly, are at least the clock's
// UnixMilli, and exceed every earlier one after the table is lost once the
// clock moved on.
func TestLedger_TC1229_13_NodeGeneration(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a, b := r.install(poolTileT), r.install(poolTileT)
	r.live(armNodeA)
	r.poolOf(a, 5, armNodeA)
	r.poolOf(b, 5, armNodeA)
	var gens []uint64
	reserveOn := func(app *apps.App) {
		got, err := r.reserve(app, "group:1")
		if err != nil {
			t.Fatal(err)
		}
		row, _, _ := rowByID(ctx, r.store.db, got.Reservation.AttemptID)
		if row.NodeGeneration < uint64(r.clock.Now().UnixMilli()) {
			t.Errorf("TC-1229-13(b) generation %d below the clock %d", row.NodeGeneration, r.clock.Now().UnixMilli())
		}
		gens = append(gens, row.NodeGeneration)
		r.free(armNodeA)
	}
	for _, app := range []*apps.App{a, b, a, b} {
		reserveOn(app)
	}
	if _, err := r.store.db.Exec(`DELETE FROM runner_pool_node_generations`); err != nil {
		t.Fatal(err)
	}
	r.clock.advance(time.Second)
	reserveOn(a)
	for i := 1; i < len(gens); i++ {
		if gens[i] <= gens[i-1] {
			t.Errorf("TC-1229-13 generations %v do not rise strictly", gens)
		}
	}
}

// TC-1229-14: StartRecord returns what the attempt was reserved with.
func TestLedger_TC1229_14_StartRecord(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a := r.install(poolTileT)
	r.live(armNodeA)
	p := r.poolOf(a, 2, armNodeA)
	reach := DefaultReach()
	reach.Mesh, reach.MeshEntries = true, []string{"100.64.0.9"}
	if _, err := r.store.SetReach(ctx, a.ID, reach, time.Now()); err != nil {
		t.Fatal(err)
	}
	set := r.settings(a)
	got, err := r.reserve(a, "group:7")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := r.led.StartRecord(ctx, got.Reservation.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	row, _, _ := rowByID(ctx, r.store.db, got.Reservation.AttemptID)
	img, _ := workerImage(set.Binding, "arm64")
	want := proto.RunnerWorkerAdmitCmd{Version: 1, NodeID: armNodeA, CorrelationID: got.Reservation.AttemptID,
		Scope: proto.RunnerWorkerScope{PoolID: p.ID, Generation: row.NodeGeneration, AttemptID: got.Reservation.AttemptID}, Image: img, Reach: set.Reach}
	if rec.PoolID != p.ID || rec.NodeID != armNodeA || rec.TargetKey != "group:7" || rec.Generation != set.Generation ||
		rec.ComposeSHA256 != a.ComposeSHA256 || !reflect.DeepEqual(rec.Admission, want) {
		t.Errorf("TC-1229-14 record %+v\nwant admission %+v", rec, want)
	}
	if _, err := r.led.StartRecord(ctx, ulid.Make().String()); !errors.Is(err, ErrNoReservation) || codeOf(ledgerErr(err)) != proto.RunnerPoolNotFound {
		t.Errorf("TC-1229-14 unknown attempt: %v", err)
	}
}

// TC-1229-15: BeginStart's phase table, and a reserved row on a held board
// deleted rather than started.
func TestLedger_TC1229_15_BeginStart(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA)
	p := r.poolOf(a, 9, armNodeA, armNodeB, "arm-c", "arm-d", "arm-e", "arm-f", "arm-g", "arm-h")
	got := r.mustReserve(a, "group:1")
	before := r.seq()
	if _, err := r.led.BeginStart(ctx, p.ID, got.Reservation.AttemptID, "job-1"); err != nil {
		t.Fatal(err)
	}
	row, _, _ := rowByID(ctx, r.store.db, got.Reservation.AttemptID)
	if row.Phase != proto.RunnerPoolPhaseStarting || row.JobID != "job-1" || r.seq() != before+1 {
		t.Errorf("TC-1229-15 reserved → %s job %q seq %d→%d", row.Phase, row.JobID, before, r.seq())
	}
	if _, err := r.led.BeginStart(ctx, p.ID, got.Reservation.AttemptID, "job-2"); codeOf(ledgerErr(err)) != proto.RunnerPoolStarting {
		t.Errorf("TC-1229-15 starting: %v", err)
	}
	for i, ph := range []string{proto.RunnerPoolPhaseStarted, proto.RunnerPoolPhaseStartRefused, proto.RunnerPoolPhaseReleasing,
		proto.RunnerPoolPhaseRetiring, proto.RunnerPoolPhaseExited} {
		id := r.row(a, rigBoards[i], ph, false, "", "")
		if _, err := r.led.BeginStart(ctx, p.ID, id, "j"); codeOf(ledgerErr(err)) != proto.RunnerPoolConflict {
			t.Errorf("TC-1229-15 %s: %v, want conflict", ph, err)
		}
	}
	if _, err := r.led.BeginStart(ctx, p.ID, ulid.Make().String(), "j"); codeOf(ledgerErr(err)) != proto.RunnerPoolNotFound {
		t.Errorf("TC-1229-15 no row: %v", err)
	}
	for _, kind := range []HoldKind{HoldBMC, HoldUpdate, HoldFleet} {
		t.Run(string(kind), func(t *testing.T) {
			r := newRig(t)
			a := r.install(poolTileT)
			p := r.poolOf(a, 2, armNodeA)
			r.hold(kind, "job", armNodeA)
			id := r.row(a, armNodeA, proto.RunnerPoolPhaseReserved, false, "", "")
			before := r.seq()
			if _, err := r.led.BeginStart(ctx, p.ID, id, "start-job"); !errors.Is(err, ErrNoReservation) {
				t.Errorf("TC-1229-15 held %s: %v, want not_found", kind, err)
			}
			if r.rowCount() != 0 || r.seq() != before+1 {
				t.Errorf("TC-1229-15 held %s: %d rows, seq %d→%d", kind, r.rowCount(), before, r.seq())
			}
		})
	}
}

// TC-1229-16: FinishStart and FinishStartByJob.
func TestLedger_TC1229_16_FinishStart(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	p := r.poolOf(a, 9, armNodeA, armNodeB, "arm-c", "arm-d")
	r.live(armNodeA, armNodeB, "arm-c", "arm-d")
	begin := func(job string) string {
		got := r.mustReserve(a, "group:1")
		if _, err := r.led.BeginStart(ctx, p.ID, got.Reservation.AttemptID, job); err != nil {
			t.Fatal(err)
		}
		return got.Reservation.AttemptID
	}
	ok := begin("j1")
	if err := r.led.FinishStart(ctx, ok, &runnerstart.Result{RunnerID: 7, ScaleSetID: 3}, nil); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := rowByID(ctx, r.store.db, ok); row.Phase != proto.RunnerPoolPhaseStarted || row.RunnerID != 7 || row.ScaleSetID != 3 {
		t.Errorf("TC-1229-16 started: %+v", row)
	}
	if err := r.led.FinishStart(ctx, ok, &runnerstart.Result{}, nil); !errors.Is(err, ErrPastStarting) {
		t.Errorf("TC-1229-16 past starting: %v", err)
	}
	if err := r.led.FinishStart(ctx, ulid.Make().String(), nil, nil); !errors.Is(err, ErrNoReservation) {
		t.Errorf("TC-1229-16 no row: %v", err)
	}
	ref := begin("j2")
	if err := r.led.FinishStart(ctx, ref, nil, &runnerstart.Refusal{Code: "node_refused", Message: "no"}); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := rowByID(ctx, r.store.db, ref); row.Phase != proto.RunnerPoolPhaseStartRefused || row.RefusalCode != "node_refused" {
		t.Errorf("TC-1229-16 refused: %+v", row)
	}
	byJob := begin("j3")
	if err := r.led.FinishStartByJob(ctx, "j3", CodeJobFailed); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := rowByID(ctx, r.store.db, byJob); row.Phase != proto.RunnerPoolPhaseStartRefused || row.RefusalCode != CodeJobFailed {
		t.Errorf("TC-1229-16 by job: %+v", row)
	}
	before := r.seq()
	if err := r.led.FinishStartByJob(ctx, "no-such-job", CodeJobFailed); err != nil || r.seq() != before {
		t.Errorf("TC-1229-16 no such job: %v, seq %d→%d", err, before, r.seq())
	}
}

// TC-1229-19: BeginStart and Release racing on one reserved row end with
// the row starting and Release answered starting, or the row gone and
// BeginStart answered not_found.
func TestLedger_TC1229_19_StartAgainstRelease(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA)
	p := r.poolOf(a, 2, armNodeA)
	tally := map[string]int{}
	for i := 0; i < 40; i++ {
		got := r.mustReserve(a, "group:1")
		id := got.Reservation.AttemptID
		var berr, rerr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, berr = r.led.BeginStart(ctx, p.ID, id, "j") }()
		go func() { defer wg.Done(); _, rerr = r.cleanup.Release(ctx, p.ID, id) }()
		wg.Wait()
		row, exists, _ := rowByID(ctx, r.store.db, id)
		switch {
		case exists && row.Phase == proto.RunnerPoolPhaseStarting && berr == nil && errors.Is(rerr, ErrAlreadyStarting):
			tally["started"]++
			_, _ = r.store.db.Exec(`DELETE FROM runner_pool_reservations WHERE attempt_id = ?`, id)
		case !exists && rerr == nil && errors.Is(berr, ErrNoReservation):
			tally["released"]++
		default:
			t.Fatalf("TC-1229-19 run %d: row %+v (exists %v), BeginStart %v, Release %v", i, row, exists, berr, rerr)
		}
	}
	t.Logf("TC-1229-19 outcomes: %v", tally)
}

// TC-1229-20: the reservations long poll. Each part asserts a fact, not a
// wall-clock bound (F-1233-84): the ledger's Hold is set to MaxListHold, and
// a List that returns at Hold answers the seq it read before it waited, so a
// List that answers the new seq was woken by the commit. hangBound only
// catches a List that never returns.
func TestLedger_TC1229_20_LongPoll(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB, "arm-c", "arm-d")
	p := r.poolOf(a, 5, armNodeA, armNodeB, "arm-c", "arm-d")
	r.mustReserve(a, "group:1")
	seq := r.seq()
	held := r.led.d.Hold
	r.led.d.Hold = MaxListHold
	const hangBound = 2 * MaxListHold
	// list runs List in its own goroutine, and answers a func that waits for
	// its return.
	list := func(ctx context.Context, after uint64) func() (uint64, error) {
		type res struct {
			s   uint64
			err error
		}
		ch := make(chan res, 1)
		go func() { s, _, err := r.led.List(ctx, p.ID, after); ch <- res{s, err} }()
		return func() (uint64, error) {
			select {
			case got := <-ch:
				return got.s, got.err
			case <-time.After(hangBound):
				t.Fatalf("TC-1229-20 List(after %d) did not return in %s", after, hangBound)
				return 0, nil
			}
		}
	}
	waiting := make(chan struct{}, 8)
	signal := func() {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	awaitWait := func(part string) {
		select {
		case <-waiting:
		case <-time.After(hangBound):
			t.Fatalf("TC-1229-20(%s) List never reached its wait", part)
		}
	}
	// (a) seq past after answers at once: List never reaches its wait.
	r.led.afterRead = signal
	if s, err := list(ctx, seq-1)(); err != nil || s != seq || len(waiting) != 0 {
		t.Errorf("TC-1229-20(a) %d, %v, waited %v", s, err, len(waiting) != 0)
	}
	// (b) a commit wakes a waiting List: it answers the commit's seq before
	// Hold.
	wait := list(ctx, seq)
	awaitWait("b")
	r.mustReserve(a, "group:1")
	if s, err := wait(); err != nil || s != seq+1 {
		t.Errorf("TC-1229-20(b) %d, %v, want seq %d: the commit did not wake it", s, err, seq+1)
	}
	// (c) a commit between the read and the wait still wakes it.
	seq = r.seq()
	r.led.afterRead = func() { r.led.afterRead = nil; r.mustReserve(a, "group:1") }
	if s, _, _ := r.led.List(ctx, p.ID, seq); s != seq+1 {
		t.Errorf("TC-1229-20(c) seq %d, want %d: the commit did not wake it", s, seq+1)
	}
	// (d) no change returns at Hold with the same seq.
	r.led.d.Hold = held
	seq = r.seq()
	start := time.Now()
	if s, _, err := r.led.List(ctx, p.ID, seq); s != seq || err != nil || time.Since(start) < 250*time.Millisecond {
		t.Errorf("TC-1229-20(d) %d, %v after %s", s, err, time.Since(start))
	}
	r.led.d.Hold = MaxListHold
	// (e) it returns on context cancel, long before Hold.
	cctx, cancel := context.WithCancel(ctx)
	r.led.afterRead = cancel
	if _, err := list(cctx, seq)(); !errors.Is(err, context.Canceled) {
		t.Errorf("TC-1229-20(e) %v, want context.Canceled", err)
	}
	// (f) while a List waits, Reserve, a hold and SetMaxRunning finish, and
	// the List is still waiting: it holds no connection while it waits.
	fctx, fcancel := context.WithCancel(ctx)
	r.led.afterRead = signal
	wait = list(fctx, r.seq()+100)
	awaitWait("f")
	for name, op := range map[string]func() error{
		"Reserve": func() error { _, err := r.reserve(a, "group:1"); return err },
		"hold":    func() error { _, err := r.holds.HoldForUpdate(ctx, "arm-a", "u"); return err },
		"SetMaxRunning": func() error {
			_, err := r.svc.SetMaxRunning(ctx, a.ID, 4)
			return err
		},
	} {
		if err := op(); err != nil {
			t.Errorf("TC-1229-20(f) %s: %v", name, err)
		}
	}
	fcancel()
	if _, err := wait(); !errors.Is(err, context.Canceled) {
		t.Errorf("TC-1229-20(f) the List returned %v before the calls finished, want it still waiting", err)
	}
}

// TC-1229-21: List returns every row of the pool, freed kept rows included,
// with the wire fields and no cleanup job.
func TestLedger_TC1229_21_ListContent(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a, b := r.install(poolTileT), r.install(poolTileT)
	r.poolOf(a, 5, armNodeA, armNodeB)
	r.poolOf(b, 5, "arm-c")
	id1 := r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, true, "registration_busy", "")
	id2 := r.row(a, armNodeB, proto.RunnerPoolPhaseReleasing, false, CodeCleanupUnresolved, "corr-1")
	r.row(b, "arm-c", proto.RunnerPoolPhaseStarted, false, "", "")
	if _, err := r.store.db.Exec(`UPDATE runner_pool_reservations SET runner_id = 9, scale_set_id = 4, cleanup_job_id = 'cj' WHERE attempt_id = ?`, id2); err != nil {
		t.Fatal(err)
	}
	p, _, _ := r.store.Pool(ctx, a.ID)
	_, rows, err := r.led.List(ctx, p.ID, 0)
	if err != nil || len(rows) != 2 {
		t.Fatalf("TC-1229-21 rows %v, %v", rows, err)
	}
	got := map[string]proto.RunnerPoolReservation{rows[0].AttemptID: rows[0], rows[1].AttemptID: rows[1]}
	if !got[id1].NodeClean || got[id1].RefusalCode != "registration_busy" {
		t.Errorf("TC-1229-21 freed row %+v", got[id1])
	}
	want := proto.RunnerPoolReservation{AttemptID: id2, NodeID: armNodeB, TargetKey: "group:1", Phase: proto.RunnerPoolPhaseReleasing,
		RefusalCode: CodeCleanupUnresolved, CorrelationID: "corr-1", Generation: p.Generation, RunnerID: 9, ScaleSetID: 4}
	if got[id2] != want {
		t.Errorf("TC-1229-21 row\n got %+v\nwant %+v", got[id2], want)
	}
	raw, _ := json.Marshal(got[id2])
	for _, k := range []string{`"attemptId"`, `"nodeId"`, `"targetKey"`, `"phase"`, `"nodeClean"`, `"refusalCode"`, `"correlationId"`, `"generation"`, `"runnerId"`, `"scaleSetId"`} {
		if !strings.Contains(string(raw), k) {
			t.Errorf("TC-1229-21 wire has no %s: %s", k, raw)
		}
	}
	if strings.Contains(string(raw), "cleanupJob") || strings.Contains(string(raw), `"cj"`) {
		t.Errorf("TC-1229-21 the cleanup job is on the wire: %s", raw)
	}
}

// TC-1229-24: a board whose row's cleanup is unresolved is never a free
// candidate in any pool; its row counts once in the limit and Eligible.
func TestLedger_TC1229_24_Unresolved(t *testing.T) {
	r := newRig(t)
	a, b := r.install(poolTileT), r.install(poolTileT)
	members := append([]string{armNodeA, armNodeB}, rigBoards[:4]...)
	r.live(members...)
	r.poolOf(a, 6, members...)
	r.poolOf(b, 6, armNodeA)
	r.row(a, armNodeA, proto.RunnerPoolPhaseReleasing, false, CodeCleanupUnresolved, "corr-9")
	n, excl, err := r.svc.Eligible(context.Background(), r.settings(a))
	if err != nil || n != 6 || min(6, n)-len(r.rowsOf(a)) != 5 {
		t.Errorf("TC-1229-24 Eligible %d, %v", n, err)
	}
	if !strings.Contains(reasonsOf(excl)[armNodeA], "corr-9") {
		t.Errorf("TC-1229-24 exclusion %v", excl)
	}
	if nb, _, _ := r.svc.Eligible(context.Background(), r.settings(b)); nb != 0 {
		t.Errorf("TC-1229-24 pool B counts the board: %d", nb)
	}
	for i := 0; i < 5; i++ {
		r.mustReserve(a, "group:1")
	}
	for _, row := range r.rowsOf(a) {
		if row.NodeID == armNodeA && row.RefusalCode != CodeCleanupUnresolved {
			t.Error("TC-1229-24 the unresolved board was reserved")
		}
	}
}

// TC-1229-25: a failed inventory, WorkerPath, database or BMC read answers
// unavailable (a wrapped error), writing nothing.
func TestLedger_TC1229_25_FailClosed(t *testing.T) {
	for _, c := range []struct {
		name   string
		break_ func(r *rig) func()
	}{
		{"inventory", func(r *rig) func() { r.svc.d.Nodes = failingNodes{r.inv}; return func() {} }},
		{"worker path", func(r *rig) func() { r.workers.err = errors.New("probe failed"); return func() {} }},
		{"bmc", func(r *rig) func() { r.bmc.set("", errors.New("setup store down")); return func() {} }},
		{"database", func(r *rig) func() { return r.lockDB() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			a := r.install(poolTileT)
			r.live(armNodeA)
			p := r.poolOf(a, 2, armNodeA)
			before := r.seq()
			unlock := c.break_(r)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			_, cerr := r.svc.Capacity(ctx, callerOf(a))
			_, rerr := r.svc.Reserve(ctx, callerOf(a), p.ID, p.Generation, "group:1")
			unlock()
			for name, err := range map[string]error{"Capacity": cerr, "Reserve": rerr} {
				var ref *Refusal
				if err == nil || errors.As(err, &ref) {
					t.Errorf("TC-1229-25 %s %s: %v, want a failure (answered unavailable)", c.name, name, err)
				}
			}
			if r.rowCount() != 0 || r.seq() != before {
				t.Errorf("TC-1229-25 %s: %d rows, seq %d→%d", c.name, r.rowCount(), before, r.seq())
			}
		})
	}
}

// TC-1229-26 (the ledger and holds): each constructor refuses a nil field.
func TestLedger_TC1229_26_Constructors(t *testing.T) {
	r := newRig(t)
	ld := r.led.d
	for _, f := range []string{"Store", "Held", "NewID", "Now", "Log"} {
		d := ld
		reflect.ValueOf(&d).Elem().FieldByName(f).SetZero()
		if _, err := NewLedger(d); err == nil || !strings.Contains(err.Error(), f) {
			t.Errorf("TC-1229-26 NewLedger with no %s: %v", f, err)
		}
	}
	for _, hold := range []time.Duration{0, -time.Second, 11 * time.Second} {
		d := ld
		d.Hold = hold
		if _, err := NewLedger(d); err == nil || !strings.Contains(err.Error(), "Hold") {
			t.Errorf("TC-1229-26 NewLedger Hold %s: %v", hold, err)
		}
	}
	hd := r.holds.d
	for _, f := range []string{"Store", "Apps", "BMC", "Grant", "Stop", "Log"} {
		d := hd
		reflect.ValueOf(&d).Elem().FieldByName(f).SetZero()
		if _, err := NewHolds(d); err == nil || !strings.Contains(err.Error(), f) {
			t.Errorf("TC-1229-26 NewHolds with no %s: %v", f, err)
		}
	}
	// Part B: the cleanup and the recoverer.
	cd := r.cleanup.d
	for _, f := range []string{"Ledger", "Jobs", "JobStatus", "Teardown", "Log"} {
		d := cd
		reflect.ValueOf(&d).Elem().FieldByName(f).SetZero()
		if _, err := NewCleanup(d); err == nil || !strings.Contains(err.Error(), f) {
			t.Errorf("TC-1229-26 NewCleanup with no %s: %v", f, err)
		}
	}
	if _, err := NewCleanup(cd); err != nil {
		t.Errorf("TC-1229-26 NewCleanup: %v", err)
	}
	rd := RecovererDeps{Recover: r.cleanup.Recover, Ctx: context.Background(), Log: r.log.logger()}
	for _, f := range []string{"Recover", "Ctx", "Log"} {
		d := rd
		reflect.ValueOf(&d).Elem().FieldByName(f).SetZero()
		if _, err := NewRecoverer(d); err == nil || !strings.Contains(err.Error(), f) {
			t.Errorf("TC-1229-26 NewRecoverer with no %s: %v", f, err)
		}
	}
	if _, err := NewRecoverer(rd); err != nil {
		t.Errorf("TC-1229-26 NewRecoverer: %v", err)
	}
	if _, err := New(Deps{}); err == nil {
		t.Error("TC-1229-26 New with no deps")
	}
	d := r.svc.d
	d.Cleanup = nil
	if _, err := New(d); err == nil || !strings.Contains(err.Error(), "Cleanup") {
		t.Errorf("TC-1229-26 New with no Cleanup: %v", err)
	}
}

// TC-1229-30: ReconcileStarts finishes a starting row whose job is missing.
func TestLedger_TC1229_30_ReconcileStarts(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	p := r.poolOf(a, 5, armNodeA, armNodeB)
	for _, job := range []string{"gone", "running"} {
		got := r.mustReserve(a, "group:1")
		if _, err := r.led.BeginStart(ctx, p.ID, got.Reservation.AttemptID, job); err != nil {
			t.Fatal(err)
		}
	}
	r.jobStat["running"] = "running"
	starting, _ := r.led.Starting(ctx)
	if len(starting) != 2 {
		t.Fatalf("TC-1229-30 Starting %v", starting)
	}
	if err := r.svc.ReconcileStarts(ctx); err != nil {
		t.Fatal(err)
	}
	for _, row := range r.rowsOf(a) {
		switch row.JobID {
		case "gone":
			if row.Phase != proto.RunnerPoolPhaseStartRefused || row.RefusalCode != CodeJobFailed {
				t.Errorf("TC-1229-30 missing job's row %+v", row)
			}
		case "running":
			if row.Phase != proto.RunnerPoolPhaseStarting {
				t.Errorf("TC-1229-30 running job's row %+v", row)
			}
		}
	}
}

// TC-1229-34: the off switch: NoWorkerPath answers eligible 0 twice with one
// WARN, and Reserve unsupported, writing nothing.
func TestLedger_TC1229_34_OffSwitch(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA)
	p := r.poolOf(a, 2, armNodeA)
	r.svc.d.Workers = NoWorkerPath{}
	before := r.seq()
	for i := 0; i < 2; i++ {
		got, err := r.svc.Capacity(context.Background(), callerOf(a))
		if err != nil || got.Capacity.Eligible != 0 {
			t.Errorf("TC-1229-34 Capacity %+v, %v", got.Capacity, err)
		}
	}
	_, err := r.svc.Reserve(context.Background(), callerOf(a), p.ID, p.Generation, "group:1")
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Code != proto.RunnerPoolUnsupported || ref.Message != MsgUnsupported {
		t.Errorf("TC-1229-34 Reserve %v", err)
	}
	if ev := r.log.events("runnerpools.starts_unavailable"); len(ev) != 1 || ev[0].Level != slog.LevelWarn {
		t.Errorf("TC-1229-34 %d starts_unavailable records", len(ev))
	}
	if r.rowCount() != 0 || r.seq() != before {
		t.Error("TC-1229-34 a row was written")
	}
}

// TC-1229-43: the static reasons are exactly memberRefusal's; a BMC host
// with a bmc hold is excluded once, with the static reason; the
// coordinator's node is not excluded.
func TestLedger_TC1229_43_OneStaticRule(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a := r.install(poolTileT)
	members := []string{"ghost", fwNode, noArch, amdNode, armNodeA, armNodeB, coordNode}
	r.live(fwNode, noArch, amdNode, armNodeA, armNodeB, coordNode)
	r.bmc.set(armNodeA, nil)
	r.hold(HoldBMC, "bmc-job", armNodeA)
	r.hold(HoldUpdate, "upd", armNodeB)
	r.poolOf(a, 5, members...)
	_, excl, err := r.svc.Eligible(ctx, r.settings(a))
	if err != nil {
		t.Fatal(err)
	}
	nodes, _ := r.inv.List(ctx)
	byID := map[string]*proto.Node{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	got := reasonsOf(excl)
	for _, id := range []string{"ghost", fwNode, noArch, amdNode, armNodeA} {
		if want := memberRefusal(id, byID[id], hostFacts{BMCHost: armNodeA}, "arm64"); got[id] != want {
			t.Errorf("TC-1229-43 %s: %q, want memberRefusal's %q", id, got[id], want)
		}
	}
	count := 0
	for _, e := range excl {
		if e.NodeID == armNodeA {
			count++
		}
	}
	if count != 1 || !strings.Contains(got[armNodeB], reasonUpdateHold) {
		t.Errorf("TC-1229-43 BMC host excluded %d times; update hold reason %q", count, got[armNodeB])
	}
	if _, excluded := got[coordNode]; excluded {
		t.Errorf("TC-1229-43 the coordinator's node is excluded: %q", got[coordNode])
	}
}
