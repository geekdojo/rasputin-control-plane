package runnerpools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// TC-1228-26 (the runnerpools half): New refuses each nil field.
func TestService_TC1228_26_NewRefusesEachNil(t *testing.T) {
	h := newHarness(t, standardFloor())
	full := h.svc.d
	for _, f := range []string{"Store", "Apps", "Nodes", "Grant", "Jobs", "JobStatus", "Ledger", "Starter", "NewID", "Now", "Log"} {
		d := full
		reflect.ValueOf(&d).Elem().FieldByName(f).SetZero()
		if _, err := New(d); err == nil || !strings.Contains(err.Error(), f) {
			t.Errorf("TC-1228-26 New with no %s = %v, want a refusal naming it", f, err)
		}
	}
}

// TC-1228-04: each forged or unrelated call is refused before the ledger is
// reached: no app, another node, an ungranted app on capacity, reserve or
// start, another app's pool, and no pool yet.
func TestService_TC1228_04_IdentityChecks(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	other := h.install(poolTileT)
	custom := h.installCompose("", "services:\n  x:\n    image: x\n", 0)
	p := h.pool(app, 2)
	op := h.pool(other, 2)
	att := ulid.Make().String()

	cases := []struct {
		name string
		call func() error
		want string
	}{
		{"absent app", func() error {
			_, err := h.svc.Capacity(ctx, Caller{Node: coordNode, AppID: ulid.Make().String()})
			return err
		}, proto.RunnerPoolForbidden},
		{"another node", func() error { _, err := h.svc.Capacity(ctx, Caller{Node: armNodeA, AppID: app.ID}); return err }, proto.RunnerPoolForbidden},
		{"custom app capacity", func() error { _, err := h.svc.Capacity(ctx, callerOf(custom)); return err }, proto.RunnerPoolUnbound},
		{"another app's pool, reserve", func() error {
			_, err := h.svc.Reserve(ctx, callerOf(app), op.ID, p.Generation, "group:1")
			return err
		}, proto.RunnerPoolForbidden},
		{"another app's pool, start", func() error { _, err := h.svc.Start(ctx, callerOf(app), op.ID, p.Generation, att); return err }, proto.RunnerPoolForbidden},
		{"another app's pool, release", func() error { _, err := h.svc.Release(ctx, callerOf(app), op.ID, att); return err }, proto.RunnerPoolForbidden},
		{"another app's pool, list", func() error { _, err := h.svc.Reservations(ctx, callerOf(app), op.ID, 0); return err }, proto.RunnerPoolForbidden},
	}
	for _, c := range cases {
		if got := codeOf(c.call()); got != c.want {
			t.Errorf("TC-1228-04 %s: %s, want %s", c.name, got, c.want)
		}
	}
	if calls := h.ledger.callList(); len(calls) != 0 {
		t.Errorf("TC-1228-04 the ledger was called: %v", calls)
	}

	// A custom app with a pool it could never have made is still refused by
	// the grant on capacity, reserve and start: forged rows get nothing.
	if _, err := h.store.SetMembers(ctx, custom.ID, ulid.Make().String(), "arm64", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	cp, _, _ := h.store.Pool(ctx, custom.ID)
	for name, call := range map[string]func() error{
		"capacity": func() error { _, err := h.svc.Capacity(ctx, callerOf(custom)); return err },
		"reserve": func() error {
			_, err := h.svc.Reserve(ctx, callerOf(custom), cp.ID, cp.Generation, "group:1")
			return err
		},
		"start": func() error { _, err := h.svc.Start(ctx, callerOf(custom), cp.ID, cp.Generation, att); return err },
	} {
		err := call()
		var r *Refusal
		if !errors.As(err, &r) || r.Code != proto.RunnerPoolForbidden || r.Message != reasonNotCatalog {
			t.Errorf("TC-1228-04 custom app %s: %v, want forbidden with the grant's reason", name, err)
		}
	}
	if calls := h.ledger.callList(); len(calls) != 0 {
		t.Errorf("TC-1228-04 the ledger was called for a custom app: %v", calls)
	}
}

// TC-1228-05: limit 0 is paused; limit n answers the pool's limit and the
// ledger's eligible count, unchanged after a newer catalog; an unrecorded
// compose is forbidden; the reply has no member list and no upgrade code.
func TestService_TC1228_05_Capacity(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	h.pool(app, 0)
	if _, err := h.svc.Capacity(ctx, callerOf(app)); codeOf(err) != proto.RunnerPoolPaused {
		t.Errorf("TC-1228-05 limit 0: %s, want paused", codeOf(err))
	}
	if _, err := h.svc.SetMaxRunning(ctx, app.ID, 3); err != nil {
		t.Fatal(err)
	}
	h.ledger.eligible = 1
	got, err := h.svc.Capacity(ctx, callerOf(app))
	if err != nil {
		t.Fatal(err)
	}
	p, _, _ := h.store.Pool(ctx, app.ID)
	raw, _ := json.Marshal(got)
	want := fmt.Sprintf(`{"code":"ok","correlationId":"","generation":%d,"capacity":{"poolId":%q,"generation":%d,"limit":3,"eligible":1}}`, p.Generation, p.ID, p.Generation)
	if string(raw) != want {
		t.Errorf("TC-1228-05 reply\n got %s\nwant %s", raw, want)
	}
	if strings.Contains(string(raw), "members") || strings.Contains(string(raw), "upgrade") {
		t.Errorf("TC-1228-05 reply carries members or upgrade: %s", raw)
	}
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))
	again, err := h.svc.Capacity(ctx, callerOf(app))
	if err != nil || !reflect.DeepEqual(again, got) {
		t.Errorf("TC-1228-05 after a newer catalog: %+v, %v; want %+v", again, err, got)
	}
	// Under LedgerUnsupported eligible is 0.
	h.svc.d.Ledger = LedgerUnsupported{}
	if r, err := h.svc.Capacity(ctx, callerOf(app)); err != nil || r.Capacity.Eligible != 0 {
		t.Errorf("TC-1228-05 LedgerUnsupported capacity: %+v, %v; want eligible 0", r.Capacity, err)
	}
	// An app of T at an unrecorded compose is forbidden.
	edited := h.upgrade(app, "services:\n  x:\n    image: y\n", 6)
	if _, err := h.svc.Capacity(ctx, callerOf(edited)); codeOf(err) != proto.RunnerPoolForbidden {
		t.Errorf("TC-1228-05 unrecorded compose: %s, want forbidden", codeOf(err))
	}
}

// TC-1228-06 and TC-1228-41: Reserve at an old generation is stale and never
// reaches the ledger; at the current one it reaches it with the snapshot and
// the recorded binding (v5's worker, after v6 moved the tile on), and after
// an upgrade to v6's compose the next snapshot carries v6's worker.
func TestService_TC1228_06_41_ReserveSnapshot(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	h.pool(app, 2)
	reach := DefaultReach()
	reach.EgressMode, reach.EgressEntries = proto.RunnerEgressRegistries, []string{"*.example.com"}
	if _, err := h.svc.SetReach(ctx, app.ID, reach, false); err != nil {
		t.Fatal(err)
	}
	p, _, _ := h.store.Pool(ctx, app.ID)
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))

	_, err := h.svc.Reserve(ctx, callerOf(app), p.ID, p.Generation-1, "group:1")
	var r *Refusal
	if !errors.As(err, &r) || r.Code != proto.RunnerPoolStaleGeneration || r.CurrentGeneration != p.Generation {
		t.Errorf("TC-1228-06 g-1: %v, want stale_generation with currentGeneration %d", err, p.Generation)
	}
	if len(h.ledger.callList()) != 0 {
		t.Error("TC-1228-06 a stale Reserve reached the ledger")
	}
	reply, err := h.svc.Reserve(ctx, callerOf(app), p.ID, p.Generation, "group:1")
	if err != nil || reply.Seq != seqReserve || reply.Generation != p.Generation {
		t.Fatalf("TC-1228-06 Reserve: %+v, %v", reply, err)
	}
	got := h.ledger.reserveReq[0].Settings
	want := Settings{PoolID: p.ID, Arch: "arm64", Generation: p.Generation, Members: []string{armNodeA}, Reach: reach, Limit: 2,
		Binding: Binding{ComposeSHA256: app.ComposeSHA256, CatalogVersion: 5, Worker: worker("5")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TC-1228-06/41 settings\n got %+v\nwant %+v", got, want)
	}
	up := h.upgrade(app, poolTile(poolTileT, "v6", "6").Compose, 6)
	if _, err := h.svc.Reserve(ctx, callerOf(up), p.ID, p.Generation, "group:1"); err != nil {
		t.Fatal(err)
	}
	if b := h.ledger.reserveReq[1].Settings.Binding; b.CatalogVersion != 6 || !reflect.DeepEqual(b.Worker, worker("6")) || b.ComposeSHA256 != up.ComposeSHA256 {
		t.Errorf("TC-1228-41 after the upgrade the binding is %+v, want v6's", b)
	}
}

// TC-1228-07 (a) and (c) at the relay: a Start at the echoed current
// generation whose record was admitted at g is stale_generation, and one whose
// record's compose is not the app's is stale_grant; neither begins a start.
func TestService_TC1228_07_StartStaleness(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	p := h.pool(app, 2)
	att := ulid.Make().String()
	h.ledger.record = StartRecord{PoolID: p.ID, Generation: p.Generation, ComposeSHA256: app.ComposeSHA256}
	if _, err := h.svc.SetMaxRunning(ctx, app.ID, 3); err != nil { // g+1
		t.Fatal(err)
	}
	_, err := h.svc.Start(ctx, callerOf(app), p.ID, p.Generation+1, att)
	var r *Refusal
	if !errors.As(err, &r) || r.Code != proto.RunnerPoolStaleGeneration || r.CurrentGeneration != p.Generation+1 {
		t.Errorf("TC-1228-07 (a): %v, want stale_generation at %d", err, p.Generation+1)
	}
	h.ledger.record.Generation = p.Generation + 1
	h.ledger.record.ComposeSHA256 = apps.ComposeHash("another compose")
	if _, err := h.svc.Start(ctx, callerOf(app), p.ID, p.Generation+1, att); codeOf(err) != proto.RunnerPoolStaleGrantCode {
		t.Errorf("TC-1228-07 (c): %s, want stale_grant", codeOf(err))
	}
	if slices.Contains(h.ledger.callList(), "BeginStart") {
		t.Error("TC-1228-07 BeginStart was called")
	}
}

// TC-1228-08: the target key's shape.
func TestService_TC1228_08_TargetKeys(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	p := h.pool(app, 2)
	for key, want := range map[string]string{
		"group:1": "ok", "repo:9223372036854775807": "ok",
		"": "invalid", "group:0": "invalid", "repo:-1": "invalid", "org:5": "invalid", "group:01": "invalid",
		"group:1 ": "invalid", "group:" + strings.Repeat("1", 20): "invalid", "group:1\n": "invalid",
	} {
		before := len(h.ledger.callList())
		_, err := h.svc.Reserve(ctx, callerOf(app), p.ID, p.Generation, key)
		if got := codeOf(err); got != want {
			t.Errorf("TC-1228-08 %q: %s, want %s", key, got, want)
		}
		if want == "invalid" && len(h.ledger.callList()) != before {
			t.Errorf("TC-1228-08 %q reached the ledger", key)
		}
	}
}

// TC-1228-10: under LedgerUnsupported every ledger op answers unsupported
// with its sentence; Eligible is 0 and Starting has no rows.
func TestService_TC1228_10_Unsupported(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	h.svc.d.Ledger = LedgerUnsupported{}
	app := h.install(poolTileT)
	p := h.pool(app, 2)
	att := ulid.Make().String()
	for name, call := range map[string]func() error{
		"reserve": func() error { _, err := h.svc.Reserve(ctx, callerOf(app), p.ID, p.Generation, "group:1"); return err },
		"start":   func() error { _, err := h.svc.Start(ctx, callerOf(app), p.ID, p.Generation, att); return err },
		"release": func() error { _, err := h.svc.Release(ctx, callerOf(app), p.ID, att); return err },
		"retire":  func() error { _, err := h.svc.Retire(ctx, callerOf(app), p.ID, att); return err },
		"list":    func() error { _, err := h.svc.Reservations(ctx, callerOf(app), p.ID, 0); return err },
	} {
		err := call()
		var r *Refusal
		if !errors.As(err, &r) || r.Code != proto.RunnerPoolUnsupported || r.Message != "This control plane does not handle runner reservations yet." {
			t.Errorf("TC-1228-10 %s: %v, want unsupported with its sentence", name, err)
		}
	}
	var l LedgerUnsupported
	if n, err := l.Eligible(ctx, Settings{}); n != 0 || err != nil {
		t.Errorf("TC-1228-10 Eligible = %d, %v", n, err)
	}
	if rows, err := l.Starting(ctx); len(rows) != 0 || err != nil {
		t.Errorf("TC-1228-10 Starting = %v, %v", rows, err)
	}
	if err := l.FinishStart(ctx, att, nil, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("TC-1228-10 FinishStart = %v", err)
	}
	if err := l.FinishStartByJob(ctx, "j", CodeJobFailed); !errors.Is(err, ErrUnsupported) {
		t.Errorf("TC-1228-10 FinishStartByJob = %v", err)
	}
	if _, err := l.BeginStart(ctx, "", "", ""); !errors.Is(err, ErrUnsupported) {
		t.Errorf("TC-1228-10 BeginStart = %v", err)
	}
}

// TC-1228-11 and TC-1228-32: a Start submits one runner_pool.start job as
// runnerpools with the three-key spec; prepare begins the start with the
// minted job ID, and the reply carries it and BeginStart's seq. Starting and
// past-starting answer starting and conflict and create no job. Every
// row-changing reply carries the seq its ledger call returned, and the
// generation.
func TestService_TC1228_11_32_StartAndSeqs(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	p := h.pool(app, 2)
	att := ulid.Make().String()
	h.ledger.record = StartRecord{PoolID: p.ID, Generation: p.Generation, ComposeSHA256: app.ComposeSHA256}

	reply, err := h.svc.Start(ctx, callerOf(app), p.ID, p.Generation, att)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Code != proto.RunnerPoolAccepted || reply.Seq != seqBegin || reply.JobID == "" || reply.Generation != p.Generation {
		t.Errorf("TC-1228-11 reply %+v", reply)
	}
	if !slices.Equal(h.ledger.beginJobs, []string{reply.JobID}) {
		t.Errorf("TC-1228-11 BeginStart job IDs %v, want [%s]", h.ledger.beginJobs, reply.JobID)
	}
	wantSpec := fmt.Sprintf(`{"appId":%q,"poolId":%q,"attemptId":%q}`, app.ID, p.ID, att)
	if h.jobs.kinds[0] != StartKind || h.jobs.by[0] != "runnerpools" || h.jobs.specs[0] != wantSpec {
		t.Errorf("TC-1228-11 submitted %s by %s with %s; want %s by runnerpools with %s", h.jobs.kinds[0], h.jobs.by[0], h.jobs.specs[0], StartKind, wantSpec)
	}
	for beginErr, want := range map[error]string{ErrAlreadyStarting: proto.RunnerPoolStarting, ErrPastStarting: proto.RunnerPoolConflict} {
		h.ledger.beginErr = beginErr
		created := len(h.jobs.created)
		if _, err := h.svc.Start(ctx, callerOf(app), p.ID, p.Generation, att); codeOf(err) != want {
			t.Errorf("TC-1228-11 BeginStart %v: %s, want %s", beginErr, codeOf(err), want)
		}
		if len(h.jobs.created) != created {
			t.Errorf("TC-1228-11 BeginStart %v created a job", beginErr)
		}
	}
	h.ledger.beginErr = nil

	for name, c := range map[string]struct {
		call func() (proto.RunnerPoolReply, error)
		seq  uint64
	}{
		"reserve": {func() (proto.RunnerPoolReply, error) {
			return h.svc.Reserve(ctx, callerOf(app), p.ID, p.Generation, "group:1")
		}, seqReserve},
		"release": {func() (proto.RunnerPoolReply, error) { return h.svc.Release(ctx, callerOf(app), p.ID, att) }, seqRelease},
		"retire":  {func() (proto.RunnerPoolReply, error) { return h.svc.Retire(ctx, callerOf(app), p.ID, att) }, seqRetire},
		"list":    {func() (proto.RunnerPoolReply, error) { return h.svc.Reservations(ctx, callerOf(app), p.ID, 7) }, seqList},
	} {
		r, err := c.call()
		if err != nil || r.Seq != c.seq || r.Generation != p.Generation {
			t.Errorf("TC-1228-32 %s: %+v, %v; want seq %d at generation %d", name, r, err, c.seq, p.Generation)
		}
	}
	// A bad attempt ID is invalid before anything is read.
	if _, err := h.svc.Start(ctx, callerOf(app), p.ID, p.Generation, "not-a-ulid"); codeOf(err) != proto.RunnerPoolInvalid {
		t.Errorf("a bad attempt ID: %s, want invalid", codeOf(err))
	}
	if _, err := h.svc.Release(ctx, callerOf(app), p.ID, "not-a-ulid"); codeOf(err) != proto.RunnerPoolInvalid {
		t.Errorf("a bad attempt ID on release: %s, want invalid", codeOf(err))
	}
}

// TC-1228-13 (a): SubmitPrepared fails after a successful prepare: the reply
// is a failure and the row is finished submit_failed.
func TestService_TC1228_13a_SubmitFailure(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	p := h.pool(app, 2)
	att := ulid.Make().String()
	h.ledger.record = StartRecord{PoolID: p.ID, Generation: p.Generation, ComposeSHA256: app.ComposeSHA256}
	h.jobs.err = errors.New("database is locked")
	_, err := h.svc.Start(ctx, callerOf(app), p.ID, p.Generation, att)
	var r *Refusal
	if err == nil || errors.As(err, &r) {
		t.Fatalf("TC-1228-13 (a) Start = %v, want a failure (answered unavailable)", err)
	}
	if len(h.ledger.finished) != 1 || h.ledger.finished[0].refusal.Code != RefusalSubmitFailed || h.ledger.finished[0].attemptID != att {
		t.Errorf("TC-1228-13 (a) FinishStart calls %+v, want one submit_failed", h.ledger.finished)
	}
}

// TC-1228-14: a catalog update is not a lost grant; an upgrade to a
// block-less version loses capacity, reserve and start while cleanup still
// reaches the ledger; a call from another node is refused on every op.
func TestService_TC1228_14_CleanupSurvivesALostGrant(t *testing.T) {
	ctx := context.Background()
	att := ulid.Make().String()
	ops := func(h *harness, c Caller, p Pool) map[string]func() error {
		return map[string]func() error{
			"capacity": func() error { _, err := h.svc.Capacity(ctx, c); return err },
			"reserve":  func() error { _, err := h.svc.Reserve(ctx, c, p.ID, p.Generation, "group:1"); return err },
			"start":    func() error { _, err := h.svc.Start(ctx, c, p.ID, p.Generation, att); return err },
			"release":  func() error { _, err := h.svc.Release(ctx, c, p.ID, att); return err },
			"retire":   func() error { _, err := h.svc.Retire(ctx, c, p.ID, att); return err },
			"list":     func() error { _, err := h.svc.Reservations(ctx, c, p.ID, 0); return err },
		}
	}
	t.Run("run 1: catalog updates", func(t *testing.T) {
		h := newHarness(t, standardFloor())
		app := h.install(poolTileT)
		p := h.pool(app, 2)
		h.ledger.record = StartRecord{PoolID: p.ID, Generation: p.Generation, ComposeSHA256: app.ComposeSHA256}
		for _, cat := range []int{6, 7} {
			if cat == 6 {
				applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))
			} else {
				applyCatalog(t, h.cat, catalogOf(7, ordinaryTile("ordinary")))
			}
			for name, call := range ops(h, callerOf(app), p) {
				if err := call(); err != nil {
					t.Errorf("TC-1228-14 v%d %s: %s, want it to reach the ledger", cat, name, codeOf(err))
				}
			}
			for name, call := range ops(h, Caller{Node: armNodeA, AppID: app.ID}, p) {
				if got := codeOf(call()); got != proto.RunnerPoolForbidden {
					t.Errorf("TC-1228-14 another node %s: %s, want forbidden", name, got)
				}
			}
		}
	})
	t.Run("run 2: upgraded to a block-less version", func(t *testing.T) {
		h := newHarness(t, standardFloor())
		app := h.install(poolTileT)
		p := h.pool(app, 2)
		blockless := ordinaryTile(poolTileT)
		applyCatalog(t, h.cat, catalogOf(6, blockless))
		app = h.upgrade(app, blockless.Compose, 6)
		h.ledger.calls = nil
		for name, call := range ops(h, callerOf(app), p) {
			err := call()
			switch name {
			case "capacity", "reserve", "start":
				if codeOf(err) != proto.RunnerPoolForbidden {
					t.Errorf("TC-1228-14 %s after losing the grant: %s, want forbidden", name, codeOf(err))
				}
			default:
				if err != nil {
					t.Errorf("TC-1228-14 %s after losing the grant: %s, want it to reach the ledger", name, codeOf(err))
				}
			}
		}
		if got := h.ledger.callList(); !slices.Equal(sortedCopy(got), []string{"List", "Release", "Retire"}) {
			t.Errorf("TC-1228-14 ledger calls %v, want exactly the three cleanup calls", got)
		}
		for name, call := range ops(h, Caller{Node: armNodeA, AppID: app.ID}, p) {
			if got := codeOf(call()); got != proto.RunnerPoolForbidden {
				t.Errorf("TC-1228-14 another node %s: %s, want forbidden", name, got)
			}
		}
	})
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// ownerErr is the sentence of an owner refusal, or "" for none.
func ownerErr(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	var r *OwnerRefusal
	if !errors.As(err, &r) {
		t.Fatalf("a failure, not a refusal: %v", err)
	}
	return r.Error()
}

// TC-1228-15: set_members' refusals, its bounds, pool creation, one
// architecture per pool, and the generation.
func TestService_TC1228_15_SetMembers(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	ordinary := h.install("ordinary")

	// An ungranted app with no pool gets no pool.
	if msg := ownerErr(t, func() error { _, err := h.svc.SetMembers(ctx, ordinary.ID, "arm64", nil); return err }()); msg == "" {
		t.Error("TC-1228-15 set_members created a pool for an ungranted app")
	}
	if h.poolCount() != 0 {
		t.Fatal("TC-1228-15 a pool row was created for an ungranted app")
	}
	// An arch the binding has no digest for (the fixture binds both, so use a
	// third).
	if msg := ownerErr(t, func() error { _, err := h.svc.SetMembers(ctx, app.ID, "riscv64", nil); return err }()); !strings.Contains(msg, "riscv64") {
		t.Errorf("TC-1228-15 an unbound arch: %q", msg)
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("n%02d", i)
	}
	for name, c := range map[string]struct {
		ids  []string
		want string
	}{
		"unknown node":     {[]string{"nope"}, "Node nope is not a node of this cluster."},
		"non-compute node": {[]string{fwNode}, "Node fw is a firewall node; a runner pool takes compute nodes only."},
		"duplicate":        {[]string{armNodeA, armNodeA}, "Node arm-a is listed twice."},
		"coordinator":      {[]string{coordNode}, "Node coord runs this pool's coordinator, so it cannot also be one of its boards."},
		"65 IDs":           {many, "A runner pool takes at most 64 boards; 65 were listed."},
		"other arch":       {[]string{amdNode}, "Node amd-a is an amd64 node; this pool runs arm64."},
		"unknown arch":     {[]string{noArch}, "Node noarch has not reported its architecture; this pool runs arm64."},
	} {
		if msg := ownerErr(t, func() error { _, err := h.svc.SetMembers(ctx, app.ID, "arm64", c.ids); return err }()); msg != c.want {
			t.Errorf("TC-1228-15 %s: %q, want %q", name, msg, c.want)
		}
	}
	if h.poolCount() != 0 {
		t.Fatal("TC-1228-15 a refused set_members created a pool")
	}
	p, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{})
	if err != nil || p.Arch != "arm64" || p.Generation != 1 || len(p.Members) != 0 {
		t.Fatalf("TC-1228-15 0 members: %+v, %v", p, err)
	}
	p, err = h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeB, armNodeA})
	if err != nil || p.Generation != 2 || !slices.Equal(p.Members, []string{armNodeA, armNodeB}) {
		t.Errorf("TC-1228-15 two members: %+v, %v; want generation 2", p, err)
	}
	if msg := ownerErr(t, func() error { _, err := h.svc.SetMembers(ctx, app.ID, "amd64", []string{amdNode}); return err }()); !strings.Contains(msg, "fixed") {
		t.Errorf("TC-1228-15 another arch on an existing pool: %q", msg)
	}
	// 64 distinct compute IDs of the pool's architecture.
	var sixtyFour []string
	for i := range 64 {
		id := fmt.Sprintf("arm-%02d", i)
		n := proto.Node{ID: id, Role: proto.RoleCompute, Architecture: "arm64", Hostname: id, FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC()}
		if err := h.inv.Insert(ctx, &n); err != nil {
			t.Fatal(err)
		}
		sixtyFour = append(sixtyFour, id)
	}
	p, err = h.svc.SetMembers(ctx, app.ID, "arm64", sixtyFour)
	if err != nil || len(p.Members) != 64 || p.Generation != 3 {
		t.Errorf("TC-1228-15 64 members: %d, gen %d, %v", len(p.Members), p.Generation, err)
	}
	// A pool whose coordinator lost its grant can still be changed and paused.
	blockless := ordinaryTile(poolTileT)
	applyCatalog(t, h.cat, catalogOf(6, blockless))
	h.upgrade(app, blockless.Compose, 6)
	if _, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeA}); err != nil {
		t.Errorf("TC-1228-15 changing a pool that lost its grant: %v", err)
	}
	if _, err := h.svc.SetMaxRunning(ctx, app.ID, 0); err != nil {
		t.Errorf("TC-1228-15 pausing a pool that lost its grant: %v", err)
	}
	if h.poolCount() != 1 {
		t.Errorf("TC-1228-15 %d pools, want 1", h.poolCount())
	}
}

// TC-1228-16: set_limit's bounds, the generation, Capacity's limit, and no
// pool from set_limit.
func TestService_TC1228_16_SetLimit(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	if msg := ownerErr(t, func() error { _, err := h.svc.SetMaxRunning(ctx, app.ID, 1); return err }()); msg != msgNoPool {
		t.Errorf("TC-1228-16 no pool: %q, want %q", msg, msgNoPool)
	}
	if h.poolCount() != 0 {
		t.Fatal("TC-1228-16 set_limit created a pool")
	}
	p := h.pool(app, 0)
	for _, n := range []int{-1, 65} {
		if msg := ownerErr(t, func() error { _, err := h.svc.SetMaxRunning(ctx, app.ID, n); return err }()); msg == "" {
			t.Errorf("TC-1228-16 %d accepted", n)
		}
	}
	gen := p.Generation
	for _, n := range []int{0, 64} {
		g, err := h.svc.SetMaxRunning(ctx, app.ID, n)
		if err != nil || g != gen+1 {
			t.Errorf("TC-1228-16 %d: generation %d, %v; want %d", n, g, err, gen+1)
		}
		gen = g
	}
	if r, err := h.svc.Capacity(ctx, callerOf(app)); err != nil || r.Capacity.Limit != 64 {
		t.Errorf("TC-1228-16 Capacity after the limit: %+v, %v", r.Capacity, err)
	}
}

// TC-1228-17 (a)-(e): the reach's default, set_network's refusals and
// acceptances with the moved parsers' sentences, the Home acknowledgement,
// no pool from set_network, and the generation.
func TestService_TC1228_17_SetNetwork(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	on := func(mod func(*proto.RunnerWorkerReach)) proto.RunnerWorkerReach {
		r := DefaultReach()
		mod(&r)
		return r
	}
	if msg := ownerErr(t, func() error { _, err := h.svc.SetReach(ctx, app.ID, DefaultReach(), false); return err }()); msg != msgNoPool {
		t.Errorf("TC-1228-17 (d) no pool: %q", msg)
	}
	if h.poolCount() != 0 {
		t.Fatal("TC-1228-17 (d) set_network created a pool")
	}
	p := h.pool(app, 0)
	if !reflect.DeepEqual(p.Reach, DefaultReach()) {
		t.Errorf("TC-1228-17 (a) new reach %+v", p.Reach)
	}
	long := strings.Repeat("a", 65)
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = "*.example.com"
	}
	refused := map[string]proto.RunnerWorkerReach{
		"65 entries":         on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = tooMany }),
		"a 65-char entry":    on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = []string{long} }),
		"empty egress mode":  on(func(r *proto.RunnerWorkerReach) { r.EgressMode = "" }),
		"unknown egress":     on(func(r *proto.RunnerWorkerReach) { r.EgressMode = "tor" }),
		"mesh host bits":     on(func(r *proto.RunnerWorkerReach) { r.Mesh, r.MeshEntries = true, []string{"100.64.0.5/10"} }),
		"home host bits":     on(func(r *proto.RunnerWorkerReach) { r.Home, r.HomeEntries = true, []string{"10.0.0.1/24"} }),
		"mesh outside range": on(func(r *proto.RunnerWorkerReach) { r.Mesh, r.MeshEntries = true, []string{"100.128.0.0/24"} }),
		"egress with a port": on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = []string{"example.com:443"} }),
		"* in github":        on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = []string{"*"} }),
		"* in registries": on(func(r *proto.RunnerWorkerReach) {
			r.EgressMode, r.EgressEntries = proto.RunnerEgressRegistries, []string{"*"}
		}),
		"a.*.com":         on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = []string{"a.*.com"} }),
		"1.2.3.999":       on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = []string{"1.2.3.999"} }),
		"example.123":     on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = []string{"example.123"} }),
		"home on, no ack": on(func(r *proto.RunnerWorkerReach) { r.Home = true }),
	}
	for _, e := range []string{"10.0.0.0/33", "1.2.3", "fd00::1", "10.0.0.1:0", "10.0.0.1:65536", ""} {
		refused["home "+e] = on(func(r *proto.RunnerWorkerReach) { r.Home, r.HomeEntries = true, []string{e} })
		me := strings.Replace(e, "10.0.0", "100.64.0", 1)
		refused["mesh "+me] = on(func(r *proto.RunnerWorkerReach) { r.Mesh, r.MeshEntries = true, []string{me} })
	}
	for name, r := range refused {
		ack := name != "home on, no ack"
		if msg := ownerErr(t, func() error { _, err := h.svc.SetReach(ctx, app.ID, r, ack); return err }()); msg == "" {
			t.Errorf("TC-1228-17 (b) %s accepted", name)
		}
	}
	hostBits := ownerErr(t, func() error {
		_, err := h.svc.SetReach(ctx, app.ID, refused["home host bits"], true)
		return err
	}())
	if !strings.Contains(hostBits, "has host bits set. Write it as") {
		t.Errorf("TC-1228-17 (b) the host-bits sentence is %q, not the moved parser's", hostBits)
	}
	ackMsg := ownerErr(t, func() error { _, err := h.svc.SetReach(ctx, app.ID, refused["home on, no ack"], false); return err }())
	for _, w := range HomeNetworkWarnings() {
		if !strings.Contains(ackMsg, w) {
			t.Errorf("TC-1228-17 (b) the ack refusal %q lacks %q", ackMsg, w)
		}
	}
	if len(HomeNetworkWarnings()) != 2 {
		t.Error("TC-1228-17 (b) want both #1300 statements")
	}
	cur, _, _ := h.store.Pool(ctx, app.ID)
	if cur.Generation != p.Generation {
		t.Fatalf("TC-1228-17 a refusal moved the generation to %d", cur.Generation)
	}

	gen := p.Generation
	accepted := []struct {
		r   proto.RunnerWorkerReach
		ack bool
	}{
		{on(func(r *proto.RunnerWorkerReach) { r.Home = true }), true},
		{on(func(r *proto.RunnerWorkerReach) { r.Home, r.HomeEntries = true, []string{"10.0.0.0/8:22"} }), false},
		{on(func(r *proto.RunnerWorkerReach) {
			r.Home, r.Mesh, r.MeshEntries = true, true, []string{"100.64.0.0/24:22", "100.127.255.0/24"}
		}), false},
		{on(func(r *proto.RunnerWorkerReach) { r.EgressEntries = []string{"*.example.com", "192.0.2.0/24"} }), false},
		{on(func(r *proto.RunnerWorkerReach) {
			r.EgressMode, r.EgressEntries = proto.RunnerEgressOpen, []string{"*"}
		}), false},
	}
	for i, c := range accepted {
		g, err := h.svc.SetReach(ctx, app.ID, c.r, c.ack)
		if err != nil || g != gen+1 {
			t.Errorf("TC-1228-17 (c)(e) accept %d: generation %d, %v; want %d", i, g, err, gen+1)
			continue
		}
		gen = g
		if got, _, _ := h.store.Pool(ctx, app.ID); !reflect.DeepEqual(got.Reach, normalReach(c.r)) {
			t.Errorf("TC-1228-17 (c) accept %d stored %+v", i, got.Reach)
		}
	}
}

// TC-1228-28 (owner entry refusals): only the redacted text is logged, never
// the entry's value.
func TestService_TC1228_28_EntryRefusalIsRedacted(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	h.pool(app, 0)
	const marker = "10.99.99.99/33"
	r := DefaultReach()
	r.Home, r.HomeEntries = true, []string{"10.0.0.0/8", marker}
	if _, err := h.svc.SetReach(ctx, app.ID, r, true); err == nil {
		t.Fatal("the marker entry was accepted")
	}
	recs := h.log.events("runnerpools.reach_refused")
	if len(recs) != 1 || attrsOf(recs[0])["reason"] != "home entry 2 was refused" {
		t.Errorf("TC-1228-28 reach_refused records %d, reason %q", len(recs), attrsOf(recs[0])["reason"])
	}
	if strings.Contains(h.log.text(), "10.99.99.99") {
		t.Error("TC-1228-28 the entry's value is in the log")
	}
	if recs[0].Level != slog.LevelInfo {
		t.Errorf("TC-1228-28 reach_refused at %s", recs[0].Level)
	}
}
