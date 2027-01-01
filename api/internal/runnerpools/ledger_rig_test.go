package runnerpools

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// The rig is the harness over the real reservation ledger and holds: the
// real stores in one rasputin.db, a fake BMC host and WorkerPath, and an
// injected clock.

// The rig's extra compute boards, all arm64.
var rigBoards = []string{"arm-c", "arm-d", "arm-e", "arm-f", "arm-g", "arm-h"}

type rig struct {
	*harness
	holds *Holds
	led   *SQLLedger
	clock *fakeClock
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newRig(t *testing.T) *rig {
	t.Helper()
	h := newHarness(t, standardFloor())
	r := &rig{harness: h, clock: &fakeClock{now: time.Now()}}
	var err error
	if r.holds, err = NewHolds(HoldsDeps{Store: h.store, Apps: h.apps, BMC: h.bmc, Grant: h.grant, Log: h.log.logger()}); err != nil {
		t.Fatal(err)
	}
	if r.led, err = NewLedger(LedgerDeps{Store: h.store, Held: r.holds, NewID: func() string { return ulid.Make().String() },
		Now: r.clock.Now, Hold: 300 * time.Millisecond, Log: h.log.logger()}); err != nil {
		t.Fatal(err)
	}
	h.svc.d.Ledger = r.led
	ctx := context.Background()
	for _, id := range rigBoards {
		if err := h.inv.Insert(ctx, &proto.Node{ID: id, Role: proto.RoleCompute, Architecture: "arm64", Hostname: id + ".test",
			FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// live makes each node online, with a confirmed image and the worker
// capability.
func (r *rig) live(ids ...string) {
	r.t.Helper()
	ctx := context.Background()
	for _, id := range ids {
		n, err := r.inv.Get(ctx, id)
		if err != nil || n == nil {
			r.t.Fatalf("node %s: %v", id, err)
		}
		now := time.Now().UTC()
		n.LastSeen, n.ImageVersion, n.ImageVersionConfirmedAt = now, "2026.12.0", &now
		n.Capabilities = []string{proto.CapabilityRunnerWorker}
		if err := r.inv.Update(ctx, n); err != nil {
			r.t.Fatal(err)
		}
	}
}

// node rewrites node id with edit applied.
func (r *rig) node(id string, edit func(n *proto.Node)) {
	r.t.Helper()
	ctx := context.Background()
	n, err := r.inv.Get(ctx, id)
	if err != nil || n == nil {
		r.t.Fatalf("node %s: %v", id, err)
	}
	edit(n)
	if err := r.inv.Update(ctx, n); err != nil {
		r.t.Fatal(err)
	}
}

// lastSeen makes node id last heard from ago: it is re-registered, as the
// inventory's live registry keeps the latest heartbeat it saw.
func (r *rig) lastSeen(id string, ago time.Duration) {
	r.t.Helper()
	ctx := context.Background()
	n, err := r.inv.Get(ctx, id)
	if err != nil || n == nil {
		r.t.Fatalf("node %s: %v", id, err)
	}
	if err := r.inv.Delete(ctx, id); err != nil {
		r.t.Fatal(err)
	}
	n.LastSeen = time.Now().Add(-ago).UTC()
	if err := r.inv.Insert(ctx, n); err != nil {
		r.t.Fatal(err)
	}
}

// poolOf gives app a pool of members (written to the store directly, so a
// member the service would refuse can be set up) with limit.
func (r *rig) poolOf(a *apps.App, limit int, members ...string) Pool {
	r.t.Helper()
	ctx := context.Background()
	if _, err := r.store.SetMembers(ctx, a.ID, ulid.Make().String(), "arm64", members, time.Now()); err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.store.SetMaxRunning(ctx, a.ID, limit, time.Now()); err != nil {
		r.t.Fatal(err)
	}
	p, _, err := r.store.Pool(ctx, a.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

// settings is the pool's snapshot with the app's checked binding.
func (r *rig) settings(a *apps.App) Settings {
	r.t.Helper()
	ctx := context.Background()
	p, _, err := r.store.Pool(ctx, a.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	set, err := r.store.Snapshot(ctx, p.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	if set.Binding, err = r.grant.Check(ctx, a); err != nil {
		r.t.Fatal(err)
	}
	return set
}

// reserve reserves through the service, as the coordinator does.
func (r *rig) reserve(a *apps.App, key string) (proto.RunnerPoolReply, error) {
	r.t.Helper()
	p, _, _ := r.store.Pool(context.Background(), a.ID)
	return r.svc.Reserve(context.Background(), callerOf(a), p.ID, p.Generation, key)
}

// row inserts a ledger row in phase on node for a's pool, as a later phase
// the Part A ledger cannot reach yet would leave it.
func (r *rig) row(a *apps.App, node, phase string, nodeClean bool, code, corr string) string {
	r.t.Helper()
	p, _, _ := r.store.Pool(context.Background(), a.ID)
	id := ulid.Make().String()
	if _, err := r.store.db.Exec(`INSERT INTO runner_pool_reservations (attempt_id, pool_id, app_id, node_id, target_key, phase,
        refusal_code, correlation_id, node_clean, generation, node_generation, compose_sha256, admission, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'group:1', ?, ?, ?, ?, ?, 1, ?, '{}', 1, 1)`, id, p.ID, a.ID, node, phase, code, corr, nodeClean,
		p.Generation, a.ComposeSHA256); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// free sets node's unfreed row to node_clean = 1, as the cleanup job does
// once the board is verified clean, and signals it.
func (r *rig) free(node string) {
	r.t.Helper()
	if _, err := r.store.db.Exec(`UPDATE runner_pool_reservations SET node_clean = 1 WHERE node_id = ? AND node_clean = 0`, node); err != nil {
		r.t.Fatal(err)
	}
	r.store.note.signal()
}

func (r *rig) seq() uint64 {
	r.t.Helper()
	s, err := readSeq(context.Background(), r.store.db)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

// rowsOf is every row of a's pool.
func (r *rig) rowsOf(a *apps.App) []resRow {
	r.t.Helper()
	p, _, _ := r.store.Pool(context.Background(), a.ID)
	rows, err := queryRows(context.Background(), r.store.db, rowsByPool, p.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	return rows
}

func (r *rig) rowCount() int {
	r.t.Helper()
	var n int
	if err := r.store.db.QueryRow(`SELECT COUNT(*) FROM runner_pool_reservations`).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// lockDB holds the database's write lock from a second connection until the
// returned func is called: what a transaction blocked behind another store
// sees.
func (r *rig) lockDB() func() {
	r.t.Helper()
	db, err := sql.Open("sqlite", r.dbPath+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		r.t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE runner_pool_ledger_seq SET seq = seq WHERE id = 1`); err != nil {
		r.t.Fatal(err)
	}
	return func() { _ = tx.Rollback(); _ = db.Close() }
}

// reasonsOf maps each exclusion's node to its reason.
func reasonsOf(ex []Exclusion) map[string]string {
	out := map[string]string{}
	for _, e := range ex {
		out[e.NodeID] = e.Reason
	}
	return out
}

func nodesOf(rows []resRow) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.NodeID)
	}
	slices.Sort(out)
	return out
}

// hold takes a hold of kind for job on nodes, failing the test on an error.
func (r *rig) hold(kind HoldKind, job string, nodes ...string) map[string]BoardUse {
	r.t.Helper()
	use, err := r.holds.hold(context.Background(), kind, job, nodes)
	if err != nil {
		r.t.Fatal(err)
	}
	return use
}

// mustReserve reserves, failing the test on a refusal.
func (r *rig) mustReserve(a *apps.App, key string) proto.RunnerPoolReply {
	r.t.Helper()
	got, err := r.reserve(a, key)
	if err != nil {
		r.t.Fatal(err)
	}
	return got
}

var _ = fmt.Sprintf
