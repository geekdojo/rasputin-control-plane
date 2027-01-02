package runnerpools

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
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
	holds   *Holds
	led     *SQLLedger
	cleanup *Cleanup
	td      *fakeTeardown
	jstat   *syncJobStatus
	clock   *fakeClock
}

// syncJobStatus is a JobReader over a map guarded for concurrent use; an
// absent ID is (nil, nil).
type syncJobStatus struct {
	mu sync.Mutex
	m  map[string]jobs.Status
}

func (f *syncJobStatus) GetJob(_ context.Context, id string) (*jobs.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.m[id]
	if !ok {
		return nil, nil
	}
	return &jobs.Job{ID: id, Status: s}, nil
}

func (f *syncJobStatus) set(id string, s jobs.Status) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[id] = s
}

// tdAnswer is one teardown answer.
type tdAnswer struct {
	res runnerstart.TeardownResult
	err error
}

// fakeTeardown answers each teardown op from its queue (the last answer
// repeats; none is a clean, removed result), List from list/listErr, and
// decodes exit events as runnerstart does: the node from the subject only.
type fakeTeardown struct {
	mu      sync.Mutex
	answers map[string][]tdAnswer
	calls   []string
	reqs    []runnerstart.TeardownRequest
	owned   []proto.RunnerWorkerOwned
	listErr error
	lists   int
	block   chan struct{} // when set, List waits for it
}

func newFakeTeardown() *fakeTeardown { return &fakeTeardown{answers: map[string][]tdAnswer{}} }

func (f *fakeTeardown) on(op string, a ...tdAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[op] = a
}

func (f *fakeTeardown) answer(op string, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.reqs = append(f.calls, op), append(f.reqs, r)
	q := f.answers[op]
	if len(q) == 0 {
		return runnerstart.TeardownResult{TargetKey: r.TargetKey, NodeClean: true, RegistrationRemoved: r.RunnerID != 0}, nil
	}
	a := q[0]
	if len(q) > 1 {
		f.answers[op] = q[1:]
	}
	return a.res, a.err
}

func (f *fakeTeardown) Release(_ context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return f.answer("Release", r)
}
func (f *fakeTeardown) Retire(_ context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return f.answer("Retire", r)
}
func (f *fakeTeardown) Stop(_ context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return f.answer("Stop", r)
}
func (f *fakeTeardown) RemoveRegistration(_ context.Context, r runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return f.answer("RemoveRegistration", r)
}
func (f *fakeTeardown) List(context.Context, string) ([]proto.RunnerWorkerOwned, error) {
	f.mu.Lock()
	f.lists++
	block, owned, err := f.block, f.owned, f.listErr
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	return owned, err
}
func (f *fakeTeardown) DecodeExited(subject string, data []byte) (runnerstart.ExitReport, error) {
	node, ok := proto.RunnerWorkerExitedNode(subject)
	var ev proto.RunnerWorkerExited
	if !ok || json.Unmarshal(data, &ev) != nil || ev.NodeID != node {
		return runnerstart.ExitReport{}, &runnerstart.Refusal{Code: runnerstart.CodeMalformed, Message: "malformed"}
	}
	return runnerstart.ExitReport{NodeID: node, Scope: ev.Scope, CorrelationID: ev.CorrelationID, Exit: ev.Exit}, nil
}

func (f *fakeTeardown) callLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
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
	r.td, r.jstat = newFakeTeardown(), &syncJobStatus{m: map[string]jobs.Status{}}
	if r.cleanup, err = NewCleanup(CleanupDeps{Ledger: h.store, Jobs: h.jobs, JobStatus: r.jstat, Teardown: r.td, Log: h.log.logger()}); err != nil {
		t.Fatal(err)
	}
	if r.holds, err = NewHolds(HoldsDeps{Store: h.store, Apps: h.apps, BMC: h.bmc, Grant: h.grant, Stop: r.cleanup, Log: h.log.logger()}); err != nil {
		t.Fatal(err)
	}
	if r.led, err = NewLedger(LedgerDeps{Store: h.store, Held: r.holds, NewID: func() string { return ulid.Make().String() },
		Now: r.clock.Now, Hold: 300 * time.Millisecond, Log: h.log.logger()}); err != nil {
		t.Fatal(err)
	}
	h.svc.d.Ledger, h.svc.d.Cleanup = r.led, r.cleanup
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

// set writes col = v on attemptID's row, as a later phase leaves it.
func (r *rig) set(attemptID, col string, v any) {
	r.t.Helper()
	switch col {
	case "runner_id", "stop_requested", "cleanup_job_id", "phase", "node_clean", "refusal_code":
	default:
		r.t.Fatalf("set %s", col)
	}
	if _, err := r.store.db.Exec(`UPDATE runner_pool_reservations SET `+col+` = ? WHERE attempt_id = ?`, v, attemptID); err != nil {
		r.t.Fatal(err)
	}
}

// get is attemptID's row, and false when it is gone.
func (r *rig) get(attemptID string) (resRow, bool) {
	r.t.Helper()
	row, ok, err := rowByID(context.Background(), r.store.db, attemptID)
	if err != nil {
		r.t.Fatal(err)
	}
	return row, ok
}

// lastJob is the last job the fake runner created, or "".
func (r *rig) lastJob() string {
	r.jobs.mu.Lock()
	defer r.jobs.mu.Unlock()
	if len(r.jobs.created) == 0 {
		return ""
	}
	return r.jobs.created[len(r.jobs.created)-1]
}

func (r *rig) jobCount() int {
	r.jobs.mu.Lock()
	defer r.jobs.mu.Unlock()
	return len(r.jobs.created)
}

// runJob runs the cleanup job jobID's step on attemptID, as the runner does,
// and marks it succeeded.
func (r *rig) runJob(jobID, attemptID string) {
	r.t.Helper()
	if err := r.cleanup.teardown(context.Background(), jobID, attemptID); err != nil {
		r.t.Fatal(err)
	}
	r.jstat.set(jobID, jobs.StatusSucceeded)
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
