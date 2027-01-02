package demand

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolscope"
)

// The unit harness: a fake Pool that follows Needs 1 to 7 (the ledger mints
// attempt IDs, Start answers accepted and moves the row out of reserved,
// Release removes the row, every row-changing reply carries the new seq), a
// fake Admitter on the same ordered call log, and a model of GitHub's
// per-set statistics. The statistics and job messages are scaleset v0.5.0's
// own types (types.go RunnerScaleSetStatistic, JobStarted, JobCompleted),
// with the values the spikes recorded: JobCompleted result "canceled" with
// runner ID 0 for a cancelled assignment (spike-reoffer set A).

var (
	privSet = poolscope.OwnedSet{Key: "group:7", ScaleSetID: 11, Name: "pool", RunnerGroupID: 7, Kind: proto.GitHubGroupPrivate, ConfigURL: "https://github.com/acme"}
	pubSet  = poolscope.OwnedSet{Key: "group:9", ScaleSetID: 12, Name: "pool-public", RunnerGroupID: 9, Kind: proto.GitHubGroupPublic, ConfigURL: "https://github.com/acme"}
)

func repoSet(i int) poolscope.OwnedSet {
	return poolscope.OwnedSet{Key: fmt.Sprintf("repo:%d", i), ScaleSetID: 20 + i, Name: "pool", RunnerGroupID: 1, Kind: proto.GitHubGroupPrivate,
		ConfigURL: fmt.Sprintf("https://github.com/acme/r%d", i)}
}

// hook is one call's forced outcome: err is returned; apply says whether
// the ledger still made the change (a lost reply).
type hook func(arg string) (err error, apply bool)

func refuse(op, code string) error { return &Refusal{Op: op, Code: code, CorrelationID: "CID-" + code} }

var errTransport = errors.New("relay: connection reset")

type fakePool struct {
	mu      sync.Mutex
	capc    Capacity
	capErr  error
	rows    map[string]*Reservation
	seq     uint64
	n       int
	enforce bool // the ledger refuses at_limit at Limit
	// cleanup: Release moves the row to releasing, where it still counts,
	// until cleaned removes it, as the api's verified cleanup does.
	cleanup bool
	reserve hook
	start   hook
	release hook
	retire  hook
	calls   *[]string
	maxLive int
	starts  map[string]int
	changed chan struct{} // closed on each ledger change
}

func newFakePool(calls *[]string, limit, eligible int) *fakePool {
	return &fakePool{capc: Capacity{PoolID: "pool-1", Generation: 3, Limit: limit, Eligible: eligible}, rows: map[string]*Reservation{},
		calls: calls, starts: map[string]int{}}
}

func (p *fakePool) logCall(s string) { *p.calls = append(*p.calls, s) }

func (p *fakePool) touch() {
	p.seq++
	p.maxLive = max(p.maxLive, len(p.rows))
	if p.changed != nil {
		close(p.changed)
	}
	p.changed = make(chan struct{})
}

// hold is Reservations as Needs 6 says: at once when the ledger is past
// after, otherwise held until it changes or the hold ends (50 ms here, 10 s
// or less at the api).
func (p *fakePool) hold(ctx context.Context, after uint64) (Snapshot, error) {
	deadline := time.After(50 * time.Millisecond)
	for {
		p.mu.Lock()
		if p.changed == nil {
			p.changed = make(chan struct{})
		}
		past, ch := p.seq > after, p.changed
		p.mu.Unlock()
		if past {
			return p.snapshot(), nil
		}
		select {
		case <-ch:
		case <-deadline:
			return p.snapshot(), nil
		case <-ctx.Done():
			return Snapshot{}, ctx.Err()
		}
	}
}

func (p *fakePool) callLog() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), (*p.calls)...)
}

func (p *fakePool) rowKey(id string) (string, int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r := p.rows[id]; r != nil {
		return r.TargetKey, r.RunnerID
	}
	return "", 0
}

func (p *fakePool) Capacity(context.Context) (Capacity, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logCall("Capacity")
	return p.capc, p.capErr
}

func (p *fakePool) Reserve(_ context.Context, r ReserveRequest) (Reservation, uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logCall("Reserve " + r.TargetKey)
	if r.PoolID != p.capc.PoolID || r.Generation != p.capc.Generation {
		return Reservation{}, 0, refuse("reserve", CodeStaleGeneration)
	}
	apply := true
	var err error
	if p.reserve != nil {
		err, apply = p.reserve(r.TargetKey)
	}
	if apply && p.enforce && len(p.rows) >= p.capc.Limit {
		return Reservation{}, 0, refuse("reserve", CodeAtLimit)
	}
	if !apply {
		return Reservation{}, 0, err
	}
	p.n++
	row := &Reservation{AttemptID: fmt.Sprintf("att-%03d", p.n), TargetKey: r.TargetKey, NodeID: "node-1", Phase: PhaseReserved}
	p.rows[row.AttemptID] = row
	p.touch()
	if err != nil {
		return Reservation{}, 0, err
	}
	return *row, p.seq, nil
}

func (p *fakePool) Start(_ context.Context, r StartRequest) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logCall("Start " + r.AttemptID)
	p.starts[r.AttemptID]++
	apply := true
	var err error
	if p.start != nil {
		err, apply = p.start(r.AttemptID)
	}
	if apply {
		if row := p.rows[r.AttemptID]; row != nil {
			row.Phase = PhaseAdmitted
			p.touch()
		}
	}
	if err != nil {
		return 0, err
	}
	return p.seq, nil
}

func (p *fakePool) Release(_ context.Context, poolID, id string) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logCall("Release " + id)
	apply := true
	var err error
	if p.release != nil {
		err, apply = p.release(id)
	}
	if err != nil && !apply {
		return 0, err
	}
	row, ok := p.rows[id]
	if !ok {
		return 0, refuse("release", CodeNotFound)
	}
	if p.cleanup {
		row.Phase = PhaseReleasing
	} else {
		delete(p.rows, id)
	}
	p.touch()
	return p.seq, err
}

// cleaned is id's cleanup verified: the row leaves the ledger.
func (p *fakePool) cleaned(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.rows, id)
	p.touch()
}

func (p *fakePool) Retire(_ context.Context, poolID, id string) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logCall("Retire " + id)
	if p.retire != nil {
		if err, apply := p.retire(id); !apply {
			return 0, err
		}
	}
	if row := p.rows[id]; row != nil {
		row.Phase = PhaseRetiring
		p.touch()
	}
	return p.seq, nil
}

func (p *fakePool) Reservations(ctx context.Context, poolID string, after uint64) (Snapshot, error) {
	return p.snapshot(), nil
}

func (p *fakePool) snapshot() Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	snap := Snapshot{Seq: p.seq}
	for _, r := range p.rows {
		snap.Rows = append(snap.Rows, *r)
	}
	sort.Slice(snap.Rows, func(i, j int) bool { return snap.Rows[i].AttemptID < snap.Rows[j].AttemptID })
	return snap
}

// setPhase moves a row, as the api's start job or #1220 would.
func (p *fakePool) setPhase(id, phase string, runner int64, code string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.rows[id]
	r.Phase, r.RefusalCode = phase, code
	if runner != 0 {
		r.RunnerID, r.ScaleSetID = runner, 11
	}
	p.touch()
}

func (p *fakePool) live() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.rows)
}

func (p *fakePool) ids(phase string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for id, r := range p.rows {
		if phase == "" || r.Phase == phase {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

type fakeAdmitter struct {
	calls *[]string
	err   error
}

func (a *fakeAdmitter) Admit(context.Context) error {
	*a.calls = append(*a.calls, "Admit")
	return a.err
}

// fakeClock records every wait and answers at once.
type fakeClock struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func (c *fakeClock) got() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

// ghSet is GitHub's view of one set: jobs assigned and waiting, and the
// runners running a job.
type ghSet struct {
	waiting int
	running map[int64]bool
}

type harness struct {
	t       *testing.T
	ctx     context.Context
	s       *Scheduler
	pool    *fakePool
	adm     *fakeAdmitter
	calls   []string
	rec     *logkittest.Recorder
	gh      map[string]*ghSet
	pub     map[string][]int
	watches []string
	msgID   int
	runner  int64
	pubMu   sync.Mutex
}

func newHarness(t *testing.T, limit, eligible int, sets ...poolscope.OwnedSet) *harness {
	t.Helper()
	h := &harness{t: t, ctx: t.Context(), gh: map[string]*ghSet{}, pub: map[string][]int{}, runner: 100}
	h.pool = newFakePool(&h.calls, limit, eligible)
	h.adm = &fakeAdmitter{calls: &h.calls}
	var log *slog.Logger
	log, h.rec = logkittest.New()
	s, err := NewScheduler(Deps{Pool: h.pool, Admitter: h.adm, Sets: sets, Clock: &fakeClock{}, Backoff: DefaultBackoff(), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	s.startWatch = func(_ context.Context, id string) { h.watches = append(h.watches, id) }
	h.s = s
	for _, set := range sets {
		h.gh[set.Key] = &ghSet{running: map[int64]bool{}}
		s.Publish(set.Key, func(n int) {
			h.pubMu.Lock()
			h.pub[set.Key] = append(h.pub[set.Key], n)
			h.pubMu.Unlock()
		})
		s.SetSession(set.Key, true)
	}
	return h
}

func (h *harness) stats(key string) *scaleset.RunnerScaleSetStatistic {
	g := h.gh[key]
	return &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: g.waiting + len(g.running), TotalRunningJobs: len(g.running),
		TotalBusyRunners: len(g.running), TotalRegisteredRunners: len(g.running)}
}

func (h *harness) msg(key string) *scaleset.RunnerScaleSetMessage {
	h.msgID++
	return &scaleset.RunnerScaleSetMessage{MessageID: h.msgID, Statistics: h.stats(key)}
}

// assign is GitHub assigning n more jobs to key's set.
func (h *harness) assign(key string, n int) {
	h.gh[key].waiting += n
	h.s.Observe(key, h.msg(key))
}

// startWorkers is every accepted start reaching started; each new runner
// takes one of its set's waiting jobs.
func (h *harness) startWorkers() []string {
	type w struct {
		id, key string
		runner  int64
	}
	var ws []w
	for _, id := range h.pool.ids(PhaseAdmitted) {
		h.runner++
		ws = append(ws, w{id, h.pool.rows[id].TargetKey, h.runner})
		h.pool.setPhase(id, PhaseStarted, h.runner, "")
	}
	if len(ws) == 0 {
		return nil
	}
	h.cycle()
	var out []string
	for _, x := range ws {
		out = append(out, x.id)
		if g := h.gh[x.key]; g != nil && g.waiting > 0 {
			g.waiting--
			g.running[x.runner] = true
			m := h.msg(x.key)
			m.JobStartedMessages = []*scaleset.JobStarted{{RunnerID: int(x.runner)}}
			h.s.Observe(x.key, m)
		}
	}
	return out
}

// exit is id's worker ending its job and exiting.
func (h *harness) exit(id string) {
	row := h.pool.rows[id]
	key, runner := row.TargetKey, row.RunnerID
	h.pool.setPhase(id, PhaseExited, 0, "")
	if g := h.gh[key]; g != nil && g.running[runner] {
		delete(g.running, runner)
		m := h.msg(key)
		m.JobCompletedMessages = []*scaleset.JobCompleted{{Result: "succeeded", RunnerID: int(runner)}}
		h.s.Observe(key, m)
	}
}

// cycle is one snapshot delivered and one round.
func (h *harness) cycle() {
	h.s.offer(h.pool.snapshot())
	h.s.round(h.ctx)
}

// round is one round with no new snapshot.
func (h *harness) round() { h.s.round(h.ctx) }

// reserves is the target keys of every Reserve, in order.
func (h *harness) reserves() []string {
	var out []string
	for _, c := range h.calls {
		if k, ok := strings.CutPrefix(c, "Reserve "); ok {
			out = append(out, k)
		}
	}
	return out
}

func (h *harness) count(prefix string) int {
	n := 0
	for _, c := range h.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// callsSince is the calls after mark.
func (h *harness) callsSince(mark int) []string { return append([]string(nil), h.calls[mark:]...) }

func (h *harness) occupied() int {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	return h.s.occupiedLocked("")
}

func (h *harness) attempt(id string) *attempt {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	return h.s.attempts[id]
}

func (h *harness) adv(key string) int { return h.s.Advertised(key) }

func (h *harness) lastPub(key string) int {
	h.pubMu.Lock()
	defer h.pubMu.Unlock()
	p := h.pub[key]
	if len(p) == 0 {
		return -1
	}
	return p[len(p)-1]
}

func (h *harness) events(event string) []slog.Record {
	var out []slog.Record
	for _, r := range h.rec.Records() {
		if v, _ := logkittest.Attr(r, "event"); v == event {
			out = append(out, r)
		}
	}
	return out
}

// drain runs every worker to completion one at a time until nothing is live
// and no job waits, checking the ledger's live count never exceeds max.
func (h *harness) drain(maxLive int) {
	h.t.Helper()
	for i := 0; i < 500; i++ {
		h.cycle()
		h.startWorkers()
		if h.pool.live() > maxLive || h.occupied() > maxLive {
			h.t.Fatalf("live %d (scheduler %d), want at most %d", h.pool.live(), h.occupied(), maxLive)
		}
		started := h.pool.ids(PhaseStarted)
		if len(started) == 0 {
			h.cycle()
			if h.pool.live() == 0 {
				return
			}
			continue
		}
		h.exit(started[0])
	}
	h.t.Fatal("drain did not finish")
}

// errScopeChanged is Admit's latched refusal, as Connection.Admit wraps it.
func errScopeChanged() error { return fmt.Errorf("poolscope: %w", poolscope.ErrScopeChanged) }

type poolscopeSet = poolscope.OwnedSet
