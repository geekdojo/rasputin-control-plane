package demand

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolscope"
)

// Admitter is the admission seam before each launch; *poolscope.Connection
// is the shipped one.
type Admitter interface {
	Admit(ctx context.Context) error
}

// Deps is everything a Scheduler needs. NewScheduler refuses a nil field and
// an empty Sets.
type Deps struct {
	Pool     Pool
	Admitter Admitter
	// Sets are the owned sets in target order (private first, then public,
	// then repositories in the api's order): the launch rotation's order.
	Sets    []poolscope.OwnedSet
	Clock   Clock
	Backoff Backoff
	Log     *slog.Logger
}

// Scheduler holds the pool's one running-job limit across every set. It is
// the only place in the coordinator where the limit and demand arithmetic
// happens. Observe, Advertised, Publish and SetSession are safe to call from
// the listeners' goroutines; Run is one goroutine that owns every launch.
type Scheduler struct {
	d     Deps
	sets  []*setState
	byKey map[string]*setState
	kick  chan struct{}
	// startWatch starts the reservations watcher; tests replace it.
	startWatch func(ctx context.Context, poolID string)

	mu       sync.Mutex
	attempts map[string]*attempt
	ghosts   map[string]map[int64]bool // per set: runners seen busy, gone, with no JobCompleted
	last     int                       // index of the set launched for last; -1 before the first
	pending  *Snapshot
	haveSnap bool
	capOK    bool
	capacity Capacity
	// limitKnown: the last Capacity answer said what the limit is, limit
	// (0 on a paused refusal). An unread capacity leaves it unknown, and
	// then nothing is retired for being over the limit.
	limitKnown bool
	limit      int
	poolID     string
	// poolChanged: Capacity answered for another pool; nothing launches
	// until the coordinator restarts.
	poolChanged bool
	// latched: Admit refused with ErrScopeChanged; nothing launches until
	// the coordinator restarts.
	latched bool
	capWarn string
	rounds  int
	warned  map[string]bool // restart-wait reasons already logged
}

// setState is one set's view: its latest statistics, whether its session is
// up, and where its advertised figure is published.
type setState struct {
	set     poolscope.OwnedSet
	index   int
	stats   *scaleset.RunnerScaleSetStatistic
	down    bool
	publish func(int)
}

// attempt is one ledger row the scheduler counts.
type attempt struct {
	id, key        string
	phase          string
	seq            uint64 // the ledger seq of the last ok reply or snapshot that changed it
	nodeID         string
	runnerID       int64
	scaleSetID     int64
	refusalCode    string
	seenBusy       bool // JobStarted for its runner
	completed      bool // JobCompleted for its runner
	startCalled    bool // Start was called; it is never called again
	startLost      bool // Start's reply was lost
	adopted        bool // learned from a snapshot, not from this scheduler's Reserve
	retireOnSettle bool // an admission was refused while it was admitted or starting
	retired        bool // Retire was called; it is never called again
	// releaseDue: a Start refusal or an admission refusal spent it; every
	// snapshot that still shows it reserved releases it again, until the
	// ledger no longer holds it.
	releaseDue bool
	logged     bool // its start outcome or unknown phase was logged
}

// NewScheduler builds a Scheduler over d. Every set starts with no session:
// it advertises 0 until its listener reports the session up.
func NewScheduler(d Deps) (*Scheduler, error) {
	switch {
	case d.Pool == nil:
		return nil, errors.New("demand: NewScheduler: the pool is nil")
	case d.Admitter == nil:
		return nil, errors.New("demand: NewScheduler: the admitter is nil")
	case len(d.Sets) == 0:
		return nil, errors.New("demand: NewScheduler: there are no sets")
	case d.Clock == nil:
		return nil, errors.New("demand: NewScheduler: the clock is nil")
	case d.Log == nil:
		return nil, errors.New("demand: NewScheduler: the logger is nil")
	}
	s := &Scheduler{d: d, byKey: map[string]*setState{}, kick: make(chan struct{}, 1),
		attempts: map[string]*attempt{}, ghosts: map[string]map[int64]bool{}, last: -1, warned: map[string]bool{}}
	for i, set := range d.Sets {
		if set.Key == "" || s.byKey[set.Key] != nil {
			return nil, errors.New("demand: NewScheduler: a set key is empty or repeated")
		}
		st := &setState{set: set, index: i, down: true}
		s.sets = append(s.sets, st)
		s.byKey[set.Key] = st
	}
	s.startWatch = func(ctx context.Context, poolID string) { go s.watch(ctx, poolID) }
	return s, nil
}

// Publish registers where key's advertised figure goes at the end of every
// round. NewSetListener calls it with its SetMaxRunners.
func (s *Scheduler) Publish(key string, fn func(int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.byKey[key]; st != nil {
		st.publish = fn
	}
}

// SetSession records whether key's session is up. A set with no session
// advertises 0; the change is published at once.
func (s *Scheduler) SetSession(key string, up bool) {
	s.mu.Lock()
	st := s.byKey[key]
	if st == nil {
		s.mu.Unlock()
		return
	}
	st.down = !up
	n, fn := s.advertisedLocked(st), st.publish
	s.mu.Unlock()
	if fn != nil {
		fn(n)
	}
}

// Observe records one message for key: its statistics (a nil Statistics, or
// a nil message, keeps the previous ones) and its JobStarted and
// JobCompleted by runner ID against known attempts. It launches nothing; it
// kicks Run and returns, so the listener acknowledges at once.
func (s *Scheduler) Observe(key string, msg *scaleset.RunnerScaleSetMessage) {
	if msg != nil {
		s.mu.Lock()
		if st := s.byKey[key]; st != nil {
			if msg.Statistics != nil {
				stats := *msg.Statistics
				st.stats = &stats
			}
			for _, m := range msg.JobStartedMessages {
				if a := s.byRunnerLocked(key, int64(m.RunnerID)); a != nil {
					a.seenBusy = true
				}
			}
			for _, m := range msg.JobCompletedMessages {
				id := int64(m.RunnerID)
				if a := s.byRunnerLocked(key, id); a != nil {
					a.completed = true
				}
				if id != 0 {
					delete(s.ghosts[key], id)
				}
			}
		}
		s.mu.Unlock()
	}
	s.Kick()
}

// Kick asks Run for a round.
func (s *Scheduler) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// byRunnerLocked is key's attempt for runner id, or nil; id 0 is no runner.
func (s *Scheduler) byRunnerLocked(key string, id int64) *attempt {
	if id == 0 {
		return nil
	}
	for _, a := range s.attempts {
		if a.key == key && a.runnerID == id {
			return a
		}
	}
	return nil
}

// Run is the scheduler's one goroutine: a round on each kick, until ctx
// ends.
func (s *Scheduler) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.kick:
			s.round(ctx)
		}
	}
}

// round reads capacity, merges the latest snapshot, retires idle workers no
// job needs, launches into the free boards in rotation, and publishes every
// set's figure.
func (s *Scheduler) round(ctx context.Context) {
	c, err := s.d.Pool.Capacity(ctx)
	s.mu.Lock()
	s.rounds++
	s.applyCapacityLocked(ctx, c, err)
	snap := s.pending
	s.pending = nil
	s.mu.Unlock()
	if snap != nil {
		s.merge(ctx, *snap)
	}
	s.retireIdle(ctx)
	s.launch(ctx)
	s.publishAll()
}

// applyCapacityLocked takes one Capacity answer. Any refusal or error, a
// Limit of 0 (paused) or no eligible board makes capacity 0 for the round.
// Only a usable answer (none of those) whose PoolID is set and names
// another pool latches poolChanged; a changed limit, eligible count or
// generation never does, and the latch holds until the coordinator
// restarts, even when a later answer names the first pool again.
func (s *Scheduler) applyCapacityLocked(ctx context.Context, c Capacity, err error) {
	reason, code, corr := "", "", ""
	var rf *Refusal
	switch {
	case errors.As(err, &rf):
		reason, code, corr = "refused", rf.Code, rf.CorrelationID
	case err != nil:
		reason = "transport"
	case c.Limit <= 0:
		reason = "limit_zero"
	case c.Eligible <= 0:
		reason = "eligible_zero"
	}
	s.limitKnown, s.limit = false, 0
	switch {
	case err == nil:
		s.limitKnown, s.limit = true, c.Limit
	case rf != nil && rf.Code == CodePaused:
		s.limitKnown = true
	}
	if err == nil && c.PoolID != "" {
		switch {
		case s.poolID == "":
			s.poolID = c.PoolID
			s.startWatch(ctx, c.PoolID)
		case reason == "" && c.PoolID != s.poolID && !s.poolChanged:
			s.poolChanged = true
			s.restartRequired(ctx, "pool_changed")
		}
	}
	if reason != "" {
		s.capOK = false
		if w := reason + "/" + code; w != s.capWarn {
			s.capWarn = w
			s.rec(ctx, slog.LevelWarn, "the pool's capacity is unavailable; every set advertises 0 and nothing is launched",
				"demand.capacity_unavailable", "", slog.String("reason", reason), slog.String("code", code),
				slog.String("correlation_id", corr), slog.Int("limit", c.Limit), slog.Int("eligible", c.Eligible))
		}
		return
	}
	s.capOK, s.capacity, s.capWarn = true, c, ""
}

// effectiveLocked is min(Limit, Eligible), or 0 when capacity is not usable.
func (s *Scheduler) effectiveLocked() int {
	if !s.capOK || s.poolChanged {
		return 0
	}
	return min(s.capacity.Limit, s.capacity.Eligible)
}

// offer hands a snapshot to Run: the newest one wins.
func (s *Scheduler) offer(snap Snapshot) {
	s.mu.Lock()
	if s.pending == nil || snap.Seq >= s.pending.Seq {
		s.pending = &snap
	}
	s.mu.Unlock()
	s.Kick()
}

// op is one Pool call a round makes on an attempt.
type op struct {
	retire bool
	a      *attempt
	reason string // a retire's cause on its record, when the retire pass chose it
}

// merge takes snap by seq, then acts on each attempt's phase.
func (s *Scheduler) merge(ctx context.Context, snap Snapshot) {
	s.mu.Lock()
	s.haveSnap = true
	seen := map[string]bool{}
	for _, r := range snap.Rows {
		if r.AttemptID == "" || r.Phase == PhaseReleased {
			continue
		}
		seen[r.AttemptID] = true
		a := s.attempts[r.AttemptID]
		switch {
		case a == nil:
			a = &attempt{id: r.AttemptID, key: r.TargetKey, adopted: true}
			s.attempts[r.AttemptID] = a
		case snap.Seq < a.seq:
			// Older than the last reply that changed it.
			continue
		}
		a.phase, a.seq, a.refusalCode = r.Phase, snap.Seq, r.RefusalCode
		if r.NodeID != "" {
			a.nodeID = r.NodeID
		}
		if r.RunnerID != 0 {
			a.runnerID, a.scaleSetID = r.RunnerID, r.ScaleSetID
		}
	}
	for id, a := range s.attempts {
		if !seen[id] && snap.Seq >= a.seq {
			s.removeLocked(a)
		}
	}
	var ops []op
	for _, a := range s.sortedLocked() {
		switch a.phase {
		case PhaseStartRefused:
			if !a.logged {
				a.logged = true
				s.startRefusedLocked(ctx, a, a.refusalCode, "")
			}
			ops = append(ops, op{a: a})
		case PhaseExited:
			ops = append(ops, op{a: a})
		case PhaseReserved:
			// A lost Reserve (adopted), a lost Start, a reservation no
			// Start followed, or one a refusal spent whose Release has not
			// yet taken: released. Needs 3 makes this safe.
			if a.adopted || a.startLost || !a.startCalled || a.releaseDue {
				ops = append(ops, op{a: a})
			}
		case PhaseStarted:
			if !a.logged {
				a.logged = true
				s.rec(ctx, slog.LevelInfo, "the pool worker started", "demand.started", a.key, a.attrs()...)
			}
			if a.retireOnSettle && !a.seenBusy && !a.retired {
				ops = append(ops, op{retire: true, a: a})
			}
		case PhaseAdmitted, PhaseStarting, PhaseReleasing, PhaseRetiring, PhaseReleased:
		default:
			if !a.logged {
				a.logged = true
				s.rec(ctx, slog.LevelWarn, "a reservation is in a phase this coordinator does not know; it stays counted and is not released",
					"demand.phase_unknown", a.key, append(a.attrs(), slog.String("phase", a.phase))...)
			}
		}
	}
	s.mu.Unlock()
	s.do(ctx, ops)
}

// sortedLocked is the attempts in ID order, so a round's calls are in a
// stable order.
func (s *Scheduler) sortedLocked() []*attempt {
	out := make([]*attempt, 0, len(s.attempts))
	for _, a := range s.attempts {
		out = append(out, a)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].id < out[j-1].id; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// removeLocked forgets a, keeping its runner as a ghost when it was seen
// busy and never completed.
func (s *Scheduler) removeLocked(a *attempt) {
	delete(s.attempts, a.id)
	if a.seenBusy && !a.completed && a.runnerID != 0 {
		if s.ghosts[a.key] == nil {
			s.ghosts[a.key] = map[int64]bool{}
		}
		s.ghosts[a.key][a.runnerID] = true
	}
}

// do makes ops' calls, each outside the lock.
func (s *Scheduler) do(ctx context.Context, ops []op) {
	for _, o := range ops {
		if o.retire {
			s.retire(ctx, o.a, o.reason)
		} else {
			s.release(ctx, o.a)
		}
	}
}

// release gives a's board back. An ok reply or not_found stops counting it;
// starting waits; anything else keeps it counted, to be retried at the next
// snapshot.
func (s *Scheduler) release(ctx context.Context, a *attempt) {
	s.mu.Lock()
	poolID := s.poolID
	s.mu.Unlock()
	seq, err := s.d.Pool.Release(ctx, poolID, a.id)
	s.mu.Lock()
	defer s.mu.Unlock()
	var rf *Refusal
	switch {
	case err == nil:
		a.phase, a.seq = PhaseReleased, max(a.seq, seq)
		s.rec(ctx, slog.LevelInfo, "the reservation was released", "demand.released", a.key, a.attrs()...)
	case errors.As(err, &rf) && rf.Code == CodeNotFound:
		s.removeLocked(a)
		s.rec(ctx, slog.LevelInfo, "the reservation was released", "demand.released", a.key,
			append(a.attrs(), slog.String("code", rf.Code), slog.String("correlation_id", rf.CorrelationID))...)
	case errors.As(err, &rf) && rf.Code == CodeStarting:
		// A start job is pending on the row; its outcome arrives in a
		// snapshot.
	default:
		attrs := a.attrs()
		if rf != nil {
			attrs = append(attrs, slog.String("code", rf.Code), slog.String("correlation_id", rf.CorrelationID))
		} else {
			attrs = append(attrs, slog.String("error_kind", ErrorKind(err)))
		}
		s.rec(ctx, slog.LevelError, "the reservation could not be released; it stays counted and is retried at the next snapshot",
			"demand.release_failed", a.key, attrs...)
	}
}

// retire asks for a's registration to be removed, once. reason, when set,
// is the retire pass's cause (idle or over_limit) on the record.
func (s *Scheduler) retire(ctx context.Context, a *attempt, reason string) {
	s.mu.Lock()
	a.retired = true
	poolID := s.poolID
	s.mu.Unlock()
	seq, err := s.d.Pool.Retire(ctx, poolID, a.id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		a.phase, a.seq = PhaseRetiring, max(a.seq, seq)
		attrs := a.attrs()
		if reason != "" {
			attrs = append(attrs, slog.String("reason", reason))
		}
		s.rec(ctx, slog.LevelInfo, "the pool worker is being retired", "demand.retired", a.key, attrs...)
		return
	}
	attrs := a.attrs()
	var rf *Refusal
	if errors.As(err, &rf) {
		attrs = append(attrs, slog.String("code", rf.Code), slog.String("correlation_id", rf.CorrelationID))
	} else {
		attrs = append(attrs, slog.String("error_kind", ErrorKind(err)))
	}
	s.rec(ctx, slog.LevelWarn, "the pool worker was not retired; it stays counted and is not retried",
		"demand.retire_refused", a.key, attrs...)
}

// runnable is whether phase can still take, or is running, a job.
func runnable(phase string) bool {
	switch phase {
	case PhaseReserved, PhaseAdmitted, PhaseStarting, PhaseStarted:
		return true
	}
	return false
}

// occupiedLocked is the live attempts across every set (every phase but
// released), and key's share when key is not empty.
func (s *Scheduler) occupiedLocked(key string) int {
	n := 0
	for _, a := range s.attempts {
		if a.phase != PhaseReleased && (key == "" || a.key == key) {
			n++
		}
	}
	return n
}

// needLocked is the number of st's assigned jobs that are waiting for a
// board: max(0, (assigned − running) − unstarted).
func (s *Scheduler) needLocked(st *setState) int {
	if st.stats == nil {
		return 0
	}
	return max(0, waitingLocked(st)-s.unstartedLocked(st))
}

// waitingLocked is st's assigned jobs no runner has started: assigned −
// running, from its statistics, which must be set.
func waitingLocked(st *setState) int {
	return st.stats.TotalAssignedJobs - st.stats.TotalRunningJobs
}

// unstartedLocked is st's runnable attempts not yet running a job: the
// runnable count less the busy estimate max(seen, TotalBusyRunners −
// ghosts), bounded by the runnable count. st's statistics must be set.
func (s *Scheduler) unstartedLocked(st *setState) int {
	run, seen, ghosts := 0, 0, len(s.ghosts[st.set.Key])
	for _, a := range s.attempts {
		if a.key != st.set.Key {
			continue
		}
		switch {
		case runnable(a.phase):
			run++
			if a.seenBusy {
				seen++
			}
		case a.seenBusy && !a.completed:
			ghosts++
		}
	}
	busy := min(max(seen, st.stats.TotalBusyRunners-ghosts, 0), run)
	return run - busy
}

// idle is whether a is a started worker that is not, as far as the
// scheduler knows, running a job, and that has not been retired.
func (a *attempt) idle() bool {
	return a.phase == PhaseStarted && !a.seenBusy && !a.completed && !a.retired
}

// retireIdle retires the idle workers no job needs: in each set with
// statistics, its surplus unstarted_s − max(0, assigned_s − running_s)
// (reason idle); then, across the pool, the runnable attempts not yet
// retired beyond the limit (reason over_limit), when the limit is known.
// Only idle workers go, in attempt-ID order, each at most once. Retire is
// GitHub-first: a runner that took a job at that moment is refused with
// conflict and keeps it.
func (s *Scheduler) retireIdle(ctx context.Context) {
	s.mu.Lock()
	if s.poolID == "" {
		s.mu.Unlock()
		return
	}
	sorted := s.sortedLocked()
	chosen := map[string]bool{}
	var ops []op
	for _, st := range s.sets {
		if st.stats == nil {
			continue
		}
		surplus := s.unstartedLocked(st) - max(0, waitingLocked(st))
		for _, a := range sorted {
			if surplus <= 0 {
				break
			}
			if a.key == st.set.Key && a.idle() {
				chosen[a.id] = true
				ops = append(ops, op{retire: true, a: a, reason: "idle"})
				surplus--
			}
		}
	}
	if s.limitKnown && !s.poolChanged {
		over := -s.limit
		for _, a := range sorted {
			if runnable(a.phase) && !a.retired && !chosen[a.id] {
				over++
			}
		}
		for _, a := range sorted {
			if over <= 0 {
				break
			}
			if !chosen[a.id] && a.idle() {
				chosen[a.id] = true
				ops = append(ops, op{retire: true, a: a, reason: "over_limit"})
				over--
			}
		}
	}
	s.mu.Unlock()
	s.do(ctx, ops)
}

// Advertised is key's figure: occupied_s + max(free, need_s, 1); 0 when
// capacity is 0, paused or unread, when the pool changed, when admission has
// latched, or when the set's session is down.
func (s *Scheduler) Advertised(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.byKey[key]
	if st == nil {
		return 0
	}
	return s.advertisedLocked(st)
}

func (s *Scheduler) advertisedLocked(st *setState) int {
	eff := s.effectiveLocked()
	if st.down || s.latched || eff <= 0 {
		return 0
	}
	free := eff - s.occupiedLocked("")
	return s.occupiedLocked(st.set.Key) + max(free, s.needLocked(st), 1)
}

// publishAll pushes every set's figure to its listener.
func (s *Scheduler) publishAll() {
	s.mu.Lock()
	type pub struct {
		fn func(int)
		n  int
	}
	var out []pub
	for _, st := range s.sets {
		if st.publish != nil {
			out = append(out, pub{st.publish, s.advertisedLocked(st)})
		}
	}
	s.mu.Unlock()
	for _, p := range out {
		p.fn(p.n)
	}
}

// nextSetLocked is the index of the first set with need after the set
// launched for last, wrapping around, passing over the sets in skip; -1 when
// none has need.
func (s *Scheduler) nextSetLocked(skip map[int]bool) int {
	n := len(s.sets)
	for i := 1; i <= n; i++ {
		j := (s.last + i + n) % n
		if st := s.sets[j]; !skip[j] && !st.down && s.needLocked(st) > 0 {
			return j
		}
	}
	return -1
}

// poolWideReserveCodes are the Reserve refusals that hold for every set:
// they end the round. Any other Reserve refusal is the set's own (forbidden,
// other_scope, invalid, unbound, or a code the coordinator does not know):
// that set is passed over for the rest of the round and the next set is
// tried, so one refused set never starves another.
var poolWideReserveCodes = map[string]bool{
	CodeAtLimit: true, CodeNoEligibleNode: true, CodeStaleGeneration: true, CodePaused: true, CodeUnavailable: true, CodeUnsupported: true,
}

// launch fills the free boards in rotation: Admit, Reserve, Start for each.
// A Reserve refusal for one set's target passes that set over for the rest
// of the round; any other refusal, or a transport error, ends it.
func (s *Scheduler) launch(ctx context.Context) {
	skip := map[int]bool{}
	for ctx.Err() == nil {
		s.mu.Lock()
		if !s.haveSnap || s.latched || s.effectiveLocked()-s.occupiedLocked("") <= 0 {
			s.mu.Unlock()
			return
		}
		idx := s.nextSetLocked(skip)
		if idx < 0 {
			s.mu.Unlock()
			return
		}
		st, capc := s.sets[idx], s.capacity
		s.mu.Unlock()

		if err := s.d.Admitter.Admit(ctx); err != nil {
			s.admitRefused(ctx, err)
			return
		}
		r, seq, err := s.d.Pool.Reserve(ctx, ReserveRequest{PoolID: capc.PoolID, Generation: capc.Generation, TargetKey: st.set.Key})
		if err != nil {
			s.reserveFailed(ctx, st.set.Key, err)
			var rf *Refusal
			if errors.As(err, &rf) && !poolWideReserveCodes[rf.Code] {
				skip[idx] = true
				continue
			}
			return
		}
		s.mu.Lock()
		a := &attempt{id: r.AttemptID, key: st.set.Key, phase: PhaseReserved, seq: seq, nodeID: r.NodeID, startCalled: true}
		s.attempts[a.id] = a
		s.last = idx
		s.mu.Unlock()

		seq, err = s.d.Pool.Start(ctx, StartRequest{PoolID: capc.PoolID, Generation: capc.Generation, AttemptID: a.id})
		var rf *Refusal
		switch {
		case errors.As(err, &rf):
			// Any Start refusal spends the attempt (#1219, F-1219-16).
			s.mu.Lock()
			a.releaseDue = true
			s.startRefusedLocked(ctx, a, rf.Code, rf.CorrelationID)
			s.mu.Unlock()
			s.release(ctx, a)
			return
		case err != nil:
			s.mu.Lock()
			a.startLost = true
			s.rec(ctx, slog.LevelWarn, "the start's answer was lost; the attempt stays counted and the next snapshot settles it",
				"demand.start_unknown", a.key, append(a.attrs(), slog.String("error_kind", ErrorKind(err)))...)
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		a.phase, a.seq = PhaseStarting, max(a.seq, seq)
		s.rec(ctx, slog.LevelInfo, "the api accepted the start", "demand.start_accepted", a.key, a.attrs()...)
		s.mu.Unlock()
	}
}

// reserveFailed logs a Reserve refusal; a transport error is settled by the
// next snapshot, which adopts and releases the row.
func (s *Scheduler) reserveFailed(ctx context.Context, key string, err error) {
	var rf *Refusal
	if !errors.As(err, &rf) {
		s.rec(ctx, slog.LevelWarn, "the reservation's answer was lost; the next snapshot settles it",
			"demand.reserve_refused", key, slog.String("error_kind", ErrorKind(err)))
		return
	}
	lvl := slog.LevelWarn
	if rf.Code == CodeAtLimit || rf.Code == CodeNoEligibleNode {
		lvl = slog.LevelDebug
	}
	s.rec(ctx, lvl, "the api refused the reservation", "demand.reserve_refused", key,
		slog.String("code", rf.Code), slog.String("correlation_id", rf.CorrelationID))
}

// errorStartCodes are the start refusals logged at ERROR: the pool's own
// failures, which need an operator. Every other code is WARN.
var errorStartCodes = map[string]bool{
	"github_unavailable": true, "agent_unavailable": true, "node_refused": true, "cleanup_failed": true, CodeUnavailable: true,
}

func (s *Scheduler) startRefusedLocked(ctx context.Context, a *attempt, code, corr string) {
	lvl := slog.LevelWarn
	if errorStartCodes[code] {
		lvl = slog.LevelError
	}
	s.rec(ctx, lvl, "the start was refused; the attempt is released and spent", "demand.start_refused", a.key,
		append(a.attrs(), slog.String("code", code), slog.String("correlation_id", corr))...)
}

// admitRefused acts on an Admit refusal under the F-1224-09 constraint:
// started attempts not seen busy are retired through the Pool, reserved ones
// released, admitted and starting ones left to settle. A transport error
// only ends the round.
func (s *Scheduler) admitRefused(ctx context.Context, err error) {
	var re *ghclient.RelayError
	scope := errors.Is(err, poolscope.ErrScopeChanged)
	if !scope && !errors.As(err, &re) {
		return
	}
	s.mu.Lock()
	if scope && !s.latched {
		s.latched = true
		s.restartRequired(ctx, "scope_changed")
	}
	var ops []op
	for _, a := range s.sortedLocked() {
		switch a.phase {
		case PhaseStarted:
			if !a.seenBusy && !a.retired {
				ops = append(ops, op{retire: true, a: a})
			}
		case PhaseReserved:
			a.releaseDue = true
			ops = append(ops, op{a: a})
		case PhaseAdmitted, PhaseStarting:
			a.retireOnSettle = true
		}
	}
	s.mu.Unlock()
	s.do(ctx, ops)
}

// restartRequired logs the restart-wait line once per reason.
func (s *Scheduler) restartRequired(ctx context.Context, reason string) {
	if s.warned[reason] {
		return
	}
	s.warned[reason] = true
	RestartRequired(ctx, s.d.Log, reason)
}

// restartCauses are the restart-wait line's words for each reason. They name
// no repository, account or secret.
var restartCauses = map[string]string{
	"pool_changed":             "the pool changed (the api now answers for another pool); nothing new starts",
	"scope_changed":            "the runner scope changed since the pool connected; nothing new starts",
	"connect_refused":          "the api refused the runner pool's connection",
	"reservations_unsupported": "the api does not support the reservations watch",
}

// RestartRequired is the one restart-wait line: the coordinator can move on
// only after the owner restarts the app (until #1235's restart lands).
func RestartRequired(ctx context.Context, log *slog.Logger, reason string) {
	msg := "the runner pool is waiting for a restart"
	if c := restartCauses[reason]; c != "" {
		msg += ": " + c + "; restart the runner pool app"
	}
	log.LogAttrs(ctx, slog.LevelWarn, msg,
		slog.String("component", "coordinator"), slog.String("event", "coordinator.restart_required"),
		slog.String("set_key", ""), slog.String("set_kind", ""),
		slog.String("reason", reason), slog.String("remedy", "restart the runner pool app"))
}

// watch follows the pool's reservations: each reply goes to Run. A
// transport error or refusal backs off and logs one WARN per change of
// cause; unsupported stops it.
func (s *Scheduler) watch(ctx context.Context, poolID string) {
	b := s.d.Backoff
	var after uint64
	warned := ""
	for ctx.Err() == nil {
		snap, err := s.d.Pool.Reservations(ctx, poolID, after)
		if err != nil {
			var rf *Refusal
			if errors.As(err, &rf) && rf.Code == CodeUnsupported {
				s.mu.Lock()
				s.restartRequired(ctx, "reservations_unsupported")
				s.mu.Unlock()
				return
			}
			var attrs []slog.Attr
			var w string
			if rf != nil {
				w = "refused/" + rf.Code
				attrs = []slog.Attr{slog.String("code", rf.Code), slog.String("correlation_id", rf.CorrelationID)}
			} else {
				w = ErrorKind(err)
				attrs = []slog.Attr{slog.String("error_kind", w)}
			}
			if w != warned {
				warned = w
				s.mu.Lock()
				s.rec(ctx, slog.LevelWarn, "the pool's reservations could not be read; exited and refused attempts are not released until it is read, retrying",
					"demand.reservations_failed", "", attrs...)
				s.mu.Unlock()
			}
			if !b.Wait(ctx, s.d.Clock) {
				return
			}
			continue
		}
		warned = ""
		b.Reset()
		after = snap.Seq
		s.offer(snap)
	}
}

// attrs are a's known fields.
func (a *attempt) attrs() []slog.Attr {
	out := []slog.Attr{slog.String("attempt_id", a.id)}
	if a.nodeID != "" {
		out = append(out, slog.String("node_id", a.nodeID))
	}
	if a.runnerID != 0 {
		out = append(out, slog.Int64("runner_id", a.runnerID), slog.Int64("scale_set_id", a.scaleSetID))
	}
	if a.seq != 0 {
		out = append(out, slog.Uint64("seq", a.seq))
	}
	return out
}

// rec writes one demand record with the fields every record carries.
func (s *Scheduler) rec(ctx context.Context, lvl slog.Level, msg, event, key string, attrs ...slog.Attr) {
	kind := ""
	if st := s.byKey[key]; st != nil {
		kind = st.set.Kind
	}
	s.d.Log.LogAttrs(ctx, lvl, msg, append([]slog.Attr{slog.String("component", "demand"), slog.String("event", event),
		slog.String("set_key", key), slog.String("set_kind", kind)}, attrs...)...)
}
