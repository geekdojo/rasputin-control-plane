package demand

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/google/uuid"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolscope"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The functional rig for TC-1225-07, -24, -33 to -39 and -47: the real
// scaleset v0.5.0 Client built through ghclient.NewClient, its real
// MessageSessionClient and listener.Listener, SetListener and a running
// Scheduler, against one httptest TLS server playing GitHub Enterprise
// Server's REST API (under /api/v3) and the Actions service for N sets; the
// harness's Pool fake (Needs 1 to 7, asynchronous start, a held
// Reservations); and the fake clock, so nothing sleeps for real.
//
// Every payload the fake serves is built from the scaleset v0.5.0 source:
// the registration token and admin connection as client.go
// getRunnerRegistrationToken and getActionsServiceAdminConnection decode
// them; the session as a types.go RunnerScaleSetSession; each message as
// client.go parseRunnerScaleSetMessageResponse reads it ({messageId,
// messageType "RunnerScaleSetJobMessages", body: a JSON array string of
// JobAssigned, JobStarted and JobCompleted marshalled from types.go, and
// statistics}); the 409 on a held session as session_client.go
// createMessageSession meets it. Numbers are numbers here because these are
// typed JSON fields in that source, not runner settings.

// setFake is one scale set on the Actions fake.
type setFake struct {
	id        int
	session   string // the live session, "" when none
	conflicts int    // creates answered 409 as if another session held it
	notFound  int    // polls answered 404 (the session is gone)
	rateLimit int    // polls answered 429 with Retry-After 7
	failDel   int    // acknowledgments answered 500
	queue     []scaleset.RunnerScaleSetMessage
	stats     scaleset.RunnerScaleSetStatistic
	wake      chan struct{}
	headers   []int
	nextMsg   int
}

type actionsFake struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	sets   map[int]*setFake
	events []string // ordered: observe, delete, session create and close
	creat  map[int]int
	acq    int
}

func newActionsFake(t *testing.T, ids ...int) *actionsFake {
	f := &actionsFake{t: t, sets: map[int]*setFake{}, creat: map[int]int{}}
	for _, id := range ids {
		f.sets[id] = &setFake{id: id, wake: make(chan struct{}, 1), nextMsg: 1}
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *actionsFake) event(s string) {
	f.mu.Lock()
	f.events = append(f.events, s)
	f.mu.Unlock()
}

func adminJWTHour() string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))) + ".c2ln"
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *actionsFake) serve(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	p := r.URL.Path
	const sets = "/actions/_apis/runtime/runnerscalesets/"
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/v3/") && strings.HasSuffix(p, "/actions/runners/registration-token"):
		reply(w, http.StatusCreated, map[string]string{"token": "regtoken", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
	case r.Method == http.MethodPost && p == "/api/v3/actions/runner-registration":
		reply(w, http.StatusOK, map[string]string{"url": f.srv.URL + "/actions/", "token": adminJWTHour()})
	case strings.HasPrefix(p, sets) && strings.HasSuffix(p, "/acquirejobs"):
		f.mu.Lock()
		f.acq++
		f.mu.Unlock()
		reply(w, http.StatusOK, map[string]any{"count": 0, "value": []int64{}})
	case strings.HasPrefix(p, sets):
		f.sessionRoute(w, r, strings.Split(strings.TrimPrefix(p, sets), "/"))
	case strings.HasPrefix(p, "/queue/"):
		f.queueRoute(w, r, strings.Split(strings.TrimPrefix(p, "/queue/"), "/"))
	default:
		reply(w, http.StatusTeapot, nil)
	}
}

// sessionRoute is POST {id}/sessions and DELETE {id}/sessions/{sid}.
func (f *actionsFake) sessionRoute(w http.ResponseWriter, r *http.Request, parts []string) {
	id, _ := strconv.Atoi(parts[0])
	f.mu.Lock()
	st := f.sets[id]
	if st == nil || len(parts) < 2 || parts[1] != "sessions" {
		f.mu.Unlock()
		reply(w, http.StatusNotFound, map[string]string{"message": "not found"})
		return
	}
	switch {
	case r.Method == http.MethodPost:
		f.creat[id]++
		if st.conflicts > 0 || st.session != "" {
			if st.conflicts > 0 {
				st.conflicts--
			}
			f.mu.Unlock()
			reply(w, http.StatusConflict, map[string]string{"typeName": "TaskAgentSessionConflictException", "message": "session exists"})
			return
		}
		st.session = uuid.NewString()
		stats := st.stats
		sess := scaleset.RunnerScaleSetSession{SessionID: uuid.MustParse(st.session), OwnerName: "rasputin-runner-pool",
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: id, Name: "pool"}, MessageQueueURL: fmt.Sprintf("%s/queue/%d/%s", f.srv.URL, id, st.session),
			MessageQueueAccessToken: "queue-token-" + st.session, Statistics: &stats}
		f.events = append(f.events, fmt.Sprintf("create %d", id))
		f.mu.Unlock()
		reply(w, http.StatusOK, sess)
	case r.Method == http.MethodDelete && len(parts) == 3:
		if st.session == parts[2] {
			st.session = ""
		}
		f.events = append(f.events, fmt.Sprintf("close %d", id))
		f.mu.Unlock()
		reply(w, http.StatusNoContent, nil)
	default:
		f.mu.Unlock()
		reply(w, http.StatusTeapot, nil)
	}
}

// queueRoute is the long poll GET {id}/{sid} and the acknowledgment DELETE
// {id}/{sid}/{messageId}.
func (f *actionsFake) queueRoute(w http.ResponseWriter, r *http.Request, parts []string) {
	id, _ := strconv.Atoi(parts[0])
	f.mu.Lock()
	st := f.sets[id]
	if st == nil || st.session != parts[1] {
		f.mu.Unlock()
		reply(w, http.StatusNotFound, map[string]string{"message": "no such session"})
		return
	}
	if r.Method == http.MethodDelete && len(parts) == 3 {
		mid, _ := strconv.Atoi(parts[2])
		if st.failDel > 0 {
			st.failDel--
			f.mu.Unlock()
			reply(w, http.StatusInternalServerError, map[string]string{"message": "try again"})
			return
		}
		st.queue = slices.DeleteFunc(st.queue, func(m scaleset.RunnerScaleSetMessage) bool { return m.MessageID == mid })
		f.events = append(f.events, fmt.Sprintf("delete %d %d", id, mid))
		f.mu.Unlock()
		reply(w, http.StatusNoContent, nil)
		return
	}
	hdr, _ := strconv.Atoi(r.Header.Get(scaleset.HeaderScaleSetMaxCapacity))
	st.headers = append(st.headers, hdr)
	switch {
	case st.notFound > 0:
		st.notFound--
		st.session = ""
		f.mu.Unlock()
		reply(w, http.StatusNotFound, map[string]string{"message": "session gone"})
		return
	case st.rateLimit > 0:
		st.rateLimit--
		f.mu.Unlock()
		w.Header().Set("Retry-After", "7")
		reply(w, http.StatusTooManyRequests, map[string]string{"message": "slow down"})
		return
	}
	wake := st.wake
	f.mu.Unlock()
	for {
		f.mu.Lock()
		if len(st.queue) > 0 {
			m := st.queue[0]
			f.mu.Unlock()
			reply(w, http.StatusOK, wireMessage(m))
			return
		}
		f.mu.Unlock()
		select {
		case <-wake:
			f.mu.Lock()
			empty := len(st.queue) == 0
			f.mu.Unlock()
			if empty {
				reply(w, http.StatusAccepted, nil)
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}

// wireMessage is m as the Actions service sends it (client.go
// parseRunnerScaleSetMessageResponse).
func wireMessage(m scaleset.RunnerScaleSetMessage) map[string]any {
	var body []any
	for _, j := range m.JobAssignedMessages {
		j.MessageType = scaleset.MessageTypeJobAssigned
		body = append(body, j)
	}
	for _, j := range m.JobStartedMessages {
		j.MessageType = scaleset.MessageTypeJobStarted
		body = append(body, j)
	}
	for _, j := range m.JobCompletedMessages {
		j.MessageType = scaleset.MessageTypeJobCompleted
		body = append(body, j)
	}
	b, _ := json.Marshal(body)
	if body == nil {
		b = []byte("[]")
	}
	return map[string]any{"messageId": m.MessageID, "messageType": "RunnerScaleSetJobMessages", "body": string(b), "statistics": m.Statistics}
}

// push queues a message for set id with its current statistics, and wakes
// its poll.
func (f *actionsFake) push(id int, m scaleset.RunnerScaleSetMessage) {
	f.mu.Lock()
	st := f.sets[id]
	m.MessageID = st.nextMsg
	st.nextMsg++
	stats := st.stats
	m.Statistics = &stats
	st.queue = append(st.queue, m)
	f.mu.Unlock()
	f.wakeSet(id)
}

// setStats changes set id's statistics and delivers them in a message.
func (f *actionsFake) setStats(id int, change func(s *scaleset.RunnerScaleSetStatistic), m scaleset.RunnerScaleSetMessage) {
	f.mu.Lock()
	change(&f.sets[id].stats)
	f.mu.Unlock()
	f.push(id, m)
}

// release answers set id's held poll with 202.
func (f *actionsFake) wakeSet(id int) {
	f.mu.Lock()
	ch := f.sets[id].wake
	f.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (f *actionsFake) headers(id int) []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.sets[id].headers...)
}

func (f *actionsFake) eventLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

// livePool is the harness Pool with the held Reservations.
type livePool struct{ *fakePool }

func (p livePool) Reservations(ctx context.Context, _ string, after uint64) (Snapshot, error) {
	return p.hold(ctx, after)
}

type okAdmitter struct{}

func (okAdmitter) Admit(context.Context) error { return nil }

type staticSource struct{}

func (staticSource) Token(context.Context) (ghclient.InstallationToken, error) {
	return ghclient.InstallationToken{Token: secret.New([]byte("ghs_functional")), ExpiresAt: time.Now().Add(time.Hour), InstallationID: 42}, nil
}

// observing records each Observe on the fake's ordered event log.
type observing struct {
	*Scheduler
	f *actionsFake
}

func (o *observing) Observe(key string, msg *scaleset.RunnerScaleSetMessage) {
	if msg != nil {
		o.f.event(fmt.Sprintf("observe %s %d", key, msg.MessageID))
	}
	o.Scheduler.Observe(key, msg)
}

type frig struct {
	t      *testing.T
	f      *actionsFake
	pool   *fakePool
	s      *Scheduler
	ls     map[string]*SetListener
	sets   []poolscope.OwnedSet
	clock  *fakeClock
	rec    *logkittest.Recorder
	cancel context.CancelFunc
	done   sync.WaitGroup
	runner int64
}

// newFrig runs a coordinator's demand half over f and pool for sets.
func newFrig(t *testing.T, f *actionsFake, pool *fakePool, sets ...poolscope.OwnedSet) *frig {
	t.Helper()
	g := &frig{t: t, f: f, pool: pool, ls: map[string]*SetListener{}, sets: sets, clock: &fakeClock{}, runner: 500}
	var log *slog.Logger
	log, g.rec = logkittest.New()
	s, err := NewScheduler(Deps{Pool: livePool{pool}, Admitter: okAdmitter{}, Sets: sets, Clock: g.clock, Backoff: DefaultBackoff(), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	g.s = s
	ctx, cancel := context.WithCancel(t.Context())
	g.cancel = cancel
	clients := map[string]*scaleset.Client{}
	for _, set := range sets {
		cl := clients[set.ConfigURL]
		if cl == nil {
			base := f.srv.Client()
			base.Timeout = 30 * time.Second
			// No client-side retries: every 429, 409 and 500 reaches the
			// listener at once, so the fake clock sees each wait.
			cl, err = ghclient.NewClient(ghclient.ClientConfig{GitHubConfigURL: set.ConfigURL, InstallationID: 42,
				SystemInfo: ghclient.SystemInfo(nil)}, staticSource{}, base,
				scaleset.WithRetry(scaleset.RetryConfig{Max: 0, OnRateLimit: func(context.Context, *scaleset.RateLimitError) (time.Duration, bool) { return 0, false }}))
			if err != nil {
				t.Fatal(err)
			}
			clients[set.ConfigURL] = cl
		}
		l, err := NewSetListener(ListenerDeps{Set: set, Scheduler: &observing{Scheduler: s, f: f}, Clock: g.clock, Backoff: DefaultBackoff(), Log: log,
			Sessions: func(ctx context.Context) (Session, error) {
				ms, err := cl.MessageSessionClient(ctx, set.ScaleSetID, "rasputin-runner-pool")
				if err != nil {
					return nil, err
				}
				return ms, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		g.ls[set.Key] = l
		g.done.Go(func() { l.Run(ctx) })
	}
	g.done.Go(func() { s.Run(ctx) })
	t.Cleanup(g.stop)
	return g
}

func (g *frig) stop() {
	g.cancel()
	g.done.Wait()
	// TC-1225-24: no acquisition, in any scenario.
	g.f.mu.Lock()
	defer g.f.mu.Unlock()
	if g.f.acq != 0 {
		g.t.Errorf("TC-1225-24: %d acquirejobs calls, want 0", g.f.acq)
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// settled waits until key's listener holds the scheduler's current figure.
func (g *frig) settled(key string) int {
	g.t.Helper()
	var n int
	eventually(g.t, "the figure reaches the listener for "+key, func() bool {
		l := g.ls[key]
		l.mu.Lock()
		cur, attached := l.max, l.cur != nil
		l.mu.Unlock()
		n = g.s.Advertised(key)
		return attached && cur == n
	})
	return n
}

// nextPoll releases set's held poll and returns the header of the poll
// after it.
func (g *frig) nextPoll(set poolscope.OwnedSet) int {
	g.t.Helper()
	g.settled(set.Key)
	n := len(g.f.headers(set.ScaleSetID))
	g.f.wakeSet(set.ScaleSetID)
	var h []int
	eventually(g.t, "a new poll", func() bool { h = g.f.headers(set.ScaleSetID); return len(h) > n })
	return h[n]
}

func (g *frig) reserves() []string {
	var out []string
	for _, c := range g.pool.callLog() {
		if k, ok := strings.CutPrefix(c, "Reserve "); ok {
			out = append(out, k)
		}
	}
	return out
}

// startOne moves id to started and has its runner take one of set's jobs.
func (g *frig) startOne(set poolscope.OwnedSet, id string) int64 {
	g.runner++
	r := g.runner
	g.pool.setPhase(id, PhaseStarted, r, "")
	eventually(g.t, "the start is adopted", func() bool {
		g.s.mu.Lock()
		defer g.s.mu.Unlock()
		a := g.s.attempts[id]
		return a != nil && a.runnerID == r
	})
	g.f.setStats(set.ScaleSetID, func(s *scaleset.RunnerScaleSetStatistic) {
		s.TotalRunningJobs++
		s.TotalBusyRunners++
	}, scaleset.RunnerScaleSetMessage{JobStartedMessages: []*scaleset.JobStarted{{RunnerID: int(r)}}})
	eventually(g.t, "the job is seen running", func() bool {
		g.s.mu.Lock()
		defer g.s.mu.Unlock()
		a := g.s.attempts[id]
		return a != nil && a.seenBusy
	})
	return r
}

// finish is id's job completing and its worker exiting.
func (g *frig) finish(set poolscope.OwnedSet, id string, runner int64) {
	g.f.setStats(set.ScaleSetID, func(s *scaleset.RunnerScaleSetStatistic) {
		s.TotalAssignedJobs--
		s.TotalRunningJobs--
		s.TotalBusyRunners--
	}, scaleset.RunnerScaleSetMessage{JobCompletedMessages: []*scaleset.JobCompleted{{Result: "succeeded", RunnerID: int(runner)}}})
	g.pool.setPhase(id, PhaseExited, 0, "")
	eventually(g.t, "the exited attempt is released", func() bool { _, r := g.pool.rowKey(id); return r == 0 && !slices.Contains(g.pool.ids(""), id) })
}

// assign is GitHub assigning n jobs to set.
func (g *frig) assign(set poolscope.OwnedSet, n int) {
	m := scaleset.RunnerScaleSetMessage{}
	for i := 0; i < n; i++ {
		m.JobAssignedMessages = append(m.JobAssignedMessages, &scaleset.JobAssigned{JobMessageBase: scaleset.JobMessageBase{RunnerRequestID: int64(i + 1)}})
	}
	g.f.setStats(set.ScaleSetID, func(s *scaleset.RunnerScaleSetStatistic) { s.TotalAssignedJobs += n }, m)
}

func (g *frig) waitReserves(n int) []string {
	g.t.Helper()
	var r []string
	eventually(g.t, fmt.Sprintf("%d Reserves", n), func() bool { r = g.reserves(); return len(r) >= n })
	return r
}

// quiet asserts no Reserve beyond n after the scheduler has had rounds.
func (g *frig) quiet(n int) {
	g.t.Helper()
	for i := 0; i < 5; i++ {
		g.s.Kick()
		time.Sleep(5 * time.Millisecond)
	}
	if r := g.reserves(); len(r) != n {
		g.t.Fatalf("%d Reserves (%v), want %d", len(r), r, n)
	}
}

func (g *frig) admitted(i int) string {
	g.t.Helper()
	var id string
	eventually(g.t, "an admitted row", func() bool {
		ids := g.pool.ids(PhaseAdmitted)
		if len(ids) > i {
			id = ids[i]
			return true
		}
		return false
	})
	return id
}

var (
	fPriv = poolscope.OwnedSet{Key: "group:7", ScaleSetID: 11, Name: "pool", RunnerGroupID: 7, Kind: "private"}
	fPub  = poolscope.OwnedSet{Key: "group:9", ScaleSetID: 12, Name: "pool-public", RunnerGroupID: 9, Kind: "public"}
)

func orgSets(f *actionsFake) (poolscope.OwnedSet, poolscope.OwnedSet) {
	p, q := fPriv, fPub
	p.ConfigURL, q.ConfigURL = f.srv.URL+"/acme", f.srv.URL+"/acme"
	return p, q
}

func TestDemand_Functional_TC1225(t *testing.T) {
	// TC-1225-07: when one set reserves the last free slot, the other set's
	// next poll carries its Advertised after that reservation, with no
	// message on its own set.
	t.Run("TC-1225-07 next poll carries the current figure", func(t *testing.T) {
		f := newActionsFake(t, 11, 12)
		priv, pub := orgSets(f)
		var calls []string
		g := newFrig(t, f, newFakePool(&calls, 3, 3), priv, pub)
		g.assign(priv, 1)
		g.waitReserves(1)
		before := g.settled(pub.Key) // 0 + max(free 2, 0, 1)
		g.assign(priv, 2)
		g.waitReserves(3) // the last free slot: public drops to its floor
		g.settled(priv.Key)
		want := g.settled(pub.Key)
		if want == before {
			t.Fatalf("the figure did not change with the reservation: %d", want)
		}
		if got := g.nextPoll(pub); got != want {
			t.Fatalf("public's next poll carried %d, want %d", got, want)
		}
	})

	// TC-1225-33: each acknowledgment follows the Observe of its message; a
	// failed acknowledgment redelivers the message with no second launch.
	t.Run("TC-1225-33 acknowledgment ordering and redelivery", func(t *testing.T) {
		f := newActionsFake(t, 11)
		priv, _ := orgSets(f)
		var calls []string
		g := newFrig(t, f, newFakePool(&calls, 3, 3), priv)
		g.assign(priv, 1)
		g.waitReserves(1)
		f.mu.Lock()
		f.sets[11].failDel = 1
		f.mu.Unlock()
		f.push(11, scaleset.RunnerScaleSetMessage{})
		eventually(t, "the redelivered message is acknowledged", func() bool { return slices.Contains(f.eventLog(), "delete 11 2") })
		ev := f.eventLog()
		for i, e := range ev {
			if rest, ok := strings.CutPrefix(e, "delete 11 "); ok {
				if !slices.Contains(ev[:i], "observe group:7 "+rest) {
					t.Fatalf("delete of %s before its Observe: %v", rest, ev)
				}
			}
		}
		n := 0
		for _, e := range ev {
			if e == "observe group:7 2" {
				n++
			}
		}
		if n < 2 {
			t.Fatalf("message 2 was observed %d times, want a redelivery: %v", n, ev)
		}
		g.quiet(1)
	})

	// TC-1225-34: 202 polls keep the demand; 60 assigned with 50 entries is
	// demand 60, capped by the limit.
	t.Run("TC-1225-34 empty replies and truncated messages", func(t *testing.T) {
		f := newActionsFake(t, 11)
		priv, _ := orgSets(f)
		var calls []string
		g := newFrig(t, f, newFakePool(&calls, 5, 100), priv)
		g.assign(priv, 50)
		f.setStats(11, func(s *scaleset.RunnerScaleSetStatistic) { s.TotalAssignedJobs = 60 }, scaleset.RunnerScaleSetMessage{})
		g.waitReserves(5)
		for i := 0; i < 3; i++ {
			g.nextPoll(priv)
		}
		g.quiet(5)
		for i := 0; i < 5; i++ {
			id := g.admitted(0)
			r := g.startOne(priv, id)
			g.finish(priv, id, r)
		}
		g.waitReserves(10)
		if g.s.byKey[priv.Key].stats.TotalAssignedJobs != 55 {
			t.Fatalf("the 202s lost the statistics: %+v", g.s.byKey[priv.Key].stats)
		}
	})

	// TC-1225-35: a 409 on create holds the set at 0 then recovers; a 404
	// reconnects with a new session; a 429 with Retry-After is honoured on
	// the same session; all on the fake clock.
	t.Run("TC-1225-35 competing session, reconnect and throttling", func(t *testing.T) {
		f := newActionsFake(t, 11, 12)
		priv, pub := orgSets(f)
		f.sets[12].conflicts = 2
		var calls []string
		g := newFrig(t, f, newFakePool(&calls, 2, 2), priv, pub)
		eventually(t, "the public session opens after the conflicts", func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.creat[12] == 3 && f.sets[12].session != ""
		})
		if len(g.rec.Matching(slog.LevelWarn, "held elsewhere")) != 1 {
			t.Fatalf("records:\n%s", g.rec.Text())
		}
		eventually(t, "a public poll after the conflict cleared", func() bool { return len(f.headers(12)) > 0 })
		g.assign(pub, 1)
		eventually(t, "the public set advertises", func() bool { return g.s.Advertised(pub.Key) > 0 })

		f.mu.Lock()
		f.sets[11].rateLimit = 1
		f.mu.Unlock()
		g.nextPoll(priv)
		eventually(t, "a wait of Retry-After", func() bool { return slices.Contains(g.clock.got(), 7*time.Second) })
		f.mu.Lock()
		created := f.creat[11]
		f.sets[11].notFound = 1
		f.mu.Unlock()
		g.nextPoll(priv)
		eventually(t, "a new session after the 404", func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.creat[11] == created+1 && f.sets[11].session != ""
		})
		if created != 1 {
			t.Fatalf("the 429 opened a new session: %d creates", created)
		}
	})

	// TC-1225-36: one limit on reservations across sets: at limit 1 the
	// second reservation follows the first's release; the headers may sum
	// above 1. Three repository sets at limit 2 hold at most 2.
	t.Run("TC-1225-36 one limit across sets", func(t *testing.T) {
		f := newActionsFake(t, 11, 12)
		priv, pub := orgSets(f)
		var calls []string
		pool := newFakePool(&calls, 1, 1)
		g := newFrig(t, f, pool, priv, pub)
		g.assign(priv, 1)
		g.assign(pub, 1)
		g.waitReserves(1)
		g.quiet(1)
		id := g.admitted(0)
		set := priv
		if k, _ := pool.rowKey(id); k == pub.Key {
			set = pub
		}
		if a, b := g.settled(priv.Key), g.settled(pub.Key); a+b <= 1 {
			t.Fatalf("headers %d + %d: the sum need not hold the limit, and here it should exceed it", a, b)
		}
		r := g.startOne(set, id)
		g.finish(set, id, r)
		g.waitReserves(2)
		if pool.maxLive > 1 {
			t.Fatalf("%d live at once", pool.maxLive)
		}

		f3 := newActionsFake(t, 21, 22, 23)
		var calls3 []string
		pool3 := newFakePool(&calls3, 2, 3)
		var rs []poolscope.OwnedSet
		for i := 1; i <= 3; i++ {
			s := repoSet(i)
			s.ConfigURL = fmt.Sprintf("%s/acme/r%d", f3.srv.URL, i)
			rs = append(rs, s)
		}
		g3 := newFrig(t, f3, pool3, rs...)
		for _, s := range rs {
			g3.assign(s, 2)
		}
		g3.waitReserves(2)
		g3.quiet(2)
		if pool3.maxLive > 2 {
			t.Fatalf("%d live at once, want at most 2", pool3.maxLive)
		}
	})

	// TC-1225-37: capacity 0 sends header 0 and reserves nothing; a pause
	// with a waiting job drops the next poll to 0; after it, the job gets
	// exactly one Reserve.
	t.Run("TC-1225-37 zero and paused capacity", func(t *testing.T) {
		f := newActionsFake(t, 11, 12)
		priv, pub := orgSets(f)
		var calls []string
		pool := newFakePool(&calls, 1, 0)
		g := newFrig(t, f, pool, priv, pub)
		g.assign(priv, 2)
		for i := 0; i < 2; i++ {
			if h := g.nextPoll(priv); h != 0 {
				t.Fatalf("capacity 0: header %d", h)
			}
		}
		g.quiet(0)

		f2 := newActionsFake(t, 11, 12)
		priv2, pub2 := orgSets(f2)
		var calls2 []string
		pool2 := newFakePool(&calls2, 1, 1)
		g2 := newFrig(t, f2, pool2, priv2, pub2)
		g2.assign(priv2, 1)
		g2.waitReserves(1)
		g2.startOne(priv2, g2.admitted(0))
		g2.assign(pub2, 1)
		if h := g2.nextPoll(pub2); h != 1 {
			t.Fatalf("public with a waiting job: header %d, want 1", h)
		}
		pool2.mu.Lock()
		pool2.capc.Limit = 0
		pool2.mu.Unlock()
		eventually(t, "the pause is read", func() bool { return g2.s.Advertised(pub2.Key) == 0 })
		if h := g2.nextPoll(pub2); h != 0 {
			t.Fatalf("paused: header %d, want 0", h)
		}
		g2.quiet(1)
		pool2.mu.Lock()
		pool2.capc.Limit = 1
		pool2.mu.Unlock()
		id := pool2.ids(PhaseStarted)[0]
		_, r := pool2.rowKey(id)
		g2.finish(priv2, id, r)
		// GitHub cancelled the assignment while the header was 0 and
		// re-assigns it on the first poll at 1 or more.
		f2.setStats(12, func(s *scaleset.RunnerScaleSetStatistic) { s.TotalAssignedJobs = 0 },
			scaleset.RunnerScaleSetMessage{JobCompletedMessages: []*scaleset.JobCompleted{{Result: "canceled"}}})
		if h := g2.nextPoll(pub2); h < 1 {
			t.Fatalf("after the pause: header %d, want 1 or more", h)
		}
		g2.assign(pub2, 1)
		if r := g2.waitReserves(2); r[1] != pub2.Key {
			t.Fatalf("Reserves %v", r)
		}
		g2.quiet(2)
	})

	// TC-1225-38: a new coordinator over the same fakes makes no duplicate
	// reservation and opens fresh sessions with no 409: stop closed the old.
	t.Run("TC-1225-38 restart", func(t *testing.T) {
		f := newActionsFake(t, 11)
		priv, _ := orgSets(f)
		var calls []string
		pool := newFakePool(&calls, 2, 2)
		g := newFrig(t, f, pool, priv)
		g.assign(priv, 1)
		g.waitReserves(1)
		g.startOne(priv, g.admitted(0))
		g.stop()
		if !slices.Contains(f.eventLog(), "close 11") {
			t.Fatalf("stop did not close the session: %v", f.eventLog())
		}
		f.mu.Lock()
		before := f.creat[11]
		f.mu.Unlock()
		g2 := newFrig(t, f, pool, priv)
		eventually(t, "the new session", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.sets[11].session != "" })
		g2.settled(priv.Key)
		g2.quiet(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.creat[11] != before+1 {
			t.Fatalf("%d creates after the restart, want 1 (no 409)", f.creat[11]-before)
		}
	})

	// TC-1225-39: a killed worker whose job still shows running gets no
	// relaunch; a start refused in the snapshot is released and a new
	// attempt ID follows.
	t.Run("TC-1225-39 killed worker and refused start", func(t *testing.T) {
		f := newActionsFake(t, 11)
		priv, _ := orgSets(f)
		var calls []string
		pool := newFakePool(&calls, 2, 2)
		g := newFrig(t, f, pool, priv)
		g.assign(priv, 1)
		g.waitReserves(1)
		id := g.admitted(0)
		g.startOne(priv, id)
		pool.setPhase(id, PhaseExited, 0, "") // killed; GitHub still shows it running
		eventually(t, "the killed worker is released", func() bool { return !slices.Contains(pool.ids(""), id) })
		g.quiet(1)

		g.assign(priv, 1)
		g.waitReserves(2)
		id2 := g.admitted(0)
		pool.setPhase(id2, PhaseStartRefused, 0, "node_refused")
		r := g.waitReserves(3)
		log := pool.callLog()
		if !slices.Contains(log, "Release "+id2) || pool.starts[id2] != 1 || len(r) != 3 {
			t.Fatalf("calls %v", log)
		}
		ids := map[string]bool{}
		for c := range pool.starts {
			if ids[c] {
				t.Fatalf("attempt %s repeated", c)
			}
			ids[c] = true
		}
	})

	// TC-1225-47: at limit 1 with the private set kept busy, the public
	// set's polls carry 1 with no job and with its waiting job, still 1
	// across GitHub's cancel-and-reassign pair; its Reserve comes within one
	// grant to private after the next exit; with both waiting the grants
	// alternate; the live count stays at 1 or less.
	t.Run("TC-1225-47 limit rule and order over the real client", func(t *testing.T) {
		f := newActionsFake(t, 11, 12)
		priv, pub := orgSets(f)
		var calls []string
		pool := newFakePool(&calls, 1, 1)
		g := newFrig(t, f, pool, priv, pub)
		g.assign(priv, 3)
		g.waitReserves(1)
		id := g.admitted(0)
		r := g.startOne(priv, id)
		if h := g.nextPoll(pub); h != 1 {
			t.Fatalf("public with no job: header %d, want 1", h)
		}
		g.assign(pub, 1)
		if h := g.nextPoll(pub); h != 1 {
			t.Fatalf("public with a waiting job: header %d, want 1", h)
		}
		f.setStats(12, func(s *scaleset.RunnerScaleSetStatistic) { s.TotalAssignedJobs = 0 },
			scaleset.RunnerScaleSetMessage{JobCompletedMessages: []*scaleset.JobCompleted{{Result: "canceled", RunnerID: 0}}})
		g.assign(pub, 1)
		if h := g.nextPoll(pub); h != 1 {
			t.Fatalf("after the cancel-and-reassign pair: header %d, want 1", h)
		}
		eventually(t, "both messages of the pair are observed", func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return len(f.sets[12].queue) == 0
		})
		if h := g.nextPoll(pub); h != 1 {
			t.Fatalf("with the job re-assigned: header %d, want 1", h)
		}
		g.finish(priv, id, r)
		if rs := g.waitReserves(2); rs[1] != pub.Key {
			t.Fatalf("grants %v: public's job did not get the next board", rs)
		}
		// Both waiting: private has 2, public gets 1 more; grants alternate.
		g.assign(pub, 1)
		for i := 0; i < 3; i++ {
			id := g.admitted(0)
			set := priv
			if k, _ := pool.rowKey(id); k == pub.Key {
				set = pub
			}
			r := g.startOne(set, id)
			g.finish(set, id, r)
			g.waitReserves(3 + i)
		}
		if got, want := g.reserves()[:5], []string{priv.Key, pub.Key, priv.Key, pub.Key, priv.Key}; !slices.Equal(got, want) {
			t.Fatalf("grants %v, want %v", g.reserves(), want)
		}
		if pool.maxLive > 1 {
			t.Fatalf("%d live at once", pool.maxLive)
		}
	})
}
