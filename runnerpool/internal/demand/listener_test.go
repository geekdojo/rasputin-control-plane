package demand

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
	"github.com/google/uuid"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// scriptSession is one message session for the real listener.Listener. Its
// session and messages are scaleset v0.5.0's types (types.go
// RunnerScaleSetSession, RunnerScaleSetMessage); its errors are what
// session_client.go returns: scaleset.NotFoundError for a 404,
// *scaleset.RateLimitError for a 429. When its script runs out, it calls
// idle and waits for ctx.
type scriptSession struct {
	id      uuid.UUID
	created *scaleset.RunnerScaleSetStatistic
	script  []func() (*scaleset.RunnerScaleSetMessage, error)
	idle    func()
	closeFn func(ctx context.Context) error

	mu       sync.Mutex
	polls    []int // maxCapacity per poll
	deleted  []int
	acquired int
	closed   int
	closeDL  time.Duration
}

func (s *scriptSession) GetMessage(ctx context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
	s.mu.Lock()
	s.polls = append(s.polls, maxCapacity)
	if len(s.script) == 0 {
		s.mu.Unlock()
		if s.idle != nil {
			s.idle()
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	next := s.script[0]
	s.script = s.script[1:]
	s.mu.Unlock()
	return next()
}

func (s *scriptSession) DeleteMessage(_ context.Context, id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleted = append(s.deleted, id)
	return nil
}

func (s *scriptSession) AcquireJobs(context.Context, []int64) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acquired++
	return nil, nil
}

func (s *scriptSession) Session() scaleset.RunnerScaleSetSession {
	return scaleset.RunnerScaleSetSession{SessionID: s.id, OwnerName: sessionOwnerForTest, MessageQueueAccessToken: queueNeedle,
		Statistics: s.created}
}

func (s *scriptSession) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed++
	if dl, ok := ctx.Deadline(); ok {
		s.closeDL = time.Until(dl)
	}
	s.mu.Unlock()
	if s.closeFn != nil {
		return s.closeFn(ctx)
	}
	return nil
}

const (
	sessionOwnerForTest = "rasputin-runner-pool"
	queueNeedle         = "queue-token-needle-7f3a"
	repoNeedle          = "acme/secret-repo-needle"
	jobNeedle           = "secret-job-needle"
)

func statsMsg(id, assigned int) func() (*scaleset.RunnerScaleSetMessage, error) {
	return func() (*scaleset.RunnerScaleSetMessage, error) {
		return &scaleset.RunnerScaleSetMessage{MessageID: id, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: assigned},
			JobAssignedMessages: []*scaleset.JobAssigned{{JobMessageBase: scaleset.JobMessageBase{RepositoryName: repoNeedle,
				JobDisplayName: jobNeedle, OwnerName: "acme"}}}}, nil
	}
}

func fail(err error) func() (*scaleset.RunnerScaleSetMessage, error) {
	return func() (*scaleset.RunnerScaleSetMessage, error) { return nil, err }
}

// recordingDemand wraps a Scheduler and records every Observe.
type recordingDemand struct {
	*Scheduler
	mu   sync.Mutex
	seen []scaleset.RunnerScaleSetMessage
}

func (r *recordingDemand) Observe(key string, msg *scaleset.RunnerScaleSetMessage) {
	if msg != nil {
		r.mu.Lock()
		r.seen = append(r.seen, *msg)
		r.mu.Unlock()
	}
	r.Scheduler.Observe(key, msg)
}

func (r *recordingDemand) observed() []scaleset.RunnerScaleSetMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]scaleset.RunnerScaleSetMessage(nil), r.seen...)
}

type listenerRig struct {
	h        *harness
	dem      *recordingDemand
	clock    *fakeClock
	log      *slog.Logger
	rec      *logkittest.Recorder
	sessions []*scriptSession
	creates  int
	errs     []error // factory errors before each success
	cancel   context.CancelFunc
	ctx      context.Context
	mu       sync.Mutex
}

func newListenerRig(t *testing.T, errs []error, sessions ...*scriptSession) *listenerRig {
	t.Helper()
	r := &listenerRig{h: newHarness(t, 2, 2, privSet), clock: &fakeClock{}, sessions: sessions, errs: errs}
	r.h.s.SetSession(privSet.Key, false)
	r.h.round() // capacity read: the set advertises once its session is up
	r.dem = &recordingDemand{Scheduler: r.h.s}
	r.log, r.rec = r.h.s.d.Log, r.h.rec
	r.ctx, r.cancel = context.WithCancel(t.Context())
	for _, s := range sessions {
		if s.idle == nil {
			s.idle = r.cancel
		}
		if s.id == uuid.Nil {
			s.id = uuid.New()
		}
	}
	return r
}

func (r *listenerRig) factory(ctx context.Context) (Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.creates++
	if len(r.errs) > 0 {
		e := r.errs[0]
		r.errs = r.errs[1:]
		if r.h.s.Advertised(privSet.Key) != 0 {
			return nil, errors.New("the set advertised while it had no session")
		}
		return nil, e
	}
	if len(r.sessions) == 0 {
		r.cancel()
		return nil, context.Canceled
	}
	s := r.sessions[0]
	r.sessions = r.sessions[1:]
	return s, nil
}

func (r *listenerRig) run(t *testing.T) {
	t.Helper()
	l, err := NewSetListener(ListenerDeps{Set: privSet, Sessions: r.factory, Scheduler: r.dem, Clock: r.clock, Backoff: DefaultBackoff(), Log: r.log})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { l.Run(r.ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the listener did not stop")
	}
}

func (r *listenerRig) events(event string) []slog.Record { return r.h.events(event) }

// TC-1225-20: a session conflict holds the set at 0, logs one WARN with
// the remedy naming both holders, retries on the clock, then logs INFO
// session_created and advertises again.
func TestListener_Conflict_TC1225_20(t *testing.T) {
	conflict := fmt.Errorf("failed to create message session: %w", fmt.Errorf("%w: request failed", scaleset.ConflictError))
	sess := &scriptSession{created: &scaleset.RunnerScaleSetStatistic{}}
	sess.script = []func() (*scaleset.RunnerScaleSetMessage, error){statsMsg(1, 1)}
	r := newListenerRig(t, []error{conflict, conflict, conflict}, sess)
	r.run(t)
	recs := r.events("listener.session_conflict")
	if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
		t.Fatalf("records %v, want exactly one WARN", recs)
	}
	rem, _ := logkittest.Attr(recs[0], "remedy")
	if !strings.Contains(rem, "another coordinator") || !strings.Contains(rem, "this coordinator's own earlier session") {
		t.Fatalf("remedy %q", rem)
	}
	if w := r.clock.got(); len(w) != 3 || w[0] != time.Second || w[1] != 2*time.Second {
		t.Fatalf("clock waits %v, want 1s, 2s, 4s", w)
	}
	if c := r.events("listener.session_created"); len(c) != 1 || c[0].Level != slog.LevelInfo {
		t.Fatalf("session_created records %v", c)
	}
	if got := sess.polls; len(got) == 0 || got[0] == 0 {
		t.Fatalf("polls %v: the set did not advertise once its session opened", got)
	}
	if sess.acquired != 0 {
		t.Fatal("the listener acquired a job")
	}
}

// TC-1225-21: a rate limit waits at least RetryAfter, or 1 min when it is
// zero, logs WARN rate_limited and runs again on the same session; the
// replayed initial message is dropped.
func TestListener_RateLimit_TC1225_21(t *testing.T) {
	for _, ra := range []time.Duration{30 * time.Second, 0} {
		t.Run(ra.String(), func(t *testing.T) {
			sess := &scriptSession{created: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 99}}
			sess.script = []func() (*scaleset.RunnerScaleSetMessage, error){
				statsMsg(1, 1),
				fail(&scaleset.RateLimitError{Kind: scaleset.RateLimitSecondary, StatusCode: 429, RetryAfter: ra}),
				statsMsg(2, 3),
			}
			r := newListenerRig(t, nil, sess)
			r.run(t)
			want := ra
			if want == 0 {
				want = time.Minute
			}
			if w := r.clock.got(); len(w) != 1 || w[0] < want {
				t.Fatalf("waits %v, want one of at least %v", w, want)
			}
			recs := r.events("listener.rate_limited")
			if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
				t.Fatalf("records %v", recs)
			}
			if v, _ := logkittest.Attr(recs[0], "retry_after"); v != want.String() {
				t.Fatalf("retry_after %q, want %v", v, want)
			}
			if r.creates != 1 {
				t.Fatalf("%d sessions created, want 1", r.creates)
			}
			initials := 0
			for _, m := range r.dem.observed() {
				if m.MessageID == listener.InitialMessageID {
					initials++
				}
			}
			if initials != 1 {
				t.Fatalf("%d initial messages observed, want 1 (the replay dropped)", initials)
			}
			if got := r.h.s.byKey[privSet.Key].stats.TotalAssignedJobs; got != 3 {
				t.Fatalf("statistics after the resume: assigned %d, want the current 3", got)
			}
		})
	}
}

// TC-1225-22: any other Run error reconnects on the same session after a
// backoff, with no Close and no new session; NotFoundError opens a new
// session whose statistics re-seed demand.
func TestListener_Reconnect_TC1225_22(t *testing.T) {
	first := &scriptSession{created: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 1}}
	second := &scriptSession{created: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 4}}
	first.script = []func() (*scaleset.RunnerScaleSetMessage, error){
		fail(errors.New("unexpected status code 502 Bad Gateway")),
		statsMsg(1, 1),
		fail(fmt.Errorf("failed to get next message: %w", fmt.Errorf("%w: gone", scaleset.NotFoundError))),
	}
	r := newListenerRig(t, nil, first, second)
	r.run(t)
	if r.creates != 2 {
		t.Fatalf("%d sessions, want 2 (one new after the 404)", r.creates)
	}
	if first.closed != 0 {
		t.Fatalf("the first session was closed %d times, want 0", first.closed)
	}
	if recs := r.events("listener.reconnecting"); len(recs) != 1 || recs[0].Level != slog.LevelWarn {
		t.Fatalf("reconnecting records %v", recs)
	}
	if w := r.clock.got(); len(w) != 1 || w[0] != time.Second {
		t.Fatalf("waits %v, want one 1 s backoff", w)
	}
	initials := 0
	for _, m := range r.dem.observed() {
		if m.MessageID == listener.InitialMessageID {
			initials++
		}
	}
	if initials != 2 {
		t.Fatalf("%d initial messages observed, want 2 (the first session's, then the new one's)", initials)
	}
	if got := r.h.s.byKey[privSet.Key].stats.TotalAssignedJobs; got != 4 {
		t.Fatalf("assigned %d, want the new session's 4", got)
	}
}

// TC-1225-23: on stop the session is closed within a 10 s bounded context,
// and a failed close logs WARN close_failed.
func TestListener_Stop_TC1225_23(t *testing.T) {
	for _, closeErr := range []error{nil, errors.New("delete session: 500")} {
		sess := &scriptSession{created: &scaleset.RunnerScaleSetStatistic{}, closeFn: func(ctx context.Context) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return closeErr
		}}
		r := newListenerRig(t, nil, sess)
		r.run(t)
		if sess.closed != 1 || sess.closeDL <= 0 || sess.closeDL > closeTimeout {
			t.Fatalf("closed %d with %v left, want once within %v", sess.closed, sess.closeDL, closeTimeout)
		}
		n := len(r.events("listener.close_failed"))
		if (closeErr != nil) != (n == 1) || n > 1 {
			t.Fatalf("close error %v: %d close_failed records", closeErr, n)
		}
	}
}

// TC-1225-32: every demand and listener record carries component, event,
// set_key and set_kind; none holds a token, a message body, a repository or
// a job name; the scaleset listener's per-poll lines never reach the log.
func TestLogFields_TC1225_32(t *testing.T) {
	sess := &scriptSession{created: &scaleset.RunnerScaleSetStatistic{}}
	sess.script = []func() (*scaleset.RunnerScaleSetMessage, error){
		statsMsg(1, 2),
		fail(&scaleset.RateLimitError{StatusCode: 429, RetryAfter: time.Second}),
		fail(fmt.Errorf("request POST https://api.github.com/repos/%s/actions/runners/registration-token failed: %s", repoNeedle, queueNeedle)),
		statsMsg(2, 2),
	}
	conflict := fmt.Errorf("%w: x", scaleset.ConflictError)
	r := newListenerRig(t, []error{conflict, errors.New("dial " + repoNeedle)}, sess)
	r.run(t)
	// Drive the scheduler through its records as well.
	h := r.h
	h.s.SetSession(privSet.Key, true)
	h.cycle()
	h.startWorkers()
	h.exit(h.pool.ids(PhaseStarted)[0])
	h.pool.capErr = errTransport
	h.cycle()
	h.pool.capErr = nil
	h.pool.start = func(string) (error, bool) { return refuse("start", "node_refused"), false }
	h.cycle()
	h.adm.err = errScopeChanged()
	h.assign(privSet.Key, 1)
	h.cycle()

	if len(r.rec.Records()) < 8 {
		t.Fatalf("only %d records: %s", len(r.rec.Records()), r.rec.Text())
	}
	for _, rec := range r.rec.Records() {
		for _, k := range []string{"component", "event", "set_key", "set_kind"} {
			if _, ok := logkittest.Attr(rec, k); !ok {
				t.Errorf("record %q has no %s", rec.Message, k)
			}
		}
		if strings.Contains(rec.Message, "Getting next message") || strings.Contains(rec.Message, "Handling initial session") {
			t.Errorf("a scaleset listener line reached the log: %q", rec.Message)
		}
	}
	text := r.rec.Text()
	for _, needle := range []string{queueNeedle, repoNeedle, jobNeedle, "api.github.com"} {
		if strings.Contains(text, needle) {
			t.Errorf("the log holds %q:\n%s", needle, text)
		}
	}
	for _, event := range []string{"demand.start_accepted", "demand.started", "demand.released"} {
		for _, rec := range h.events(event) {
			if v, _ := logkittest.Attr(rec, "attempt_id"); v == "" {
				t.Errorf("%s has no attempt_id", event)
			}
		}
	}
	for _, rec := range h.events("demand.start_refused") {
		if v, _ := logkittest.Attr(rec, "correlation_id"); v == "" {
			t.Error("start_refused has no correlation_id")
		}
	}
}

// NewSetListener refuses a missing collaborator; errorKind classifies.
func TestNewSetListener_RefusesAndErrorKind(t *testing.T) {
	h := newHarness(t, 1, 1, privSet)
	ok := ListenerDeps{Set: privSet, Sessions: func(context.Context) (Session, error) { return nil, nil }, Scheduler: h.s, Clock: &fakeClock{}, Log: h.s.d.Log}
	for i, f := range []func(d *ListenerDeps){
		func(d *ListenerDeps) { d.Sessions = nil }, func(d *ListenerDeps) { d.Scheduler = nil }, func(d *ListenerDeps) { d.Clock = nil },
		func(d *ListenerDeps) { d.Log = nil }, func(d *ListenerDeps) { d.Set.ScaleSetID = 0 },
	} {
		d := ok
		f(&d)
		if _, err := NewSetListener(d); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	for err, want := range map[error]string{
		fmt.Errorf("%w", scaleset.UnauthorizedError): "unauthorized", fmt.Errorf("%w", scaleset.BadRequestError): "bad_request",
		context.DeadlineExceeded: "timeout", context.Canceled: "canceled", errors.New("x"): "other",
		&scaleset.RateLimitError{}: "rate_limited", fmt.Errorf("%w", scaleset.NotFoundError): "not_found",
	} {
		if got := errorKind(err); got != want {
			t.Errorf("errorKind(%v) = %q, want %q", err, got, want)
		}
	}
}
