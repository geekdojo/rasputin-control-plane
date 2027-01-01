package demand

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"

	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolscope"
)

// Session is one set's message session: what scaleset's listener polls,
// and Close. *scaleset.MessageSessionClient satisfies it.
type Session interface {
	listener.Client
	Close(ctx context.Context) error
}

// SessionFactory opens a new message session for one set.
type SessionFactory func(ctx context.Context) (Session, error)

// Demand is what a SetListener needs of the Scheduler.
type Demand interface {
	Observe(key string, msg *scaleset.RunnerScaleSetMessage)
	Advertised(key string) int
	Publish(key string, fn func(int))
	SetSession(key string, up bool)
}

// ListenerDeps is everything a SetListener needs. NewSetListener refuses a
// nil field.
type ListenerDeps struct {
	Set       poolscope.OwnedSet
	Sessions  SessionFactory
	Scheduler Demand
	Clock     Clock
	Backoff   Backoff
	Log       *slog.Logger
}

// closeTimeout bounds the session's Close on stop.
const closeTimeout = 10 * time.Second

// rateLimitFloor is the wait when a rate limit gives no usable delay
// (scaleset's RateLimitError: "fall back to at least one minute").
const rateLimitFloor = time.Minute

// SetListener runs one set's message session around scaleset's
// listener.Listener. It never acquires a job.
type SetListener struct {
	d   ListenerDeps
	mu  sync.Mutex
	cur *listener.Listener
	max int
}

// NewSetListener builds a SetListener over d and registers its capacity
// with the scheduler.
func NewSetListener(d ListenerDeps) (*SetListener, error) {
	switch {
	case d.Sessions == nil:
		return nil, errors.New("demand: NewSetListener: the session factory is nil")
	case d.Scheduler == nil:
		return nil, errors.New("demand: NewSetListener: the scheduler is nil")
	case d.Clock == nil:
		return nil, errors.New("demand: NewSetListener: the clock is nil")
	case d.Log == nil:
		return nil, errors.New("demand: NewSetListener: the logger is nil")
	case d.Set.Key == "" || d.Set.ScaleSetID <= 0:
		return nil, errors.New("demand: NewSetListener: the set has no key or scale set ID")
	}
	l := &SetListener{d: d}
	d.Scheduler.Publish(d.Set.Key, l.setMax)
	return l, nil
}

// setMax is the set's advertised figure, for the next poll.
func (l *SetListener) setMax(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.max = n
	if l.cur != nil {
		l.cur.SetMaxRunners(n)
	}
}

func (l *SetListener) attach(lis *listener.Listener) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cur = lis
	if lis != nil {
		lis.SetMaxRunners(l.max)
	}
}

// Run opens the set's session and polls it until ctx ends, then closes it.
func (l *SetListener) Run(ctx context.Context) {
	b := l.d.Backoff
	conflicted := false
	for ctx.Err() == nil {
		sess, err := l.d.Sessions(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, scaleset.ConflictError) {
				if !conflicted {
					conflicted = true
					l.rec(ctx, slog.LevelWarn, "the scale set's message session is held elsewhere; the set advertises 0",
						"listener.session_conflict", slog.String("remedy",
							"another coordinator, or this coordinator's own earlier session, holds this scale set's session; "+
								"it clears when the other coordinator stops or GitHub expires that session"))
				}
			} else {
				l.rec(ctx, slog.LevelWarn, "the message session could not be opened; retrying", "listener.reconnecting",
					slog.String("error_kind", ErrorKind(err)))
			}
			if !b.Wait(ctx, l.d.Clock) {
				return
			}
			continue
		}
		conflicted = false
		b.Reset()
		l.rec(ctx, slog.LevelInfo, "the message session is open", "listener.session_created")
		l.serve(ctx, sess, &b)
	}
}

// serve polls sess until ctx ends (it closes sess) or the session is gone.
func (l *SetListener) serve(ctx context.Context, sess Session, b *Backoff) {
	lis, err := listener.New(sess, listener.Config{ScaleSetID: l.d.Set.ScaleSetID, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		l.rec(ctx, slog.LevelWarn, "the listener could not be built", "listener.reconnecting", slog.String("error_kind", ErrorKind(err)))
		l.close(ctx, sess)
		_ = b.Wait(ctx, l.d.Clock)
		return
	}
	l.attach(lis)
	l.d.Scheduler.SetSession(l.d.Set.Key, true)
	defer func() {
		l.d.Scheduler.SetSession(l.d.Set.Key, false)
		l.attach(nil)
	}()
	sc := &scaler{l: l}
	for {
		err := lis.Run(ctx, sc)
		if ctx.Err() != nil {
			l.close(ctx, sess)
			return
		}
		var rl *scaleset.RateLimitError
		switch {
		case errors.As(err, &rl):
			wait := rl.RetryAfter
			if wait <= 0 {
				wait = rateLimitFloor
			}
			l.rec(ctx, slog.LevelWarn, "GitHub rate limited the message session; waiting", "listener.rate_limited",
				slog.Duration("retry_after", wait))
			if !sleep(ctx, l.d.Clock, wait) {
				l.close(ctx, sess)
				return
			}
		case errors.Is(err, scaleset.NotFoundError):
			// The session is gone; a new one re-seeds demand.
			return
		default:
			l.rec(ctx, slog.LevelWarn, "the message session failed; reconnecting", "listener.reconnecting",
				slog.String("error_kind", ErrorKind(err)))
			if !b.Wait(ctx, l.d.Clock) {
				l.close(ctx, sess)
				return
			}
		}
		// The rerun replays the session's creation-time statistics; they
		// are not current, so the scaler drops them.
		sc.replay = true
	}
}

// close closes sess within closeTimeout, after ctx has ended.
func (l *SetListener) close(ctx context.Context, sess Session) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	if err := sess.Close(cctx); err != nil {
		l.rec(ctx, slog.LevelWarn, "the message session could not be closed", "listener.close_failed",
			slog.String("error_kind", ErrorKind(err)))
	}
}

// scaler is the listener's Scale: record, then set the next poll's figure.
// It never launches, so the acknowledgment follows at once.
type scaler struct {
	l      *SetListener
	replay bool
}

func (s *scaler) Scale(_ context.Context, msg *scaleset.RunnerScaleSetMessage) error {
	key := s.l.d.Set.Key
	if msg == nil || msg.MessageID != listener.InitialMessageID || !s.replay {
		s.l.d.Scheduler.Observe(key, msg)
	}
	s.l.setMax(s.l.d.Scheduler.Advertised(key))
	return nil
}

func (l *SetListener) rec(ctx context.Context, lvl slog.Level, msg, event string, attrs ...slog.Attr) {
	l.d.Log.LogAttrs(ctx, lvl, msg, append([]slog.Attr{slog.String("component", "listener"), slog.String("event", event),
		slog.String("set_key", l.d.Set.Key), slog.String("set_kind", l.d.Set.Kind),
		slog.Int("scale_set_id", l.d.Set.ScaleSetID)}, attrs...)...)
}

// ErrorKind classifies err for a log record. scaleset's errors carry request
// URLs, which can name the account or repository, so they are never logged
// whole.
func ErrorKind(err error) string {
	var rl *scaleset.RateLimitError
	var ne net.Error
	switch {
	case errors.As(err, &rl):
		return "rate_limited"
	case errors.Is(err, scaleset.ConflictError):
		return "conflict"
	case errors.Is(err, scaleset.NotFoundError):
		return "not_found"
	case errors.Is(err, scaleset.UnauthorizedError):
		return "unauthorized"
	case errors.Is(err, scaleset.BadRequestError):
		return "bad_request"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &ne):
		return "network"
	}
	return "other"
}
