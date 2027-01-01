package demand

import (
	"context"
	"time"
)

// Clock is the one source of waiting in this package, injected so tests run
// on a fake clock with no real sleeps.
type Clock interface {
	After(d time.Duration) <-chan time.Time
}

// SystemClock is the real Clock.
type SystemClock struct{}

// After is time.After.
func (SystemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Backoff spaces the retries of an I/O call that failed: Min, doubling to
// Max, back to Min after a success. The zero value is DefaultBackoff's
// policy. A Backoff is one loop's; copy the policy for each loop.
type Backoff struct {
	Min, Max time.Duration
	next     time.Duration
}

// DefaultBackoff is the coordinator's policy: 1 s doubling to 5 min.
func DefaultBackoff() Backoff { return Backoff{Min: time.Second, Max: 5 * time.Minute} }

// Next is the wait before the next retry, and doubles the one after it.
func (b *Backoff) Next() time.Duration {
	if b.Min <= 0 {
		*b = Backoff{Min: DefaultBackoff().Min, Max: DefaultBackoff().Max, next: b.next}
	}
	if b.Max < b.Min {
		b.Max = b.Min
	}
	if b.next < b.Min {
		b.next = b.Min
	}
	d := b.next
	b.next = min(b.next*2, b.Max)
	return d
}

// Reset starts the sequence again at Min, after a success.
func (b *Backoff) Reset() { b.next = 0 }

// Wait waits b.Next() on c, or until ctx ends; it reports whether ctx is
// still live.
func (b *Backoff) Wait(ctx context.Context, c Clock) bool {
	return sleep(ctx, c, b.Next())
}

// sleep waits d on c, or until ctx ends; it reports whether ctx is still
// live.
func sleep(ctx context.Context, c Clock, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-c.After(d):
		return ctx.Err() == nil
	}
}
