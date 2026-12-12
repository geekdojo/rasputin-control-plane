package accounts

import (
	"context"
	"strings"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// Notifier tells the open Accounts pages that the people may have changed
// (geekdojo/geekdojo-brain#1020; the parent ruling of 2026-12-12, option A):
// it is a user and an admin sink of the sign-in history drain, and signals
// each subscriber when an event touches an account. It is in-process only:
// nothing goes on the bus, nothing feeds /ws/me, and a signal carries no id
// and no payload. Each subscriber has a capacity-one channel, so a burst of
// events coalesces into one pending signal per open page. It does no I/O and
// never logs.
type Notifier struct {
	mu   sync.Mutex
	subs map[chan struct{}]struct{}
}

var (
	_ events.UserSink  = (*Notifier)(nil)
	_ events.AdminSink = (*Notifier)(nil)
)

// NewNotifier returns a Notifier with no subscriber.
func NewNotifier() *Notifier { return &Notifier{subs: map[chan struct{}]struct{}{}} }

// accountResourcePrefixes are the admin events' resource paths that touch
// an account: the account itself and its mappings, and its attack-detection
// record, which an UNLOCK deletes (register row T295).
var accountResourcePrefixes = []string{"users/", "attack-detection/brute-force/users/"}

// UserEvent signals on every user event but a failed sign-in: a sign-up,
// a sign-in, a lockout, a stored second step.
func (n *Notifier) UserEvent(_ context.Context, e events.UserEvent) {
	if e.Type == "LOGIN_ERROR" {
		return
	}
	n.signal()
}

// AdminEvent signals on an admin event whose resource is an account.
func (n *Notifier) AdminEvent(_ context.Context, e events.AdminEvent) {
	for _, p := range accountResourcePrefixes {
		if strings.HasPrefix(e.ResourcePath, p) {
			n.signal()
			return
		}
	}
}

// Subscribe returns a channel that receives a signal after each change, and
// the function that releases it. A subscriber that has not read its pending
// signal gets no second one.
func (n *Notifier) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	n.mu.Lock()
	n.subs[ch] = struct{}{}
	n.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			n.mu.Lock()
			delete(n.subs, ch)
			n.mu.Unlock()
		})
	}
}

// subscribers is how many subscribers are held.
func (n *Notifier) subscribers() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.subs)
}

func (n *Notifier) signal() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for ch := range n.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
