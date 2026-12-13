package auth

import (
	"context"
	"errors"
	"sync"
)

// MeEvents tells an account's open consoles that their access changed
// (geekdojo/geekdojo-brain#1022, /ws/me). A signal carries nothing: the
// console reads GET /api/auth/me again, so the one me view stays in
// handleMe. It lives in the api process only; nothing crosses the bus.
//
// Each watcher's channel holds one signal and Changed never blocks, so
// signals a watcher has not read yet coalesce into one re-read.
type MeEvents struct {
	mu       sync.Mutex
	watchers map[string]map[chan struct{}]struct{}
}

// NewMeEvents is an empty hub.
func NewMeEvents() *MeEvents {
	return &MeEvents{watchers: map[string]map[chan struct{}]struct{}{}}
}

// Watch returns a channel that receives a signal after each change to
// sub's access, and the cancel that stops it. After cancel the channel
// receives nothing more; cancel may be called more than once.
func (m *MeEvents) Watch(sub string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	set := m.watchers[sub]
	if set == nil {
		set = map[chan struct{}]struct{}{}
		m.watchers[sub] = set
	}
	set[ch] = struct{}{}
	m.mu.Unlock()
	cancel := func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if set, ok := m.watchers[sub]; ok {
			delete(set, ch)
			if len(set) == 0 {
				delete(m.watchers, sub)
			}
		}
	}
	return ch, cancel
}

// Changed signals every watcher of sub. A watcher already holding an unread
// signal keeps that one, so Changed never blocks.
func (m *MeEvents) Changed(sub string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.watchers[sub] {
		select {
		case ch <- struct{}{}:
		default:
			// An unread signal is already queued: the watcher's next
			// re-read sees this change too.
		}
	}
}

// WatchedSessions is the api's session stores, the console's and the app
// door's account sessions (geekdojo/geekdojo-brain#319, F-319-02), whose
// role rewrites and ends signal the account's watchers on hub. Every
// holder of a person's sessions takes this one store: the revoker (disable,
// delete, revoke_access, sign_out and the repair reset), both password
// reset returns, the role-change sink and Profile's browser count, so the
// api ends an account session on every fact that ends a console session,
// without waiting for a back-channel logout.
//
// It signals only after a store has committed a change to at least one
// session, so a re-read of me always sees the new rows; a store error is
// returned, wrapped, and the other store is still ended.
type WatchedSessions struct {
	console  *ConsoleSessions
	accounts *AccountSessions
	hub      *MeEvents
}

// NewWatchedSessions wraps both stores, signalling on hub. It refuses a nil
// collaborator.
func NewWatchedSessions(console *ConsoleSessions, accounts *AccountSessions, hub *MeEvents) (*WatchedSessions, error) {
	if console == nil || accounts == nil || hub == nil {
		return nil, errNilDep("NewWatchedSessions")
	}
	return &WatchedSessions{console: console, accounts: accounts, hub: hub}, nil
}

// SetRolesBySub rewrites sub's console sessions to roles, then signals sub.
// An account session carries no roles, so none is touched.
func (w *WatchedSessions) SetRolesBySub(ctx context.Context, sub string, roles []string) (int64, error) {
	return w.signal(sub)(w.console.SetRolesBySub(ctx, sub, roles))
}

// EndBySub ends sub's console and account sessions, then signals sub.
func (w *WatchedSessions) EndBySub(ctx context.Context, sub string) (int64, error) {
	return w.signal(sub)(both(w.console.EndBySub(ctx, sub))(w.accounts.EndBySub(ctx, sub)))
}

// EndBySubExcept ends sub's console and account sessions but those under
// sid, in whichever store holds them, then signals sub.
func (w *WatchedSessions) EndBySubExcept(ctx context.Context, sub, sid string) (int64, error) {
	return w.signal(sub)(both(w.console.EndBySubExcept(ctx, sub, sid))(w.accounts.EndBySubExcept(ctx, sub, sid)))
}

// CountBySub is how many live sessions sub holds in both stores: Profile's
// "Signed in on N browsers".
func (w *WatchedSessions) CountBySub(ctx context.Context, sub string) (int, error) {
	c, err := w.console.CountBySub(ctx, sub)
	if err != nil {
		return 0, err
	}
	a, err := w.accounts.CountBySub(ctx, sub)
	if err != nil {
		return 0, err
	}
	return c + a, nil
}

// both sums the console store's result and the account store's, joining
// their errors.
func both(n1 int64, err1 error) func(int64, error) (int64, error) {
	return func(n2 int64, err2 error) (int64, error) {
		return n1 + n2, errors.Join(err1, err2)
	}
}

// signal passes a store call's result through, signalling sub when it
// changed at least one session.
func (w *WatchedSessions) signal(sub string) func(int64, error) (int64, error) {
	return func(n int64, err error) (int64, error) {
		if n > 0 {
			w.hub.Changed(sub)
		}
		return n, err
	}
}
