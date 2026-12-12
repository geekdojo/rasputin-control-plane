package auth

import (
	"context"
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

// WatchedSessions is the console session store whose role rewrites and
// ends signal the account's watchers on hub. It signals only after the
// store has committed a change to at least one session, so a console's
// re-read of me always sees the new rows; a store error signals nothing
// and is returned unchanged. It satisfies RoleSessions and the accounts
// revoker's console store.
type WatchedSessions struct {
	sessions *ConsoleSessions
	hub      *MeEvents
}

// NewWatchedSessions wraps sessions, signalling on hub. It refuses a nil
// collaborator.
func NewWatchedSessions(sessions *ConsoleSessions, hub *MeEvents) (*WatchedSessions, error) {
	if sessions == nil || hub == nil {
		return nil, errNilDep("NewWatchedSessions")
	}
	return &WatchedSessions{sessions: sessions, hub: hub}, nil
}

// SetRolesBySub rewrites sub's sessions to roles, then signals sub.
func (w *WatchedSessions) SetRolesBySub(ctx context.Context, sub string, roles []string) (int64, error) {
	return w.signal(sub)(w.sessions.SetRolesBySub(ctx, sub, roles))
}

// EndBySub ends sub's sessions, then signals sub.
func (w *WatchedSessions) EndBySub(ctx context.Context, sub string) (int64, error) {
	return w.signal(sub)(w.sessions.EndBySub(ctx, sub))
}

// EndBySubExcept ends sub's sessions but those under sid, then signals sub.
func (w *WatchedSessions) EndBySubExcept(ctx context.Context, sub, sid string) (int64, error) {
	return w.signal(sub)(w.sessions.EndBySubExcept(ctx, sub, sid))
}

// signal passes a store call's result through, signalling sub when it
// changed at least one session.
func (w *WatchedSessions) signal(sub string) func(int64, error) (int64, error) {
	return func(n int64, err error) (int64, error) {
		if err == nil && n > 0 {
			w.hub.Changed(sub)
		}
		return n, err
	}
}
