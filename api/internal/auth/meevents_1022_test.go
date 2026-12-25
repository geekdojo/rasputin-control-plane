package auth

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// TC-1022-19: /api/auth/me and /api/auth/status's user carry roleNames,
// each held role the table names by ID and name, built-in first, never
// null and always as a key, and no role key (geekdojo/geekdojo-brain#1290,
// TC-1290-24); operations are unchanged.
func TestTC1022_19_MeCarriesRole(t *testing.T) {
	r := newSigninRig(t)
	for _, c := range []struct {
		name      string
		roles     []string
		wantNames string
		wantCaps  []any
	}{
		{"adminviewer", []string{"viewer", "admin"}, `[{"id":"admin","name":"Administrator"},{"id":"viewer","name":"Viewer"}]`, adminCaps},
		{"none", []string{}, `[]`, selfCaps},
		{"root", []string{"root"}, `[]`, selfCaps},
	} {
		cookie := consoleCookie(t, r.f, Principal{Sub: "sub-" + c.name, Name: c.name, Roles: c.roles})
		me := meBody(t, r.h, cookie)
		user, _ := status(t, r.h, cookie)["user"].(map[string]any)
		for route, body := range map[string]map[string]any{"me": me, "status user": user} {
			names, present := body["roleNames"]
			if !present {
				t.Errorf("TC-1022-19 %s: %s has no roleNames key: %v", c.name, route, body)
			}
			if got, _ := json.Marshal(names); string(got) != c.wantNames {
				t.Errorf("TC-1022-19 %s: %s roleNames = %s, want %s", c.name, route, got, c.wantNames)
			}
			if _, ok := body["role"]; ok {
				t.Errorf("TC-1022-19 %s: %s still has a role key", c.name, route)
			}
			if !sameOps(body["operations"], c.wantCaps) {
				t.Errorf("TC-1022-19 %s: %s operations = %#v, want %v", c.name, route, body["operations"], c.wantCaps)
			}
		}
	}
}

// pending is how many signals ch holds unread.
func pending(ch <-chan struct{}) int { return len(ch) }

// TC-1022-20: each watcher holds at most one signal, another account's
// watcher gets none, Changed never blocks, and a cancelled watcher gets
// nothing.
func TestTC1022_20_MeEventsHub(t *testing.T) {
	hub := NewMeEvents()
	a1, cancelA1 := hub.Watch("a")
	a2, cancelA2 := hub.Watch("a")
	b, cancelB := hub.Watch("b")
	defer cancelA2()
	defer cancelB()

	hub.Changed("a")
	hub.Changed("a") // a full channel must not block this call
	if pending(a1) != 1 || pending(a2) != 1 || pending(b) != 0 {
		t.Fatalf("TC-1022-20: pending = %d, %d, %d; want 1, 1, 0", pending(a1), pending(a2), pending(b))
	}
	<-a1
	<-a2 // drained, so the check below must see a signal sent after cancel
	cancelA1()
	cancelA1() // a second cancel is harmless
	hub.Changed("a")
	if pending(a1) != 0 {
		t.Errorf("TC-1022-20: a cancelled watcher received a signal")
	}
	if pending(a2) != 1 {
		t.Errorf("TC-1022-20: after the other watcher's cancel, the live watcher holds %d signals, want 1", pending(a2))
	}
	hub.Changed("nobody") // no watcher: nothing to do, and no block
}

// TestTC1022_20_MeEventsHubConcurrent runs Watch, Changed and cancel from
// many goroutines, for -race (TC-1022-20). No step can block: Changed is
// synchronous and never blocks, so each check reads a channel's state
// straight after the call that must have set it, and fails at once.
func TestTC1022_20_MeEventsHubConcurrent(t *testing.T) {
	hub := NewMeEvents()
	// A watcher that lives through every other watcher's cancel.
	stay, cancelStay := hub.Watch("a")
	defer cancelStay()

	var missed atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				ch, cancel := hub.Watch("a")
				hub.Changed("a")
				// ch was watched before Changed ran, so it holds a signal.
				select {
				case <-ch:
				default:
					missed.Add(1)
				}
				cancel()
			}
		}()
	}
	wg.Wait()
	if n := missed.Load(); n != 0 {
		t.Errorf("TC-1022-20: %d of 800 live watchers held no signal after Changed", n)
	}

	// Every cancel above ran beside stay; stay must still be watched.
	select {
	case <-stay:
	default:
	}
	hub.Changed("a")
	if pending(stay) != 1 {
		t.Errorf("TC-1022-20: after 800 other cancels, the live watcher holds %d signals, want 1", pending(stay))
	}
}

// TC-1022-21: WatchedSessions signals the account's watchers only after a
// store call that changed at least one session, never another account's,
// and never on an error, which it returns unchanged.
func TestTC1022_21_WatchedSessions(t *testing.T) {
	f := newAuthFixture(t)
	hub := NewMeEvents()
	w, err := NewWatchedSessions(f.sessions, f.accounts, hub)
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()

	calls := map[string]func(ctx context.Context, sub string) (int64, error){
		"SetRolesBySub": func(ctx context.Context, sub string) (int64, error) {
			return w.SetRolesBySub(ctx, sub, []string{"viewer"})
		},
		"EndBySub":       func(ctx context.Context, sub string) (int64, error) { return w.EndBySub(ctx, sub) },
		"EndBySubExcept": func(ctx context.Context, sub string) (int64, error) { return w.EndBySubExcept(ctx, sub, "keep") },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			sub, other := "s-"+name, "o-"+name
			// Two sessions of sub (n=2), and one of another account.
			consoleCookie(t, f, Principal{Sub: sub, Session: SessionRef{SID: "x1"}})
			consoleCookie(t, f, Principal{Sub: sub, Session: SessionRef{SID: "x2"}})
			consoleCookie(t, f, Principal{Sub: other})
			mine, stopMine := hub.Watch(sub)
			defer stopMine()
			theirs, stopTheirs := hub.Watch(other)
			defer stopTheirs()

			// An error: nothing signalled, the error returned unchanged.
			if _, err := call(canceled, sub); !errors.Is(err, context.Canceled) {
				t.Fatalf("TC-1022-21 %s on a cancelled context = %v, want context.Canceled", name, err)
			}
			if pending(mine) != 0 {
				t.Fatalf("TC-1022-21 %s: an error signalled the watcher", name)
			}

			// n=2: sub's watcher is signalled, the other account's is not.
			if n, err := call(f.ctx, sub); err != nil || n != 2 {
				t.Fatalf("TC-1022-21 %s = %d, %v; want 2", name, n, err)
			}
			if pending(mine) != 1 || pending(theirs) != 0 {
				t.Fatalf("TC-1022-21 %s: pending = %d, %d; want 1, 0", name, pending(mine), pending(theirs))
			}
			<-mine

			// n=0: nothing to change, so nothing signalled.
			if n, err := call(f.ctx, "absent-"+name); err != nil || n != 0 {
				t.Fatalf("TC-1022-21 %s on no session = %d, %v; want 0", name, n, err)
			}
			absent, stopAbsent := hub.Watch("absent-" + name)
			defer stopAbsent()
			if _, err := call(f.ctx, "absent-"+name); err != nil || pending(absent) != 0 {
				t.Fatalf("TC-1022-21 %s: n=0 signalled the watcher (err %v)", name, err)
			}
		})
	}

	if _, err := NewWatchedSessions(nil, f.accounts, hub); err == nil {
		t.Error("TC-1022-21: NewWatchedSessions accepted a nil store")
	}
	if _, err := NewWatchedSessions(f.sessions, nil, hub); err == nil {
		t.Error("TC-1022-21: NewWatchedSessions accepted a nil account store")
	}
	if _, err := NewWatchedSessions(f.sessions, f.accounts, nil); err == nil {
		t.Error("TC-1022-21: NewWatchedSessions accepted a nil hub")
	}
}

// WatchMe (Stage B): with the hub in Config it watches sub on that hub;
// without one it refuses with ErrMeEventsUnwired.
func TestWatchMe_HubOrRefusal(t *testing.T) {
	hub := NewMeEvents()
	svc, err := NewService(nil, Config{MeEvents: hub}, nopRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	ch, cancel, err := svc.WatchMe("sub-a")
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	hub.Changed("sub-a")
	select {
	case <-ch:
	default:
		t.Error("the hub's change did not reach WatchMe's channel")
	}
	bare, err := NewService(nil, Config{}, nopRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	if ch, cancel, err := bare.WatchMe("sub-a"); !errors.Is(err, ErrMeEventsUnwired) || ch != nil || cancel != nil {
		t.Errorf("unwired WatchMe: %v %v %v", ch, cancel != nil, err)
	}
}
