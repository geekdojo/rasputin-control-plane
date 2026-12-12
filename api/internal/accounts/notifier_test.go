package accounts

import (
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// pending reports whether ch holds a signal, taking it.
func pending(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// TC-1020-23: the in-process notifier (the parent ruling of 2026-12-12,
// option A). It signals every subscriber for an admin event on an account
// or its attack-detection record and for the user events but LOGIN_ERROR,
// coalesces a burst into one pending signal per subscriber, and lets a
// subscriber go. It has no publisher collaborator: NewNotifier takes none.
func TestNotifier_TC1020_23(t *testing.T) {
	var _ events.UserSink = NewNotifier()
	var _ events.AdminSink = NewNotifier()
	n := NewNotifier()
	a, releaseA := n.Subscribe()
	b, releaseB := n.Subscribe()
	defer releaseB()
	both := func(what string, want bool) {
		t.Helper()
		if ga, gb := pending(a), pending(b); ga != want || gb != want {
			t.Errorf("%s: signalled %v %v, want %v", what, ga, gb, want)
		}
	}
	for _, p := range []string{"users/u1", "users/u1/role-mappings/clients/c1", "attack-detection/brute-force/users/u1"} {
		n.AdminEvent(t.Context(), events.AdminEvent{ResourcePath: p})
		both("admin "+p, true)
	}
	for _, typ := range []string{"REGISTER", "LOGIN", "USER_DISABLED_BY_TEMPORARY_LOCKOUT", "USER_DISABLED_BY_PERMANENT_LOCKOUT"} {
		n.UserEvent(t.Context(), events.UserEvent{Type: typ, UserID: "u1"})
		both("user "+typ, true)
	}
	n.UserEvent(t.Context(), events.UserEvent{Type: "LOGIN_ERROR", UserID: "u1"})
	both("LOGIN_ERROR", false)
	n.AdminEvent(t.Context(), events.AdminEvent{ResourcePath: "clients/c1"})
	both("admin clients/c1", false)
	// Ten events with no reads between them leave one pending signal; an
	// eleventh doesn't block.
	for range 11 {
		n.UserEvent(t.Context(), events.UserEvent{Type: "LOGIN"})
	}
	both("first read after a burst", true)
	both("second read after a burst", false)
	releaseA()
	releaseA() // a second release is harmless
	if n.subscribers() != 1 {
		t.Errorf("%d subscribers held after one released, want 1", n.subscribers())
	}
	n.UserEvent(t.Context(), events.UserEvent{Type: "LOGIN"})
	if pending(a) {
		t.Error("a released subscriber was signalled")
	}
	if !pending(b) {
		t.Error("the remaining subscriber was not signalled")
	}
}
