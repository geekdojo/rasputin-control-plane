package auth

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// TC-319-08: CountBySub counts the account's live console sessions only: A
// holds two live rows and one past its lifetime and not yet tidied, B one.
func TestConsoleSessions_TC319_08_CountBySub(t *testing.T) {
	f := newAuthFixture(t)
	consoleCookie(t, f, Principal{Sub: "a", Session: SessionRef{SID: "old"}})
	f.clock.Add(sessionLifetime + time.Minute)
	consoleCookie(t, f, Principal{Sub: "a", Session: SessionRef{SID: "s1"}})
	consoleCookie(t, f, Principal{Sub: "a", Session: SessionRef{SID: "s2"}})
	consoleCookie(t, f, Principal{Sub: "b", Session: SessionRef{SID: "s3"}})
	var rows int
	if err := f.store.db.QueryRow(`SELECT COUNT(*) FROM console_sessions WHERE sub = 'a'`).Scan(&rows); err != nil || rows != 3 {
		t.Fatalf("A's stored rows = %d, %v; want 3, the expired one untidied", rows, err)
	}
	for sub, want := range map[string]int{"a": 2, "b": 1, "nobody": 0} {
		if n, err := f.sessions.CountBySub(f.ctx, sub); err != nil || n != want {
			t.Errorf("CountBySub(%s) = %d, %v; want %d", sub, n, err, want)
		}
	}
}

// TC-319-20: MeSink signals A's watchers for A's user events (but a failed
// sign-in) and admin events at users/A or under it; nothing for users/B
// reaches A, nothing for clients/x reaches anyone, and B hears only
// users/B. It does no I/O: it has no collaborator besides the hub.
func TestMeSink_TC319_20(t *testing.T) {
	hub := NewMeEvents()
	s, err := NewMeSink(hub)
	if err != nil {
		t.Fatal(err)
	}
	a, cancelA := hub.Watch("A")
	defer cancelA()
	b, cancelB := hub.Watch("B")
	defer cancelB()
	ctx := context.Background()
	drain := func(ch <-chan struct{}) int {
		n := 0
		for {
			select {
			case <-ch:
				n++
			default:
				return n
			}
		}
	}
	for _, c := range []struct {
		name  string
		send  func()
		wantA int
		wantB int
	}{
		{"LOGIN", func() { s.UserEvent(ctx, events.UserEvent{Type: "LOGIN", UserID: "A"}) }, 1, 0},
		{"UPDATE_CREDENTIAL", func() { s.UserEvent(ctx, events.UserEvent{Type: "UPDATE_CREDENTIAL", UserID: "A"}) }, 1, 0},
		{"LOGIN_ERROR", func() { s.UserEvent(ctx, events.UserEvent{Type: "LOGIN_ERROR", UserID: "A"}) }, 0, 0},
		{"no user", func() { s.UserEvent(ctx, events.UserEvent{Type: "LOGIN"}) }, 0, 0},
		{"users/A", func() { s.AdminEvent(ctx, events.AdminEvent{ResourcePath: "users/A"}) }, 1, 0},
		{"users/A/credentials/x", func() { s.AdminEvent(ctx, events.AdminEvent{ResourcePath: "users/A/credentials/x"}) }, 1, 0},
		{"users/B", func() { s.AdminEvent(ctx, events.AdminEvent{ResourcePath: "users/B"}) }, 0, 1},
		{"clients/x", func() { s.AdminEvent(ctx, events.AdminEvent{ResourcePath: "clients/x"}) }, 0, 0},
		{"users/", func() { s.AdminEvent(ctx, events.AdminEvent{ResourcePath: "users/"}) }, 0, 0},
	} {
		c.send()
		if gotA, gotB := drain(a), drain(b); gotA != c.wantA || gotB != c.wantB {
			t.Errorf("%s: A got %d, B got %d; want %d and %d", c.name, gotA, gotB, c.wantA, c.wantB)
		}
	}
	if _, err := NewMeSink(nil); err == nil {
		t.Error("NewMeSink accepted a nil hub")
	}
}

// countingAccess answers level, or err, and counts its reads.
type countingAccess struct {
	level string
	err   error
	calls atomic.Int32
	// roles are the account's console roles, which an account session's
	// me shows for display (geekdojo/geekdojo-brain#319, TC-319-47);
	// roleCalls counts their reads.
	roles     []string
	roleCalls atomic.Int32
}

func (a *countingAccess) Access(context.Context, string) (string, error) {
	a.calls.Add(1)
	return a.level, a.err
}

func (a *countingAccess) ConsoleRoles(context.Context, string) ([]string, error) {
	a.roleCalls.Add(1)
	return a.roles, a.err
}

// switchReady is the identity readiness fact a test turns on and off.
type switchReady struct{ down atomic.Bool }

func (r *switchReady) Ready(context.Context) error {
	if r.down.Load() {
		return errors.New("not ready")
	}
	return nil
}

// TC-319-19: /api/auth/me and /api/auth/status's user carry appAccess as
// read: none, user, admin. A failed read leaves it out, me still answers
// 200, and one WARN names the event, the sub and the error's kind. While
// the identity is not ready the reader is never called and the field is
// absent. No pending key appears. Without SetAccess there is no field.
func TestMe_TC319_19_AppAccess(t *testing.T) {
	r := newSigninRig(t)
	cookie := consoleCookie(t, r.f, Principal{Sub: "sub-a", Name: "a"})
	if _, ok := meBody(t, r.h, cookie)["appAccess"]; ok {
		t.Error("appAccess without SetAccess")
	}
	reader, ready := &countingAccess{}, &switchReady{}
	log, rec := logkittest.New()
	if err := r.f.svc.SetAccess(reader, reader, ready, log); err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{AppAccessNone, AppAccessUser, AppAccessAdmin} {
		reader.level = level
		me := meBody(t, r.h, cookie)
		user, _ := status(t, r.h, cookie)["user"].(map[string]any)
		if me["appAccess"] != level || user["appAccess"] != level {
			t.Errorf("%s: me %v, status user %v", level, me["appAccess"], user["appAccess"])
		}
		if _, ok := me["pending"]; ok {
			t.Error("me carries pending")
		}
	}
	reader.err = &idclient.Error{Op: "admin", Path: "/users/sub-a", Kind: idclient.ErrUnreachable}
	me := meBody(t, r.h, cookie)
	if _, ok := me["appAccess"]; ok || me["sub"] != "sub-a" {
		t.Errorf("a failed read: %v", me)
	}
	recs := rec.Matching(slog.LevelWarn, "")
	n := 0
	for _, w := range recs {
		if v, _ := logkittest.Attr(w, "event"); v == "me.access_unread" {
			n++
			if s, _ := logkittest.Attr(w, "sub"); s != "sub-a" {
				t.Errorf("the WARN's sub %q", s)
			}
			if k, _ := logkittest.Attr(w, "kind"); k != "unreachable" {
				t.Errorf("the WARN's kind %q", k)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d access_unread records, want 1", n)
	}
	reader.err = nil
	ready.down.Store(true)
	before := reader.calls.Load()
	me = meBody(t, r.h, cookie)
	user, _ := status(t, r.h, cookie)["user"].(map[string]any)
	if _, ok := me["appAccess"]; ok {
		t.Error("appAccess while the identity is not ready")
	}
	if _, ok := user["appAccess"]; ok {
		t.Error("status user appAccess while the identity is not ready")
	}
	if reader.calls.Load() != before {
		t.Error("the reader was called while the identity is not ready")
	}
	if err := r.f.svc.SetAccess(nil, reader, ready, log); err == nil {
		t.Error("SetAccess accepted a nil reader")
	}
}
