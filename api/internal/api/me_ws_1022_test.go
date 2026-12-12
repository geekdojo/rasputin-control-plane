package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
)

// GET /ws/me (geekdojo/geekdojo-brain#1022): one fixed frame each time the
// caller's own access changes, through the shared socket loop.

// meDialer dials path on the fixture's real routes with cookie.
func meDialer(t *testing.T, f *apiFixture) func(path string, cookie *http.Cookie) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ts := httptest.NewServer(f.handler)
	t.Cleanup(ts.Close)
	return func(path string, cookie *http.Cookie) (*websocket.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		h := http.Header{}
		if cookie != nil {
			h.Set("Cookie", cookie.String())
		}
		url := "ws" + strings.TrimPrefix(ts.URL, "http") + path
		c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h})
		if c != nil {
			t.Cleanup(func() { _ = c.CloseNow() })
		}
		return c, resp, err
	}
}

// readFrame reads c's next frame, failing the test if none comes in 5 s.
func readFrame(t *testing.T, c *websocket.Conn, what string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("no frame after %s: %v", what, err)
	}
	return string(b)
}

// probeMeWSIDOR is /ws/me's idorProbes entry, the first half of TC-1022-23:
// a socket hears its own account's changes and never another's. A and B
// each hold a socket. B's change reaches B and nothing reaches A; then A's
// own change reaches A as the one frame {"type":"me.changed"}.
func probeMeWSIDOR(t *testing.T) {
	f := newAPIFixture(t)
	dial := meDialer(t, f)
	alice := f.authenticateAs(t, "sub-alice-71c3", "alice", "viewer")
	bob := f.authenticateAs(t, "sub-bob-2e90", "bob", "viewer")
	a, _, err := dial("/ws/me", alice)
	if err != nil {
		t.Fatalf("A's dial: %v", err)
	}
	b, _, err := dial("/ws/me", bob)
	if err != nil {
		t.Fatalf("B's dial: %v", err)
	}
	// Each socket watches before its upgrade answers, so both are watching.
	f.meEvents.Changed("sub-bob-2e90")
	if got := readFrame(t, b, "B's change"); got != `{"type":"me.changed"}` {
		t.Errorf("B's frame %s", got)
	}
	// B's change has been delivered; a frame it leaked to A would already
	// be on A's socket. A bounded read must find none.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	_, leaked, err := a.Read(ctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("A's socket after B's change: frame %q, err %v; want nothing", leaked, err)
	}
	// That read's deadline closed A's first socket; A's own change reaches
	// a fresh one.
	a2, _, err := dial("/ws/me", alice)
	if err != nil {
		t.Fatalf("A's second dial: %v", err)
	}
	f.meEvents.Changed("sub-alice-71c3")
	if got := readFrame(t, a2, "A's change"); got != `{"type":"me.changed"}` {
		t.Errorf("A's frame %s", got)
	}
}

// TC-1022-23: GET /ws/me on the real routes. A's change reaches A's socket
// as {"type":"me.changed"} and B's never does (probeMeWSIDOR). A dial with
// no session answers 401, and one with a live repair session 403
// repair_only, both before the upgrade. With no hub wired it answers 503
// with a sentence and one ERROR event=me_ws.unwired record. The route's
// class is self (wantClass) and its IDOR probe is probeMeWSIDOR
// (idorProbes), which TestRouteClasses runs.
func TestMeWS_TC1022_23_Route(t *testing.T) {
	t.Run("own change only", probeMeWSIDOR)

	t.Run("no session", func(t *testing.T) {
		f := newAPIFixture(t)
		_, resp, err := meDialer(t, f)("/ws/me", nil)
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("no session: %v %v, want 401 before the upgrade", resp, err)
		}
	})

	t.Run("repair session", func(t *testing.T) {
		r := newRepairRig(t, &repairIdentity{st: identitystate.Failed}, false)
		w := r.do(req{method: http.MethodGet, path: "/ws/me", cookies: []*http.Cookie{r.open(t, repairHost)},
			header: http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}})
		wantCoded(t, "a repair session's dial", w, http.StatusForbidden, codeRepairOnly)
	})

	t.Run("unwired", func(t *testing.T) {
		f := newAPIFixtureNoMeEvents(t)
		cookie := f.authenticate(t)
		_, resp, err := meDialer(t, f)("/ws/me", cookie)
		if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("unwired: %v %v, want 503 before the upgrade", resp, err)
		}
		recs := f.logs.withAttr("event", "me_ws.unwired")
		if len(recs) != 1 || recs[0].Level != slog.LevelError {
			t.Fatalf("unwired: %d me_ws.unwired records, want one ERROR", len(recs))
		}
		// The body, read off the router directly (the dialer drops it).
		hr := httptest.NewRequest(http.MethodGet, "/ws/me", nil)
		hr.AddCookie(cookie)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, hr)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"error":"`+msgMeWSUnwired+`"`) {
			t.Errorf("unwired body: %d %s", w.Code, w.Body.String())
		}
	})
}

// TC-1022-24: under a refusing control gate, through the real route table
// server.go builds and #1020's gate, a valid console session's dial of
// /ws/me upgrades and its dial of the serial console is refused with the
// lock's 423 signin_rules_differ.
func TestMeWS_TC1022_24_PassesControlLock(t *testing.T) {
	f := routeFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	f.srv.auth.SetControlGate(func(context.Context) error { return errors.New("differs") }, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { f.srv.auth.SetControlGate(nil, nil) })
	dial := meDialer(t, f)
	c, resp, err := dial("/ws/me", admin)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("/ws/me under the lock: %v %v, want an upgrade", resp, err)
	}
	f.meEvents.Changed("sub-alice")
	if got := readFrame(t, c, "a change under the lock"); got != `{"type":"me.changed"}` {
		t.Errorf("frame under the lock %s", got)
	}
	_, resp, err = dial("/ws/bmc/node-1/sol", admin)
	if err == nil || resp == nil || resp.StatusCode != http.StatusLocked {
		t.Fatalf("the serial console under the lock: %v %v, want 423", resp, err)
	}
	// The lock's body, off the same routes.
	hr := httptest.NewRequest(http.MethodGet, "/ws/bmc/node-1/sol", nil)
	hr.AddCookie(admin)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, hr)
	if w.Code != http.StatusLocked || !strings.Contains(w.Body.String(), `"code":"signin_rules_differ"`) {
		t.Errorf("the serial console's refusal: %d %s", w.Code, w.Body.String())
	}
}
