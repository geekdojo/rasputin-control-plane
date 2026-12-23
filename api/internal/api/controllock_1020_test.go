package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The control lock re-keyed to the route classes (geekdojo/geekdojo-brain#1020;
// identity-authz §5.2).

// applyingGate is a gate error locking while Rasputin applies its rules.
type applyingGate struct{}

func (applyingGate) Error() string         { return "applying" }
func (applyingGate) ControlApplying() bool { return true }

var wildcard = regexp.MustCompile(`\{[^}]*\}`)

// probeRequest is a request matching pattern: a method-less pattern is
// probed with POST, and each wildcard is "x".
func probeRequest(pattern string) *http.Request {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		method, path = http.MethodPost, pattern+"x"
	}
	return httptest.NewRequest(method, wildcard.ReplaceAllString(path, "x"), nil)
}

// lockedLabel is whether a rule's label is one the lock refuses: anything
// but an operation carrying the read or self flag, or a repair session's
// (geekdojo/geekdojo-brain#1285).
func lockedLabel(label string) bool {
	if strings.HasPrefix(label, "repair:") {
		return false
	}
	name, ok := strings.CutPrefix(label, "op:")
	if !ok {
		return true
	}
	read, self := authz.OperationFlags(authz.OperationNamed(name))
	return !read && !self
}

// TC-1020-20: under a locked gate, every route in routes() whose rule isn't
// a read, a self operation or repair answers 423 signin_rules_differ with one INFO
// auth.control_locked record naming its method and route; the others pass
// the lock. The named routes are checked by name too. In the applying
// state the body is signin_rules_applying.
func TestControlLock_TC1020_20_RouteTable(t *testing.T) {
	f := routeFixture(t)
	mux := f.srv.routes()
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	log, rec := logkittest.New()
	f.srv.auth.SetControlGate(func(context.Context) error { return errors.New("differs") }, log)
	t.Cleanup(func() { f.srv.auth.SetControlGate(nil, nil) })
	send := func(pattern string) *httptest.ResponseRecorder {
		r := probeRequest(pattern)
		r.AddCookie(admin)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	locked := map[string]bool{}
	nLocked := 0
	for _, p := range mux.Patterns() {
		rule, ok := mux.Rule(p)
		if !ok {
			continue
		}
		w := send(p)
		got := w.Code == http.StatusLocked && strings.Contains(w.Body.String(), `"code":"signin_rules_differ"`)
		locked[p] = got
		want := lockedLabel(rule.label())
		if got != want {
			t.Errorf("%s (%s): %d %s, want locked %v", p, rule.label(), w.Code, w.Body.String(), want)
		}
		if want {
			nLocked++
		}
	}
	recs := rec.Matching(slog.LevelInfo, "A control request was refused: the sign-in rules differ from Rasputin's.")
	if len(recs) != nLocked {
		t.Errorf("%d auth.control_locked records for %d locked routes", len(recs), nLocked)
	}
	for _, r := range recs {
		m, _ := logkittest.Attr(r, "method")
		route, _ := logkittest.Attr(r, "route")
		ev, _ := logkittest.Attr(r, "event")
		if m == "" || route == "" || ev != "auth.control_locked" {
			t.Errorf("a record lacks its method, route or event: %v", r)
		}
	}
	for _, p := range []string{"GET /api/accounts", "GET /ws/accounts", "GET /api/accounts/waiting", "GET /api/mesh/keys",
		"GET /ws/bmc/{nodeId}/sol", "POST /api/accounts/jobs", "POST /api/jobs"} {
		if !locked[p] {
			t.Errorf("%s does not lock", p)
		}
	}
	for _, p := range []string{"GET /ws/jobs", "GET /api/nodes", "POST /api/me/sign-in-methods", "/observability/",
		"GET /api/repair/state", "POST /api/repair/reset"} {
		if _, there := locked[p]; !there || locked[p] {
			t.Errorf("%s locks, or is not registered", p)
		}
	}
	f.srv.auth.SetControlGate(func(context.Context) error { return fmt.Errorf("start: %w", applyingGate{}) }, log)
	if w := send("GET /api/accounts"); w.Code != http.StatusLocked || !strings.Contains(w.Body.String(), `"code":"signin_rules_applying"`) {
		t.Errorf("applying: %d %s", w.Code, w.Body.String())
	}
}

// TC-1020-21: a rule whose kind or operation is neither a read, a self
// operation nor repair locks, an unknown one included (ERR-CLOSED); a read
// and a self operation do not (geekdojo/geekdojo-brain#1285).
func TestControlLock_TC1020_21_UnknownClassLocks(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	m := synthMux(t, f, map[string]*routeRule{
		"GET /a": rulePtr(routeRule{kind: ruleKind(99)}),
		"GET /b": rulePtr(routeRule{kind: ruleNeed, ops: []authz.Operation{999}}),
		"GET /c": rulePtr(routeRule{}),
		"GET /v": rulePtr(needs("nodes.read")),
		"GET /s": rulePtr(needs("me.read")),
	})
	f.srv.auth.SetControlGate(func(context.Context) error { return errors.New("differs") }, nil)
	for p, want := range map[string]int{"/a": http.StatusLocked, "/b": http.StatusLocked, "/c": http.StatusLocked,
		"/v": http.StatusNotFound, "/s": http.StatusNotFound} {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.AddCookie(admin)
		w := httptest.NewRecorder()
		m.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("GET %s: %d, want %d", p, w.Code, want)
		}
	}
}

// TC-1020-24's handler half (the functional leg drives it from real
// Keycloak events): /ws/accounts sends one fixed frame per notifier signal,
// carrying no other field; unwired it answers 503 before any upgrade.
func TestAccountsWS_TC1020_24_Frames(t *testing.T) {
	f := newAPIFixture(t)
	cookie := f.authenticate(t)
	ts := httptest.NewServer(f.handler)
	t.Cleanup(ts.Close)
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/accounts"
	dial := func() (*websocket.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": {cookie.String()}}})
	}
	if _, resp, err := dial(); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unwired: %v %v", resp, err)
	}
	n := accounts.NewNotifier()
	f.srv.SetAccountsNotifier(n)
	c, _, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	read := func(what string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, b, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("no frame after %s: %v", what, err)
		}
		return string(b)
	}
	// The subscription is made before the upgrade answers, so a signal now
	// reaches this socket.
	n.UserEvent(t.Context(), events.UserEvent{Type: "REGISTER"})
	if got := read("a sign-up"); got != `{"type":"accounts.changed"}` {
		t.Errorf("frame %s", got)
	}
	n.AdminEvent(t.Context(), events.AdminEvent{ResourcePath: "attack-detection/brute-force/users/u1"})
	if got := read("an unlock"); got != `{"type":"accounts.changed"}` {
		t.Errorf("frame %s", got)
	}
}
