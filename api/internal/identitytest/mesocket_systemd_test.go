package identitytest

// TC-1022-25 (geekdojo/geekdojo-brain#1022; CI UI-6's leg "granting access
// sends a /ws/me event"): on the console stack, the real rasputin-api built
// from this tree against the pinned identity service under the runner's
// systemd, an administrator gives a role-less person the viewer role
// through the GIVE ACCESS request (the batch form of POST
// /api/accounts/jobs, accounts.Requests.RequestAll) as a real Job. The
// role-less person's open /ws/me socket receives {"type":"me.changed"},
// and their next read of /api/auth/me with the same cookie holds the viewer
// role's operations and role viewer: the session was rewritten, not ended (#1167). Every wait is
// on a fact, the Job's state and the frame, bounded only by the test's
// deadline. It skips without the stack's prerequisites, and fails under
// RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
)

const (
	meSocketAdmin    = "mesocket-admin"
	meSocketRoleless = "mesocket-roleless"
)

func TestIdentitySystemd_MeSocketOnGrant(t *testing.T) {
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{})
	if s == nil {
		return
	}
	adminID, adminPw := s.account(t, admin, meSocketAdmin, "admin")
	defer adminPw.Destroy()
	rolelessID, rolelessPw := s.account(t, admin, meSocketRoleless, "")
	defer rolelessPw.Destroy()
	t.Cleanup(func() {
		for _, id := range []string{adminID, rolelessID} {
			if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+id, nil, nil); err != nil {
				t.Errorf("delete the fixture %s: %v", id, err)
			}
		}
	})
	// The administrator's own grant must be drained before they sign in,
	// so it cannot touch the session the sign-in makes.
	s.awaitGrantDrained(ctx, admin, adminID)
	// Each signs in from its own source (F-1022-18): the door holds one
	// credential post per source until a drain pass has read its answer.
	adminC := s.consoleClient(s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.2"), meSocketAdmin, adminPw))
	rolelessCookie := s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.3"), meSocketRoleless, rolelessPw)
	rolelessC := s.consoleClient(rolelessCookie)

	// 1. R opens /ws/me and reads me: self only, no role.
	h := http.Header{}
	h.Set("Cookie", (&http.Cookie{Name: auth.SessionCookieName, Value: rolelessCookie}).String())
	h.Set("Origin", "https://"+consoleCID+".local")
	sock, _, err := websocket.Dial(ctx, "wss://"+consoleCID+".local/ws/me", &websocket.DialOptions{HTTPClient: s.client(nil), HTTPHeader: h})
	if err != nil {
		t.Fatalf("R's /ws/me dial: %v", err)
	}
	defer func() { _ = sock.CloseNow() }()
	me := rolelessC.me(t)
	if len(me.Operations) == 0 || !slices.Equal(me.Operations, roleOps()) || me.RoleNames == nil || len(me.RoleNames) != 0 {
		t.Fatalf("R's me before the grant: operations %v, roleNames %v; want the self operations and []", me.Operations, me.RoleNames)
	}
	// TC-1285-25 (the real gate's role-less and administrator half): R's
	// GET /api/nodes is refused for having no role, and A's DELETE of a node
	// that isn't there passes the route gate.
	if status, b := rolelessC.call(t, http.MethodGet, "api/nodes", ""); !refusedWith(b, "route_not_permitted", "An administrator needs to give you access.") ||
		status != http.StatusForbidden {
		t.Errorf("TC-1285-25: R's GET /api/nodes = %d %s, want 403 route_not_permitted with the no-role sentence", status, b)
	}
	if status, b := adminC.call(t, http.MethodDelete, "api/nodes/x", ""); refusedWith(b, "route_not_permitted", "") {
		t.Errorf("TC-1285-25: A's DELETE /api/nodes/x = %d %s, refused by the route gate", status, b)
	}

	// 2. A gives R viewer through the GIVE ACCESS request: not privileged,
	// so the answer is the submitted Job and no fresh sign-in.
	body := fmt.Sprintf(`{"changes":[{"kind":%q,"spec":{"accountId":%q,"roles":["viewer"]}}]}`, accounts.KindSetRoles, rolelessID)
	status, b := adminC.call(t, http.MethodPost, "api/accounts/jobs", body)
	var submitted struct {
		Jobs []string `json:"jobs"`
	}
	if status != http.StatusAccepted || json.Unmarshal(b, &submitted) != nil || len(submitted.Jobs) != 1 {
		t.Fatalf("GIVE ACCESS: %d %s, want 202 with one Job", status, b)
	}
	job := submitted.Jobs[0]

	// 3. The Job's succeeded state.
	err = proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		status, b := adminC.call(t, http.MethodGet, "api/jobs/"+job, "")
		var j struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		if status != http.StatusOK || json.Unmarshal(b, &j) != nil {
			return false, fmt.Sprintf("GET /api/jobs/%s = %d", job, status), nil
		}
		switch j.Status {
		case "succeeded":
			return true, "", nil
		case "failed", "cancelled":
			return false, "", &proctest.Final{Err: fmt.Errorf("the GIVE ACCESS Job %s: %s %q", job, j.Status, j.Error)}
		}
		return false, "the Job is " + j.Status, nil
	}, func(last string) { s.cfg.Logger.Info("me socket: waiting for the GIVE ACCESS Job", "last", last) })
	if err != nil {
		t.Fatal(errNamed("the GIVE ACCESS Job succeeded", err))
	}

	// Then: R's socket holds the frame, and R's me is current.
	_, frame, err := sock.Read(ctx)
	if err != nil {
		t.Fatal(errNamed("R's /ws/me received a frame after the grant", err))
	}
	t.Logf("R's /ws/me frame: %s", frame)
	if string(frame) != `{"type":"me.changed"}` {
		t.Errorf("R's frame %s, want {\"type\":\"me.changed\"}", frame)
	}
	// TC-1285-26: the grant changes operations on the same session.
	me = rolelessC.me(t)
	if !slices.Equal(me.Operations, roleOps("viewer")) || !slices.Equal(me.RoleNames, []authz.RoleName{{ID: "viewer", Name: "Viewer"}}) {
		t.Errorf("R's me after the grant: operations %v, roleNames %v; want the viewer's and Viewer on the same session", me.Operations, me.RoleNames)
	}
}

// consoleClient is a client of the stack's console holding cookie.
type consoleClient struct {
	c    *http.Client
	base string
}

func (s *consoleStack) consoleClient(cookie string) consoleClient {
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse("https://" + consoleCID + ".local/")
	jar.SetCookies(u, []*http.Cookie{{Name: auth.SessionCookieName, Value: cookie, Path: "/", Secure: true}})
	return consoleClient{c: s.client(jar), base: u.String()}
}

// call sends method to path with body and returns the status and body.
func (c consoleClient) call(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	status, b, err := c.try(method, path, body)
	if err != nil {
		t.Fatalf("%s /%s: %v", method, path, err)
	}
	return status, b
}

// try is call returning the request's error, for a wait on an api that may
// not be listening yet.
func (c consoleClient) try(method, path, body string) (int, []byte, error) {
	req, err := http.NewRequest(method, c.base+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", strings.TrimSuffix(c.base, "/"))
	resp, err := c.c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

// meView is the part of /api/auth/me this test reads.
type meView struct {
	Operations []authz.OperationRef `json:"operations"`
	RoleNames  []authz.RoleName     `json:"roleNames"`
}

// me reads /api/auth/me, failing unless it answers 200; the body is logged.
func (c consoleClient) me(t *testing.T) meView {
	t.Helper()
	status, b := c.call(t, http.MethodGet, "api/auth/me", "")
	var m meView
	if status != http.StatusOK || json.Unmarshal(b, &m) != nil {
		t.Fatalf("/api/auth/me = %d %s, want 200", status, b)
	}
	t.Logf("/api/auth/me: %s", b)
	return m
}
