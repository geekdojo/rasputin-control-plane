package identitytest

// TC-319-25 (geekdojo/geekdojo-brain#319; UI-6's banner leg): on the
// console stack, the real rasputin-api built from this tree against the
// pinned identity service, a role-less account with no app access holds
// /ws/me open; an administrator gives it app access at user through GIVE
// ACCESS (POST /api/accounts/jobs, accounts.grant_access). The socket
// receives {"type":"me.changed"} and the next /api/auth/me on the same
// cookie carries appAccess "user", where before the grant it carried
// "none". Every wait is on a fact, bounded only by the test's deadline.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"testing"

	"github.com/coder/websocket"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
)

const (
	profileAccessAdmin    = "profile-access-admin"
	profileAccessRoleless = "profile-access-roleless"
)

func TestIdentitySystemd_ProfileAppAccessOnGrant(t *testing.T) {
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{})
	if s == nil {
		return
	}
	adminID, adminPw := s.account(t, admin, profileAccessAdmin, "admin")
	defer adminPw.Destroy()
	rolelessID, rolelessPw := s.account(t, admin, profileAccessRoleless, "")
	defer rolelessPw.Destroy()
	t.Cleanup(func() {
		for _, id := range []string{adminID, rolelessID} {
			if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+id, nil, nil); err != nil {
				t.Errorf("delete the fixture %s: %v", id, err)
			}
		}
	})
	s.awaitGrantDrained(ctx, admin, adminID)
	adminC := s.consoleClient(s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.4"), profileAccessAdmin, adminPw))
	rolelessCookie := s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.5"), profileAccessRoleless, rolelessPw)
	rolelessC := s.consoleClient(rolelessCookie)

	h := http.Header{}
	h.Set("Cookie", (&http.Cookie{Name: auth.SessionCookieName, Value: rolelessCookie}).String())
	h.Set("Origin", "https://"+consoleCID+".local")
	sock, _, err := websocket.Dial(ctx, "wss://"+consoleCID+".local/ws/me", &websocket.DialOptions{HTTPClient: s.client(nil), HTTPHeader: h})
	if err != nil {
		t.Fatalf("the role-less account's /ws/me dial: %v", err)
	}
	defer func() { _ = sock.CloseNow() }()
	if got := appAccessOf(t, rolelessC); got != "none" {
		t.Fatalf("appAccess before the grant %q, want none", got)
	}

	body := fmt.Sprintf(`{"changes":[{"kind":%q,"spec":{"accountId":%q,"level":"user"}}]}`, accounts.KindGrantAccess, rolelessID)
	status, b := adminC.call(t, http.MethodPost, "api/accounts/jobs", body)
	var submitted struct {
		Jobs []string `json:"jobs"`
	}
	if status != http.StatusAccepted || json.Unmarshal(b, &submitted) != nil || len(submitted.Jobs) != 1 {
		t.Fatalf("GIVE ACCESS user: %d %s, want 202 with one Job", status, b)
	}
	job := submitted.Jobs[0]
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
	}, func(last string) { s.cfg.Logger.Info("profile access: waiting for the GIVE ACCESS Job", "last", last) })
	if err != nil {
		t.Fatal(errNamed("the GIVE ACCESS Job succeeded", err))
	}

	_, frame, err := sock.Read(ctx)
	if err != nil {
		t.Fatal(errNamed("the role-less account's /ws/me received a frame after the grant", err))
	}
	if string(frame) != `{"type":"me.changed"}` {
		t.Errorf("the frame %s, want {\"type\":\"me.changed\"}", frame)
	}
	if got := appAccessOf(t, rolelessC); got != "user" {
		t.Errorf("appAccess after the grant %q, want user on the same session", got)
	}
}

// appAccessOf is /api/auth/me's appAccess on c, failing unless me answers
// 200 with the field present.
func appAccessOf(t *testing.T, c consoleClient) string {
	t.Helper()
	status, b := c.call(t, http.MethodGet, "api/auth/me", "")
	var m struct {
		AppAccess *string `json:"appAccess"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &m) != nil || m.AppAccess == nil {
		t.Fatalf("/api/auth/me = %d %s, want 200 with appAccess", status, b)
	}
	return *m.AppAccess
}
