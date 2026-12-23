package identitytest

// TC-319-48 (geekdojo/geekdojo-brain#319, AC3 end to end): on the console
// stack, the real rasputin-api built from this tree against the pinned
// identity service under the runner's systemd, a role-less fixture account
// signs in as rasputin-account through the real app door,
// signin.<cid>.internal, and lands on /account with an account session.
// /ws/me, /api/auth/status and /api/me* answer with that session; with no
// cookie, or with the same person's console cookie, they answer 401. An
// administrator deleting the identity session through the Admin API ends
// the account session: the identity service's back-channel logout for
// rasputin-account reaches the api, and the next read answers 401. Every
// wait is on a fact, bounded only by the test's deadline. It skips without
// the stack's prerequisites, and fails under
// RASPUTIN_IDENTITY_SYSTEMD_FUNCTIONAL=required.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"slices"
	"testing"

	"github.com/coder/websocket"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest/signin"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
)

const accountFixtureName = "account-door-fixture"

func TestIdentitySystemd_AccountSignIn_TC319_48(t *testing.T) {
	s, ctx, admin := startConsoleStack(t, consoleStackOpts{})
	if s == nil {
		return
	}
	table, err := doors.New(consoleCID)
	if err != nil {
		t.Fatal(err)
	}
	appOrigin := "https://" + table.App.Host
	id, pw := s.account(t, admin, accountFixtureName, "")
	defer pw.Destroy()
	t.Cleanup(func() {
		if _, err := admin.Admin(context.Background(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/users/"+id, nil, nil); err != nil {
			t.Errorf("delete the fixture: %v", err)
		}
	})

	// The sign-in as rasputin-account through the app door.
	c := s.clientFrom(netip.MustParseAddr("127.0.0.6"), nil)
	jar, pages, err := signin.ConsoleSignIn(ctx, signin.Console{Origin: appOrigin, Transport: c.Transport, Logger: s.cfg.Logger,
		Landing: auth.AccountPath}, accountFixtureName, pw)
	if err != nil {
		t.Fatalf("the account sign-in (pages %v): %v", pages, err)
	}
	u, _ := url.Parse(appOrigin + "/")
	var cookie string
	for _, ck := range jar.Cookies(u) {
		if ck.Name == auth.AccountCookieName {
			cookie = ck.Value
		}
	}
	if cookie == "" {
		t.Fatal("the account sign-in left no account session")
	}
	account := s.appClient(appOrigin, &http.Cookie{Name: auth.AccountCookieName, Value: cookie})

	// It answers with the account session.
	status, b := account.call(t, http.MethodGet, "api/auth/status", "")
	var st struct {
		User *struct {
			Sub string `json:"sub"`
		} `json:"user"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &st) != nil || st.User == nil || st.User.Sub != id {
		t.Errorf("/api/auth/status = %d %s, want the fixture signed in", status, b)
	}
	// TC-1285-26: an account session holds the self operations alone.
	status, b = account.call(t, http.MethodGet, "api/auth/me", "")
	var me struct {
		Session    string               `json:"session"`
		Operations []authz.OperationRef `json:"operations"`
	}
	if status != http.StatusOK || json.Unmarshal(b, &me) != nil || me.Session != "account" || len(me.Operations) == 0 ||
		!slices.Equal(me.Operations, roleOps()) {
		t.Errorf("/api/auth/me = %d %s, want an account session holding self only", status, b)
	}
	for _, p := range []string{"api/me", "api/me/credentials"} {
		if status, b := account.call(t, http.MethodGet, p, ""); status != http.StatusOK {
			t.Errorf("/%s = %d %s, want 200", p, status, b)
		}
	}
	h := http.Header{}
	h.Set("Cookie", (&http.Cookie{Name: auth.AccountCookieName, Value: cookie}).String())
	h.Set("Origin", appOrigin)
	sock, _, err := websocket.Dial(ctx, "wss://"+table.App.Host+"/ws/me", &websocket.DialOptions{HTTPClient: s.client(nil), HTTPHeader: h})
	if err != nil {
		t.Errorf("/ws/me with the account session: %v", err)
	} else {
		_ = sock.CloseNow()
	}

	// Without the account session: no cookie, or the same person's console
	// cookie under either name, is 401.
	consoleCookie := s.signInGoAs(ctx, netip.MustParseAddr("127.0.0.7"), accountFixtureName, pw)
	for name, cl := range map[string]consoleClient{
		"no cookie":                 s.appClient(appOrigin, nil),
		"the console cookie":        s.appClient(appOrigin, &http.Cookie{Name: auth.SessionCookieName, Value: consoleCookie}),
		"the console cookie, named": s.appClient(appOrigin, &http.Cookie{Name: auth.AccountCookieName, Value: consoleCookie}),
	} {
		for _, p := range []string{"api/auth/me", "api/me", "api/me/credentials"} {
			if status, _ := cl.call(t, http.MethodGet, p, ""); status != http.StatusUnauthorized {
				t.Errorf("%s: /%s = %d, want 401", name, p, status)
			}
		}
	}

	// An administrator deletes the identity sessions: the back-channel
	// logout for rasputin-account ends the account session.
	var sessions []struct {
		ID string `json:"id"`
	}
	if _, err := admin.Admin(ctx, http.MethodGet, "/admin/realms/"+baselineRealm+"/users/"+id+"/sessions", nil, &sessions); err != nil ||
		len(sessions) == 0 {
		t.Fatalf("the fixture's identity sessions: %v %v", sessions, err)
	}
	for _, ss := range sessions {
		if _, err := admin.Admin(ctx, http.MethodDelete, "/admin/realms/"+baselineRealm+"/sessions/"+url.PathEscape(ss.ID), nil, nil); err != nil {
			t.Fatalf("delete an identity session: %v", err)
		}
	}
	err = proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		if err := s.apiAlive(); err != nil {
			return false, "", &proctest.Final{Err: err}
		}
		status, _ := account.call(t, http.MethodGet, "api/auth/me", "")
		return status == http.StatusUnauthorized, fmt.Sprintf("/api/auth/me = %d", status), nil
	}, func(last string) {
		s.cfg.Logger.Info("account door: waiting for the back-channel logout", "last", last)
	})
	if err != nil {
		t.Fatal(errNamed("the account session ended after the admin session delete", err))
	}
}

// appClient is a client of the app door's account mux at origin, holding
// cookie when it is set.
func (s *consoleStack) appClient(origin string, cookie *http.Cookie) consoleClient {
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(origin + "/")
	if cookie != nil {
		cookie.Path, cookie.Secure = "/", true
		jar.SetCookies(u, []*http.Cookie{cookie})
	}
	return consoleClient{c: s.client(jar), base: u.String()}
}
