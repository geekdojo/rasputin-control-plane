package auth

import (
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// F-994-33 (bench F-321-58): a sign-in that adds a sign-in method can
// complete a designation, whose grant ends the account's identity sessions
// before the console exchanges the return's code (C23). The token endpoint
// then answers invalid_grant, and the person is sent to sign in again
// instead of to the sign-in failure.

// assertRestarted checks a callback answered 303 to a fresh sign-in, minted
// nothing, told the observer nothing, refused nothing and wrote one INFO
// signin.restarted record for method.
func assertRestarted(t *testing.T, r *signinRig, w interface{ Result() *http.Response }, m Method) {
	t.Helper()
	assertRefused(t, r, w, "/api/auth/signin")
	if seen := r.observer.seen(); len(seen) != 0 {
		t.Errorf("observer told %v, want nothing", seen)
	}
	if got := r.refusals(); len(got) != 0 {
		t.Errorf("refusals %v, want none", got)
	}
	recs := r.events("signin.restarted")
	if len(recs) != 1 || recs[0].Level != slog.LevelInfo {
		t.Fatalf("restart records %v, want one INFO", r.log.Text())
	}
	for k, want := range map[string]string{"reason": "session_ended", "method": string(m), "sub": rigSub} {
		if got, _ := logkittest.Attr(recs[0], k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

// F-994-33, the fix: invalid_grant on the return of a sign-in that added a
// method, for each method, is a fresh sign-in with no session.
func TestSignIn_MethodSessionEnded_Restarts(t *testing.T) {
	for _, m := range []Method{MethodAuthenticatorApp, MethodPasskey, MethodSecurityKey, MethodRecoveryCodes} {
		t.Run(string(m), func(t *testing.T) {
			r := newSigninRig(t)
			b := r.startMethod(t, rigSub, m)
			r.ex.set("", invalidGrant())
			q := r.callbackQuery(b, "code-994")
			q.Set("kc_action_status", "success")
			w := r.callback(q, b.pending)
			assertRestarted(t, r, w, m)
			if r.ex.calls != 1 {
				t.Errorf("%d exchanges, want 1", r.ex.calls)
			}
		})
	}
}

// F-994-33, no loop: the fresh sign-in the restart sends the browser to is an
// ordinary one: a second invalid_grant there is the normal failure, so the
// restart never loops.
func TestSignIn_MethodSessionEnded_NoLoop(t *testing.T) {
	r := newSigninRig(t)
	b := r.startMethod(t, rigSub, MethodAuthenticatorApp)
	r.ex.set("", invalidGrant())
	w := r.callback(r.callbackQuery(b, "code-994"), b.pending)
	assertRestarted(t, r, w, MethodAuthenticatorApp)
	next, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	again := r.beginAt(t, next.Path)
	if again.q.Has("kc_action") {
		t.Errorf("the fresh sign-in carries kc_action %q", again.q.Get("kc_action"))
	}
	assertRefused(t, r, r.callback(r.callbackQuery(again, "code-994-2"), again.pending), "/login?signin=failed")
	if got := r.refusals(); !slices.Equal(got, []string{"exchange"}) {
		t.Errorf("refusals %v, want [exchange]", got)
	}
	if n := len(r.events("signin.restarted")); n != 1 {
		t.Errorf("%d restart records, want 1", n)
	}
}

// F-994-33, unchanged: every other exchange refusal keeps its answer: invalid_grant
// on an ordinary sign-in or on a non-method action's fresh sign-in, another
// OAuth error or none on a method's return, an unanswered exchange and a
// wrong iss on a method's return.
func TestSignIn_MethodSessionEnded_OthersUnchanged(t *testing.T) {
	protocol := func(oauth string) error {
		return &idclient.Error{Op: "token", Status: 400, Kind: idclient.ErrProtocol, OAuthError: oauth}
	}
	method := func(t *testing.T, r *signinRig) begun { return r.startMethod(t, rigSub, MethodAuthenticatorApp) }
	cases := []struct {
		name   string
		start  func(t *testing.T, r *signinRig) begun
		err    error
		iss    string
		loc    string
		reason []string
	}{
		{"ordinary sign-in invalid_grant", func(t *testing.T, r *signinRig) begun { return r.begin(t) }, invalidGrant(), "", "/login?signin=failed", []string{"exchange"}},
		{"action invalid_grant", func(t *testing.T, r *signinRig) begun {
			p := r.prepare(t, rigSub, "test-action", nil)
			w := recorder()
			r.si.StartAction(w, methodRequest(rigSub, actionStartPath+"test-action", p), "test-action")
			b := begun{}
			loc, err := url.Parse(w.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			b.q, b.loc = loc.Query(), loc
			for _, c := range w.Result().Cookies() {
				if c.Name == pendingCookieName {
					b.pending = c
				}
			}
			if b.pending == nil {
				t.Fatalf("StartAction: %d", w.Code)
			}
			return b
		}, invalidGrant(), "", "/login?signin=failed", []string{"exchange"}},
		{"method invalid_request", method, protocol("invalid_request"), "", "/login?signin=failed", []string{"exchange"}},
		{"method no OAuth error", method, protocol(""), "", "/login?signin=failed", []string{"exchange"}},
		{"method unreachable", method, unreachable(), "", "/login?signin=unavailable", []string{""}},
		{"method wrong iss", method, invalidGrant(), "https://elsewhere.example/realms/rasputin", "/login?signin=failed", []string{"iss"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newSigninRig(t)
			b := c.start(t, r)
			r.ex.set("", c.err)
			q := r.callbackQuery(b, "code-994")
			if c.iss != "" {
				q.Set("iss", c.iss)
			}
			assertRefused(t, r, r.callback(q, b.pending), c.loc)
			if got := r.refusals(); !slices.Equal(got, c.reason) {
				t.Errorf("refusals %v, want %v", got, c.reason)
			}
			if n := len(r.events("signin.restarted")); n != 0 {
				t.Errorf("%d restart records, want none", n)
			}
		})
	}
}
