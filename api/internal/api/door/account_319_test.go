package door

import (
	"net/http"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// TC-319-40 (the door's leg): the app door hands every account route to the
// account mux with the request's cookies and forwards none of them; the
// home door answers the same paths with its 404 page and never reaches the
// account mux; both account cookies are the api's own.
func TestDoor_TC319_40_AccountRoutes(t *testing.T) {
	f := newFixture(t)
	n := 0
	for _, rt := range Routes(App) {
		if rt.Kind != policy.RouteAccount {
			continue
		}
		n++
		target := validTarget(App, rt)
		before, seen := f.up.count(), f.account.count()
		w := f.do(App, req{method: rt.Methods[0], target: target,
			header: http.Header{"Cookie": {auth.AccountCookieName + "=acct"}}})
		if w.Code != accountAnswered || f.up.count() != before || f.account.count() != seen+1 {
			t.Errorf("app %s %s: %d, want the account mux's answer and nothing forwarded", rt.Methods[0], target, w.Code)
			continue
		}
		if c, err := f.account.reqs[len(f.account.reqs)-1].Cookie(auth.AccountCookieName); err != nil || c.Value != "acct" {
			t.Errorf("app %s: the account mux did not get the account cookie", target)
		}
		hb, hs := f.up.count(), f.account.count()
		f.wantRefused(f.do(Home, req{method: rt.Methods[0], target: target}), http.StatusNotFound, hb, "home "+target)
		if f.account.count() != hs {
			t.Errorf("home %s reached the account mux", target)
		}
	}
	if n == 0 {
		t.Fatal("the app door serves no account route")
	}
	for _, name := range []string{auth.AccountCookieName, auth.AccountCookies().Pending} {
		if !auth.IsOwnCookie(name) {
			t.Errorf("%s is not the api's own cookie", name)
		}
	}
	for _, p := range []string{"/api/jobs", "/api/accounts/jobs", "/api/nodes"} {
		before, seen := f.up.count(), f.account.count()
		f.wantRefused(f.do(App, req{target: p}), http.StatusNotFound, before, "app "+p)
		if f.account.count() != seen {
			t.Errorf("app %s reached the account mux", p)
		}
	}
}
