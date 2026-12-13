package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// Identity 6.3's api (geekdojo/geekdojo-brain#1021): the definitions'
// reads, and a definition refused when the request arrives.

// fakeClaims answers the claims read, or fails with cause.
type fakeClaims struct {
	c     accounts.Claims
	cause string
}

func (f fakeClaims) Read(context.Context) (accounts.Claims, error) {
	if f.cause != "" {
		return accounts.Claims{}, &accounts.ReadError{Cause: f.cause, Err: errors.New("down")}
	}
	return f.c, nil
}

var testPolicy = accounts.SignInPolicy{
	SecondStep: accounts.SecondStepPolicy{PersonCanRequire: true},
	Password:   accounts.PasswordPolicy{Min: 15, Max: 128, NotUsername: true, NotEmail: true, DenyList: true},
	FailedSignIns: accounts.FailedSignInsPolicy{FreeFailures: 3, MinWaitSeconds: 60, MaxWaitSeconds: 900,
		AccountHoldAfter: 100},
	NewAccounts:    accounts.NewAccountsPolicy{HomeNetworkOnly: true, MaxWaiting: 20},
	SessionSeconds: 7 * 24 * 3600,
}

// TC-1021-06: unwired, each read answers 503 identity_not_ready with cause
// unwired; wired, 200 with its shape; a claims read that fails answers 503
// accounts_unavailable with its fixed cause and no body of claims. A
// viewer's and an operator's session get 403 (the classes are
// wantClass's).
func TestAccountsDefs_TC1021_06_Reads(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	paths := []string{"/api/accounts/roles", "/api/accounts/policy", "/api/accounts/claims"}
	for _, p := range paths {
		if w := f.do(t, http.MethodGet, p, "", admin); w.Code != http.StatusServiceUnavailable || coded(t, w).Code != "identity_not_ready" {
			t.Errorf("unwired %s: %d %s", p, w.Code, w.Body.String())
		}
	}
	if n := len(f.logs.withAttr("cause", "unwired")); n != 3 {
		t.Errorf("%d unwired records, want 3", n)
	}
	f.srv.SetAccountsDefinitions(AccountsDefsDeps{})
	if w := f.do(t, http.MethodGet, "/api/accounts/roles", "", admin); w.Code != http.StatusServiceUnavailable {
		t.Errorf("a nil claims read wired the routes: %d", w.Code)
	}
	claims := accounts.Claims{Claims: []accounts.ClaimRow{{Name: "team", Kind: "list", Values: []string{}, Clients: []string{"app-b"}}},
		Apps: []accounts.ClaimAppRow{{ClientID: "app-b", Name: "Notes"}}, Fixed: []accounts.FixedClaim{{Name: "email"}},
		Held: map[string]map[string][]string{"p1": {"team": {"blue"}}}}
	f.srv.SetAccountsDefinitions(AccountsDefsDeps{Claims: fakeClaims{c: claims}, Policy: testPolicy})

	var roles accounts.RoleTable
	w := f.do(t, http.MethodGet, "/api/accounts/roles", "", admin)
	if err := json.Unmarshal(w.Body.Bytes(), &roles); err != nil || w.Code != http.StatusOK || len(roles.Roles) != 4 ||
		len(roles.Capabilities) != len(authz.Capabilities()) || roles.Roles[0].Name != "admin" {
		t.Errorf("roles: %d %s", w.Code, w.Body.String())
	}
	w = f.do(t, http.MethodGet, "/api/accounts/policy", "", admin)
	for _, want := range []string{`"secondStep":{"requiredForAll":false,"personCanRequire":true}`, `"min":15`, `"max":128`,
		`"freeFailures":3`, `"minWaitSeconds":60`, `"maxWaitSeconds":900`, `"accountHoldAfter":100`, `"maxWaiting":20`, `"sessionSeconds":604800`} {
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("policy %d %s, want %s", w.Code, w.Body.String(), want)
		}
	}
	w = f.do(t, http.MethodGet, "/api/accounts/claims", "", admin)
	if want := `{"claims":[{"name":"team","kind":"list","values":[],"clients":["app-b"]}],"apps":[{"clientId":"app-b","name":"Notes"}],` +
		`"fixed":[{"name":"email"}],"held":{"p1":{"team":["blue"]}}}`; w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("claims: %d %s", w.Code, w.Body.String())
	}
	for _, cause := range []string{"claims", "claim_apps"} {
		f.srv.SetAccountsDefinitions(AccountsDefsDeps{Claims: fakeClaims{cause: cause}, Policy: testPolicy})
		w := f.do(t, http.MethodGet, "/api/accounts/claims", "", admin)
		if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "accounts_unavailable" || strings.Contains(w.Body.String(), `"claims"`) ||
			len(f.logs.withAttr("cause", cause)) != 1 {
			t.Errorf("%s: %d %s", cause, w.Code, w.Body.String())
		}
	}
	for _, role := range []string{"viewer", "operator"} {
		ck := f.authenticateAs(t, "sub-"+role, role, role)
		for _, p := range paths {
			if w := f.do(t, http.MethodGet, p, "", ck); w.Code != http.StatusForbidden {
				t.Errorf("%s GET %s: %d", role, p, w.Code)
			}
		}
	}
}

// TC-1021-01 (the route's part): a define_claim named groups answers 400
// with the refusal's code and sentence and submits nothing; a group name
// its rule refuses likewise. TC-1021-07 (the route's part): a failed read
// of the apps answers 503 cause=submit. TC-1021-10 (the route's part):
// POST /api/jobs refuses delete_group with account_change_route.
func TestAccountsDefs_TC1021_01_RefusedOnRequest(t *testing.T) {
	f, sub := accountJobsRoute(t, false)
	admin := f.authenticateAs(t, "sub-alice", "alice", "admin")
	w := postAccountJob(f, `{"kind":"accounts.define_claim","spec":{"name":"groups","kind":"text"}}`, admin)
	if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "claim_reserved" ||
		e.Error != "That claim name is reserved for the sign-in service, apps' access or Rasputin itself, so choose another." {
		t.Errorf("groups: %d %s", w.Code, w.Body.String())
	}
	w = postAccountJob(f, `{"kind":"accounts.define_claim","spec":{"name":"team","kind":"text","clients":["app-a"]}}`, admin)
	if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "claim_app_unknown" {
		t.Errorf("an unlisted app: %d %s", w.Code, w.Body.String())
	}
	w = postAccountJob(f, `{"kind":"accounts.define_group","spec":{"name":"a/b"}}`, admin)
	if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "group_name" {
		t.Errorf("a group name: %d %s", w.Code, w.Body.String())
	}
	if sub.count() != 0 {
		t.Errorf("submitted %v", sub.jobs)
	}
	if recs := f.logs.withAttr("code", "claim_reserved"); len(recs) != 1 || len(f.logs.withAttr("kind", "accounts.define_claim")) != 2 {
		t.Errorf("records: %d claim_reserved", len(recs))
	}
	for _, r := range f.logs.withAttr("kind", "accounts.define_claim") {
		var attrs []string
		r.Attrs(func(a slog.Attr) bool { attrs = append(attrs, a.String()); return true })
		if line := strings.Join(attrs, " "); strings.Contains(line, "groups") || strings.Contains(line, "team") {
			t.Errorf("a record names the claim: %s", line)
		}
	}

	w = f.do(t, http.MethodPost, "/api/jobs", `{"kind":"accounts.delete_group","spec":{"groupId":"g1"}}`, admin)
	if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "account_change_route" {
		t.Errorf("POST /api/jobs delete_group: %d %s", w.Code, w.Body.String())
	}

	f.srv.SetAccountRequests(failingRequests{})
	w = postAccountJob(f, `{"kind":"accounts.define_claim","spec":{"name":"team","kind":"text"}}`, admin)
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "identity_not_ready" || len(f.logs.withAttr("cause", "submit")) != 1 {
		t.Errorf("an unreadable app list: %d %s", w.Code, w.Body.String())
	}
}

// failingRequests answers as Requests does when the apps a claim can go to
// can't be read.
type failingRequests struct{}

func (failingRequests) Request(context.Context, authz.Submitter, string, accounts.RequestInput) (accounts.Answer, error) {
	return accounts.Answer{}, errors.New("accounts: read the apps a claim can go to: down")
}

func (failingRequests) RequestAll(context.Context, authz.Submitter, string, []accounts.RequestInput, string) (accounts.Answer, error) {
	return accounts.Answer{}, errors.New("down")
}
