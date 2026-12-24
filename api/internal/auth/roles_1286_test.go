package auth

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// Roles as data in the console's sessions (geekdojo/geekdojo-brain#1286):
// each resolved console principal, and the fresh-sign-in callback's, reads
// its capabilities from the wired role table, one snapshot per request; no
// table is the built-in roles exactly as before. Assertions use HasOp and
// set equality only.

const role1286 = "r-0123456789ab"

// viewOps are the View task's operation numbers, as OperationList lists them.
func viewOps() []authz.Operation {
	var out []authz.Operation
	for _, op := range authz.OperationList() {
		if op.Task == authz.TaskView {
			out = append(out, op.No)
		}
	}
	return out
}

// viewRoles is a role table where role1286 holds every View operation.
func viewRoles(t *testing.T) *authz.Roles {
	t.Helper()
	r, err := authz.NewRoles(authz.NewRoleTable([]authz.RoleDef{{ID: role1286, Name: "Helpers", Ops: viewOps()}}))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// holdsView reports whether s holds every View operation, and whether it
// holds any.
func holdsView(s authz.Set) (all, anyOp bool) {
	all = true
	for _, n := range viewOps() {
		h := s.HasOp(n)
		all = all && h
		anyOp = anyOp || h
	}
	return all, anyOp
}

// rolesRig is the auth fixture with roles wired (nil for none), a
// pre-update session of a moved account holding roles, and a probe route
// behind RequireSession that hands each principal to probe.
type rolesRig struct {
	f      *authFixture
	h      http.Handler
	probe  func(Principal)
	oldTok string
}

func newRolesRig(t *testing.T, roles RoleTables, preRoles []string) *rolesRig {
	t.Helper()
	f := newAuthFixture(t)
	f.svc.cfg.Roles = roles
	r := &rolesRig{f: f, oldTok: "old-1286"}
	handle := []byte("0123456789abcdef")
	log, _ := logkittest.New()
	if err := f.svc.InstallBridge(BridgeDeps{Accounts: &fakeMoved{accounts: map[string]MovedAccount{string(handle): {Sub: "sub-old", Name: "old", Designated: true, Roles: preRoles}}},
		FirstPassword: &fakeFirst{}, SignInOrigin: "https://sso-ci.local", NewCorrelationID: func() string { return "id" },
		Now: f.clock.Now, Rand: rand.Reader, Log: log}); err != nil {
		t.Fatal(err)
	}
	begun := f.clock.Now().Add(-time.Hour)
	if err := f.store.CreateUser(f.ctx, &User{ID: handle, Name: "old", DisplayName: "Old", CreatedAt: begun}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CreateSession(f.ctx, &Session{Token: r.oldTok, UserID: handle, CreatedAt: begun, ExpiresAt: begun.Add(24 * time.Hour),
		LastActiveAt: begun}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	f.svc.RegisterRoutes(mux)
	mux.Handle("GET /probe", f.svc.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p, _ := PrincipalFrom(req.Context())
		if r.probe != nil {
			r.probe(p)
		}
		w.WriteHeader(http.StatusOK)
	})))
	r.h = mux
	return r
}

func (r *rolesRig) get(t *testing.T, path string, c *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil)
	req.AddCookie(c)
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	return w
}

// principalAt is the principal RequireSession resolves for cookie.
func (r *rolesRig) principalAt(t *testing.T, c *http.Cookie) Principal {
	t.Helper()
	var got *Principal
	r.probe = func(p Principal) { got = &p }
	if w := r.get(t, "/probe", c); w.Code != http.StatusOK || got == nil {
		t.Fatalf("probe: %d", w.Code)
	}
	return *got
}

// TC-1286-08: RequireSession's principal reads the table, on the console
// path and on the pre-update path; with no table it holds no View
// operation and equals today's set.
func TestRoles_TC1286_08_SessionsReadTheTable(t *testing.T) {
	roles := []string{role1286}
	r := newRolesRig(t, viewRoles(t), roles)
	paths := map[string]*http.Cookie{
		"console":    consoleCookie(t, r.f, Principal{Sub: "sub-c", Name: "c", Roles: roles}),
		"pre-update": {Name: legacySessionCookieName, Value: r.oldTok},
	}
	for name, c := range paths {
		p := r.principalAt(t, c)
		if all, _ := holdsView(p.Capabilities()); !all {
			t.Errorf("%s: not every View operation is held", name)
		}
		if p.Submitter().Capabilities() != p.Capabilities() {
			t.Errorf("%s: Submitter's set differs from Capabilities", name)
		}
	}
	none := newRolesRig(t, nil, roles)
	paths = map[string]*http.Cookie{
		"console":    consoleCookie(t, none.f, Principal{Sub: "sub-c", Name: "c", Roles: roles}),
		"pre-update": {Name: legacySessionCookieName, Value: none.oldTok},
	}
	for name, c := range paths {
		p := none.principalAt(t, c)
		if _, anyOp := holdsView(p.Capabilities()); anyOp {
			t.Errorf("%s with no table: a View operation is held", name)
		}
		if p.Capabilities() != authz.For(authz.Subject{Sub: p.Sub}) {
			t.Errorf("%s with no table: the set is not self only", name)
		}
	}
}

// TC-1286-09: one request decides on one snapshot: a Replace mid-request
// changes nothing until the next request.
func TestRoles_TC1286_09_OneSnapshot(t *testing.T) {
	roles := viewRoles(t)
	r := newRolesRig(t, roles, nil)
	c := consoleCookie(t, r.f, Principal{Sub: "sub-c", Name: "c", Roles: []string{role1286}})
	var first, second bool
	r.probe = func(p Principal) {
		first = p.Capabilities().HasOp(1)
		if err := roles.Replace(authz.NewRoleTable([]authz.RoleDef{{ID: role1286}})); err != nil {
			t.Error(err)
		}
		second = p.Capabilities().HasOp(1)
	}
	r.get(t, "/probe", c)
	if !first || !second {
		t.Errorf("within the request: %v then %v, want true both times", first, second)
	}
	r.probe = nil
	if r.principalAt(t, c).Capabilities().HasOp(1) {
		t.Error("the next request still holds operation 1")
	}
}

// TC-1286-10: /api/auth/me and /api/auth/status carry the custom role's
// access: operations lists every View operation by number and name; with no
// table they list none of them.
func TestRoles_TC1286_10_MeAndStatus(t *testing.T) {
	for _, wired := range []bool{true, false} {
		var roles RoleTables
		if wired {
			roles = viewRoles(t)
		}
		r := newRolesRig(t, roles, nil)
		c := consoleCookie(t, r.f, Principal{Sub: "sub-c", Name: "c", Roles: []string{role1286}})
		var me struct {
			Operations []authz.OperationRef `json:"operations"`
		}
		w := r.get(t, "/api/auth/me", c)
		if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || w.Code != http.StatusOK {
			t.Fatalf("me: %d %s", w.Code, w.Body.String())
		}
		var st struct {
			User *struct {
				Operations []authz.OperationRef `json:"operations"`
			} `json:"user"`
		}
		w = r.get(t, "/api/auth/status", c)
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != http.StatusOK || st.User == nil {
			t.Fatalf("status: %d %s", w.Code, w.Body.String())
		}
		for _, body := range []struct {
			name string
			ops  []authz.OperationRef
		}{{"me", me.Operations}, {"status user", st.User.Operations}} {
			for _, n := range viewOps() {
				ref := authz.OperationRef{No: n, Name: n.Name()}
				if ref.Name == "" {
					t.Fatalf("view operation %d has no name", n)
				}
				if got := slices.Contains(body.ops, ref); got != wired {
					t.Errorf("wired %v: %s operations hold %v = %v, want %v", wired, body.name, ref, got, wired)
				}
			}
		}
	}
}

// actionPrincipal runs a fresh-sign-in callback for the rig's test action
// with a token holding roles, and returns the principal the action ran with.
func actionPrincipal(t *testing.T, r *signinRig, roles []string) Principal {
	t.Helper()
	pending := r.prepare(t, rigSub, "test-action", nil)
	w := startPrepared(t, r, rigSub, "test-action", pending)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	b := begun{q: loc.Query(), loc: loc, pending: pending}
	c := r.idClaims(b)
	c["rasputin_roles"] = append([]string{}, roles...)
	r.ex.set(r.is.sign(t, c), nil)
	before := r.action.count()
	if w := r.callback(r.callbackQuery(b, "c"), pending); w.Header().Get("Location") != "/settings?done=1" || r.action.count() != before+1 {
		t.Fatalf("callback %d %s, runs %d", w.Code, w.Header().Get("Location"), r.action.count())
	}
	r.action.mu.Lock()
	defer r.action.mu.Unlock()
	return r.action.runs[len(r.action.runs)-1]
}

// TC-1286-36: the fresh-sign-in callback's principal reads SignInDeps.Roles;
// unset, it holds the built-in roles only.
func TestRoles_TC1286_36_CallbackPrincipal(t *testing.T) {
	r := newSigninRig(t)
	r.si.d.Roles = viewRoles(t)
	p := actionPrincipal(t, r, []string{role1286})
	if all, _ := holdsView(p.Submitter().Capabilities()); !all {
		t.Error("the callback principal doesn't hold every View operation")
	}
	r = newSigninRig(t)
	p = actionPrincipal(t, r, []string{role1286})
	if p.Submitter().Capabilities() != authz.For(authz.Subject{Sub: rigSub}) {
		t.Error("with no table the callback principal holds more than self")
	}
}

// TC-1286-37: no role table (or a complete table with no custom role) is
// exactly today's set for every built-in combination, an empty set of roles
// and an unknown custom ID, on a console session and on the callback.
func TestRoles_TC1286_37_NilTablesAreToday(t *testing.T) {
	names := authz.RoleNames()
	var combos [][]string
	for mask := 0; mask < 1<<len(names); mask++ {
		c := []string{}
		for i, n := range names {
			if mask&(1<<i) != 0 {
				c = append(c, n)
			}
		}
		combos = append(combos, c)
	}
	combos = append(combos, []string{role1286})
	complete, err := authz.NewRoles(authz.NewRoleTable(nil))
	if err != nil {
		t.Fatal(err)
	}
	for name, roles := range map[string]RoleTables{"nil": nil, "complete, no custom role": complete} {
		r := newRolesRig(t, roles, nil)
		for _, rs := range combos {
			c := consoleCookie(t, r.f, Principal{Sub: "sub-37", Name: "n", Roles: rs})
			if got := r.principalAt(t, c).Capabilities(); got != authz.For(authz.Subject{Sub: "sub-37", Roles: rs}) {
				t.Errorf("%s, console %v: the set differs from today's", name, rs)
			}
		}
	}
	si := newSigninRig(t)
	for _, rs := range combos {
		p := actionPrincipal(t, si, rs)
		if p.Capabilities() != authz.For(authz.Subject{Sub: rigSub, Roles: rs}) {
			t.Errorf("callback %v: the set differs from today's", rs)
		}
	}
}
