package auth

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// Role names on /api/auth/me (geekdojo/geekdojo-brain#1290): roleNames is
// display only, beside roles, which keeps its name, shape and values; and
// sign-in keeps working on the built-in roles while the table is degraded.

// rHelp1290 is the custom role "Helpers"; rGone1290 an ID no table holds.
const (
	rHelp1290 = "r-129012901290"
	rGone1290 = "r-90909090aaaa"
)

func helpersTable1290(t *testing.T) *authz.Roles {
	t.Helper()
	r, err := authz.NewRoles(authz.NewRoleTable([]authz.RoleDef{{ID: rHelp1290, Name: "Helpers", Ops: viewOps()}}))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// jsonOf is v re-encoded, for comparing a decoded body's value exactly.
func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TC-1290-24: a console session's roleNames are the held roles the table
// names, built-in first then custom by name, unknown IDs left out, [] for
// none, and the body has no role key.
func TestMe_TC1290_24_RoleNamesConsole(t *testing.T) {
	r := newSigninRig(t)
	r.f.svc.cfg.Roles = helpersTable1290(t)
	for _, c := range []struct {
		name  string
		roles []string
		want  string
	}{
		{"mixed", []string{rHelp1290, "admin", rGone1290}, `[{"id":"admin","name":"Administrator"},{"id":"` + rHelp1290 + `","name":"Helpers"}]`},
		{"none", nil, `[]`},
	} {
		me := meBody(t, r.h, consoleCookie(t, r.f, Principal{Sub: "sub-" + c.name, Name: c.name, Roles: c.roles}))
		if got := jsonOf(me["roleNames"]); got != c.want {
			t.Errorf("TC-1290-24 %s: roleNames %s, want %s", c.name, got, c.want)
		}
		if _, ok := me["role"]; ok {
			t.Errorf("TC-1290-24 %s: a role key remains", c.name)
		}
	}
}

// TC-1290-32: roles is unchanged: the session's IDs as a JSON array of
// strings, in the order held, "admin" included and nothing filtered by the
// table; [] for none; [] on an account session.
func TestMe_TC1290_32_RolesUnchanged(t *testing.T) {
	r := newAccountRig(t)
	r.f.svc.cfg.Roles = helpersTable1290(t)
	for _, c := range []struct {
		name  string
		roles []string
		want  string
	}{
		{"mixed", []string{rHelp1290, "admin", rGone1290}, `["` + rHelp1290 + `","admin","` + rGone1290 + `"]`},
		{"admin", []string{"admin"}, `["admin"]`},
		{"none", nil, `[]`},
	} {
		me := meBody(t, r.h, consoleCookie(t, r.f, Principal{Sub: "sub-" + c.name, Name: c.name, Roles: c.roles}))
		raw, ok := me["roles"].([]any)
		if !ok || jsonOf(raw) != c.want {
			t.Errorf("TC-1290-32 %s: roles %#v, want %s", c.name, me["roles"], c.want)
		}
	}
	_, me := meOn(t, r.ah, rigApp, accountCookie(t, r.f, Principal{Sub: rigSub, Name: "alice"}))
	if raw, ok := me["roles"].([]any); !ok || len(raw) != 0 {
		t.Errorf("TC-1290-32 account session: roles %#v, want []", me["roles"])
	}
}

// failingRoles is a role reader whose every read fails.
type failingRoles struct{ calls int }

func (f *failingRoles) ConsoleRoles(context.Context, string) ([]string, error) {
	f.calls++
	return nil, &idclient.Error{Op: "admin", Path: "/users/" + rigSub, Kind: idclient.ErrUnreachable}
}

// TC-1290-25: an account session's roleNames name the account's roles
// through the service's current table (F-1290-02); a failed read is [] and
// one WARN me.access_unread with read=roles, sub and kind; while the
// identity is not ready it is [] and nothing is read.
func TestMe_TC1290_25_RoleNamesAccount(t *testing.T) {
	a := newAccountRig(t)
	a.f.svc.cfg.Roles = helpersTable1290(t)
	ac := accountCookie(t, a.f, Principal{Sub: rigSub, Name: "alice"})
	reader, ready := &countingAccess{level: AppAccessUser, roles: []string{rHelp1290}}, &switchReady{}
	log, rec := logkittest.New()
	if err := a.f.svc.SetAccess(reader, reader, ready, log); err != nil {
		t.Fatal(err)
	}
	if _, me := meOn(t, a.ah, rigApp, ac); jsonOf(me["roleNames"]) != `[{"id":"`+rHelp1290+`","name":"Helpers"}]` {
		t.Errorf("TC-1290-25 read: roleNames %s", jsonOf(me["roleNames"]))
	}
	fail := &failingRoles{}
	if err := a.f.svc.SetAccess(reader, fail, ready, log); err != nil {
		t.Fatal(err)
	}
	if _, me := meOn(t, a.ah, rigApp, ac); jsonOf(me["roleNames"]) != `[]` {
		t.Errorf("TC-1290-25 failed read: roleNames %s", jsonOf(me["roleNames"]))
	}
	n := 0
	for _, w := range rec.Matching(slog.LevelWarn, "") {
		if v, _ := logkittest.Attr(w, "event"); v != "me.access_unread" {
			continue
		}
		n++
		read, _ := logkittest.Attr(w, "read")
		sub, _ := logkittest.Attr(w, "sub")
		kind, _ := logkittest.Attr(w, "kind")
		if read != "roles" || sub != rigSub || kind != "unreachable" {
			t.Errorf("TC-1290-25 WARN read=%q sub=%q kind=%q", read, sub, kind)
		}
	}
	if n != 1 {
		t.Errorf("TC-1290-25: %d me.access_unread records, want 1", n)
	}
	ready.down.Store(true)
	before := fail.calls
	if _, me := meOn(t, a.ah, rigApp, ac); jsonOf(me["roleNames"]) != `[]` || fail.calls != before {
		t.Errorf("TC-1290-25 not ready: roleNames %s, reads %d", jsonOf(me["roleNames"]), fail.calls-before)
	}
}

// TC-1290-43: on a degraded table (the built-in roles only) the console
// callback still signs a person in, routes gated on built-in operations
// pass, me names only the built-in roles, and a custom role gives nothing.
func TestSignIn_TC1290_43_BuiltinRolesWhileDegraded(t *testing.T) {
	r := newSigninRig(t)
	roles, err := authz.NewRoles(authz.BuiltinRoleTable())
	if err != nil {
		t.Fatal(err)
	}
	r.si.d.Roles = roles
	r.f.svc.cfg.Roles = roles
	mux := http.NewServeMux()
	r.f.svc.RegisterRoutes(mux)
	for _, op := range []string{"nodes.read", "accounts.read"} {
		need := authz.OperationNamed(op)
		mux.Handle("GET /gate/"+op, r.f.svc.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if p, _ := PrincipalFrom(req.Context()); !p.Capabilities().HasOp(need) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		})))
	}
	gates := func(c *http.Cookie) []int {
		return []int{serve(mux, rigConsole, "/gate/nodes.read", c).Code, serve(mux, rigConsole, "/gate/accounts.read", c).Code}
	}

	// (a) the callback (signin.go's p.table stamp) creates a session.
	b := r.begin(t)
	claims := r.idClaims(b)
	claims["rasputin_roles"] = []string{"admin", rHelp1290}
	r.ex.set(r.is.sign(t, claims), nil)
	res := r.si.Complete(t.Context(), CallbackInput{PendingKey: b.pending.Value, Query: r.callbackQuery(b, "code-1")})
	if res.Status != http.StatusSeeOther || res.Location != ConsoleLanding().SignedIn || res.Cookie.Len() == 0 {
		t.Fatalf("TC-1290-43 (a): %+v", res)
	}
	admin := &http.Cookie{Name: SessionCookieName, Value: string(res.Cookie.Reveal())}
	res.Cookie.Destroy()
	// (b) it passes nodes.read and accounts.read.
	if got := gates(admin); !slices.Equal(got, []int{http.StatusOK, http.StatusOK}) {
		t.Errorf("TC-1290-43 (b): %v", got)
	}
	// (c) its me.
	_, me := meOn(t, mux, rigConsole, admin)
	if !sameOps(me["operations"], adminCaps) || jsonOf(me["roleNames"]) != `[{"id":"admin","name":"Administrator"}]` ||
		jsonOf(me["roles"]) != `["admin","`+rHelp1290+`"]` {
		t.Errorf("TC-1290-43 (c): roleNames %s roles %s", jsonOf(me["roleNames"]), jsonOf(me["roles"]))
	}
	// (d) a Viewer passes nodes.read and is refused accounts.read.
	viewer := consoleCookie(t, r.f, Principal{Sub: "sub-v", Name: "v", Roles: []string{"viewer"}})
	if got := gates(viewer); !slices.Equal(got, []int{http.StatusOK, http.StatusForbidden}) {
		t.Errorf("TC-1290-43 (d): %v", got)
	}
	// (e) a custom role alone gives the self operations only.
	helper := consoleCookie(t, r.f, Principal{Sub: "sub-h", Name: "h", Roles: []string{rHelp1290}})
	if got := gates(helper); !slices.Equal(got, []int{http.StatusForbidden, http.StatusForbidden}) {
		t.Errorf("TC-1290-43 (e): %v", got)
	}
	if _, me := meOn(t, mux, rigConsole, helper); !sameOps(me["operations"], selfCaps) || jsonOf(me["roleNames"]) != `[]` {
		t.Errorf("TC-1290-43 (e) me: %v", me)
	}
}
