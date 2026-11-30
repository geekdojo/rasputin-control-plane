package auth

import (
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The cluster's first account is administrator from creation
// (geekdojo/geekdojo-brain#1167): the callback's give, over the fixture's
// real SQLite first_admin row.

// noRoles drops the token's console roles: the first account's first token
// carries none.
func noRoles(c map[string]any) { delete(c, "rasputin_roles") }

// given is the first account's row as stored.
func (f *authFixture) given(t *testing.T) (FirstAdminRow, bool) {
	t.Helper()
	row, ok, err := f.admins.FirstAdmin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return row, ok
}

// TC-1167-06: first run, Earliest naming the signer, a token without admin:
// Claim commits the row, Give is called once, the session holds admin
// exactly once, the fact is set, and INFO firstadmin.granted carries sub.
func TestComplete_TC1167_06_ClaimGives(t *testing.T) {
	r := newSigninRig(t)
	r.first.set(true, nil)
	r.claimer.sub = rigSub
	w := r.signIn(t, noRoles)
	c := sessionFrom(w)
	if c == nil {
		t.Fatalf("no session: %d", w.Code)
	}
	if got := r.giver.gave(); !slices.Equal(got, []string{rigSub}) {
		t.Errorf("gave %v, want once to the signer", got)
	}
	if p := r.resolve(t, c); !slices.Equal(p.Roles, []string{"admin"}) {
		t.Errorf("session roles %v, want [admin] once", p.Roles)
	}
	if row, ok := r.f.given(t); !ok || row.Sub != rigSub || !row.Given {
		t.Errorf("first_admin %+v %v", row, ok)
	}
	recs := r.events("firstadmin.granted")
	if len(recs) != 1 || recs[0].Level != slog.LevelInfo {
		t.Fatalf("firstadmin.granted %v", recs)
	}
	if sub, _ := logkittest.Attr(recs[0], "sub"); sub != rigSub {
		t.Errorf("sub %q", sub)
	}
	// The token already holding admin still gives admin once, not twice.
	r2 := newSigninRig(t)
	r2.first.set(true, nil)
	r2.claimer.sub = rigSub
	if p := r2.resolve(t, sessionFrom(r2.signIn(t, nil))); !slices.Equal(p.Roles, []string{"admin"}) {
		t.Errorf("a token with admin: session roles %v", p.Roles)
	}
}

// TC-1167-07: B signs in first while the row names A: B gets no give and
// no console role; A's later callback is given.
func TestComplete_TC1167_07_OnlyTheFirstAccount(t *testing.T) {
	r := newSigninRig(t)
	r.first.set(true, nil)
	r.claimer.sub = "sub-a"
	w := r.signIn(t, noRoles)
	if p := r.resolve(t, sessionFrom(w)); len(p.Roles) != 0 {
		t.Errorf("B's session holds %v", p.Roles)
	}
	if row, _ := r.f.given(t); row.Sub != "sub-a" || len(r.giver.gave()) != 0 {
		t.Errorf("row %+v, gave %v", row, r.giver.gave())
	}
	w = r.signIn(t, func(c map[string]any) { noRoles(c); c["sub"] = "sub-a" })
	if got := r.giver.gave(); !slices.Equal(got, []string{"sub-a"}) {
		t.Errorf("A's callback: gave %v", got)
	}
	if p := r.resolve(t, sessionFrom(w)); !slices.Equal(p.Roles, []string{"admin"}) {
		t.Errorf("A's session holds %v", p.Roles)
	}
}

// TC-1167-08: first run over and an ungiven row naming X: X's sign-in is
// given, Y's is not, and an action's or method's return never gives.
func TestComplete_TC1167_08_RowPath(t *testing.T) {
	r := newSigninRig(t)
	if err := r.f.admins.RecordFirstAdmin(r.f.ctx, rigSub); err != nil {
		t.Fatal(err)
	}
	b := r.startMethod(t, rigSub, MethodPasskey)
	r.methodCallback(t, b, rigSub, url.Values{"kc_action_status": {"success"}})
	if len(r.giver.gave()) != 0 {
		t.Fatalf("a method's return gave %v", r.giver.gave())
	}
	r.signIn(t, func(c map[string]any) { noRoles(c); c["sub"] = "sub-y" })
	if len(r.giver.gave()) != 0 {
		t.Fatalf("Y's sign-in gave %v", r.giver.gave())
	}
	r.signIn(t, noRoles)
	if got := r.giver.gave(); !slices.Equal(got, []string{rigSub}) {
		t.Errorf("X's sign-in gave %v", got)
	}
}

// TC-1167-09: the give completed, then an administrator lowered the account
// to viewer: its next sign-in gives nothing and the session holds viewer.
func TestComplete_TC1167_09_GivenOnce(t *testing.T) {
	r := newSigninRig(t)
	if err := r.f.admins.RecordFirstAdmin(r.f.ctx, rigSub); err != nil {
		t.Fatal(err)
	}
	if err := r.f.admins.MarkFirstAdminGiven(r.f.ctx, rigSub); err != nil {
		t.Fatal(err)
	}
	w := r.signIn(t, func(c map[string]any) { c["rasputin_roles"] = []string{"viewer"} })
	if len(r.giver.gave()) != 0 {
		t.Errorf("gave %v after the fact was set", r.giver.gave())
	}
	if p := r.resolve(t, sessionFrom(w)); !slices.Equal(p.Roles, []string{"viewer"}) {
		t.Errorf("session roles %v", p.Roles)
	}
}

// TC-1167-10: a give that failed part way leaves the fact unset, and only
// the next callback gives again; once it succeeds the fact is set.
func TestComplete_TC1167_10_Retry(t *testing.T) {
	r := newSigninRig(t)
	if err := r.f.admins.RecordFirstAdmin(r.f.ctx, rigSub); err != nil {
		t.Fatal(err)
	}
	r.giver.err = &idclient.Error{Op: "admin", Path: "/admin/realms/rasputin/users/x", Status: 503, Kind: idclient.ErrUnreachable}
	if p := r.resolve(t, sessionFrom(r.signIn(t, noRoles))); len(p.Roles) != 0 {
		t.Errorf("a failed give's session holds %v", p.Roles)
	}
	if row, _ := r.f.given(t); row.Given {
		t.Fatal("a failed give set the fact")
	}
	r.giver.err = nil
	if p := r.resolve(t, sessionFrom(r.signIn(t, noRoles))); !slices.Equal(p.Roles, []string{"admin"}) {
		t.Errorf("the retry's session holds %v", p.Roles)
	}
	if row, _ := r.f.given(t); !row.Given || len(r.giver.gave()) != 2 {
		t.Errorf("after the retry: %+v, gave %v", row, r.giver.gave())
	}
}

// TC-1167-11: the failure paths. (a) a give error with a status; (b) the
// row unreadable; (c) first run unreadable with no row; (d) first run
// unreadable with an ungiven row naming the signer.
func TestComplete_TC1167_11_FailurePaths(t *testing.T) {
	t.Run("(a) give error", func(t *testing.T) {
		r := newSigninRig(t)
		if err := r.f.admins.RecordFirstAdmin(r.f.ctx, rigSub); err != nil {
			t.Fatal(err)
		}
		r.giver.err = &idclient.Error{Op: "admin", Path: "/admin/realms/rasputin/users/secret-path", Status: 409, Kind: idclient.ErrConflict}
		if p := r.resolve(t, sessionFrom(r.signIn(t, noRoles))); len(p.Roles) != 0 {
			t.Errorf("roles %v", p.Roles)
		}
		recs := r.events("firstadmin.give_failed")
		if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
			t.Fatalf("give_failed %v", recs)
		}
		if st, _ := logkittest.Attr(recs[0], "status"); st != "409" {
			t.Errorf("status %q", st)
		}
		if _, ok := logkittest.Attr(recs[0], "kind"); !ok {
			t.Error("no kind")
		}
		if _, ok := logkittest.Attr(recs[0], "path"); ok || containsText(r, "secret-path") {
			t.Error("the record carries the path")
		}
		if row, _ := r.f.given(t); row.Given {
			t.Error("the fact was set")
		}
	})
	t.Run("(b) the row unreadable", func(t *testing.T) {
		r := newSigninRig(t)
		r.f.exec(t, `DROP TABLE first_admin`)
		if p := r.resolve(t, sessionFrom(r.signIn(t, noRoles))); len(p.Roles) != 0 {
			t.Errorf("roles %v", p.Roles)
		}
		if recs := r.events("firstadmin.unreadable"); len(recs) != 1 || recs[0].Level != slog.LevelWarn || len(r.giver.gave()) != 0 {
			t.Errorf("unreadable %v, gave %v", recs, r.giver.gave())
		}
	})
	t.Run("(c) first run unreadable, no row", func(t *testing.T) {
		r := newSigninRig(t)
		r.first.set(true, errTest)
		if p := r.resolve(t, sessionFrom(r.signIn(t, noRoles))); len(p.Roles) != 0 {
			t.Errorf("roles %v", p.Roles)
		}
		if recs := r.events("firstrun.unreadable"); len(recs) != 1 || len(r.f.claimed(t)) != 0 || len(r.giver.gave()) != 0 {
			t.Errorf("unreadable %v, claimed %v, gave %v", recs, r.f.claimed(t), r.giver.gave())
		}
	})
	t.Run("(d) first run unreadable, an ungiven row naming the signer", func(t *testing.T) {
		r := newSigninRig(t)
		if err := r.f.admins.RecordFirstAdmin(r.f.ctx, rigSub); err != nil {
			t.Fatal(err)
		}
		r.first.set(true, errTest)
		r.signIn(t, noRoles)
		if recs := r.events("firstrun.unreadable"); len(recs) != 1 || !slices.Equal(r.giver.gave(), []string{rigSub}) {
			t.Errorf("unreadable %v, gave %v", recs, r.giver.gave())
		}
	})
}

func containsText(r *signinRig, s string) bool { return strings.Contains(r.log.Text(), s) }

// TC-1167-12: Claim and Give succeed and the session insert fails: 500 with
// ERROR signin.store_failed; the row names the signer and is given; the
// next callback gives nothing and carries admin from the token.
func TestComplete_TC1167_12_StoreFails(t *testing.T) {
	r := newSigninRig(t)
	r.first.set(true, nil)
	r.claimer.sub = rigSub
	r.f.exec(t, `CREATE TRIGGER no_sessions BEFORE INSERT ON console_sessions BEGIN SELECT RAISE(FAIL, 'full'); END`)
	if w := r.signIn(t, noRoles); w.Code != http.StatusInternalServerError || sessionFrom(w) != nil {
		t.Fatalf("answer %d", w.Code)
	}
	if recs := r.events("signin.store_failed"); len(recs) != 1 || recs[0].Level != slog.LevelError {
		t.Errorf("store_failed %v", recs)
	}
	if row, ok := r.f.given(t); !ok || row.Sub != rigSub || !row.Given {
		t.Errorf("row %+v %v", row, ok)
	}
	r.f.exec(t, `DROP TRIGGER no_sessions`)
	r.first.set(false, nil)
	w := r.signIn(t, nil)
	if len(r.giver.gave()) != 1 {
		t.Errorf("the next callback gave again: %v", r.giver.gave())
	}
	if p := r.resolve(t, sessionFrom(w)); !slices.Equal(p.Roles, []string{"admin"}) {
		t.Errorf("roles %v", p.Roles)
	}
}

// TC-1167-13: the store's first-account calls over real SQLite and an
// injected clock (F-1167-11).
func TestFirstAdmins_TC1167_13(t *testing.T) {
	f := newAuthFixture(t)
	if _, ok, err := f.admins.FirstAdmin(f.ctx); ok || err != nil {
		t.Fatalf("no row: %v %v", ok, err)
	}
	if err := f.admins.RecordFirstAdmin(f.ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := f.admins.RecordFirstAdmin(f.ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if row, ok := f.given(t); !ok || row.Sub != "a" || row.Given {
		t.Errorf("after two records: %+v %v", row, ok)
	}
	var claimedAt int64
	if err := f.store.db.QueryRow(`SELECT claimed_at FROM first_admin`).Scan(&claimedAt); err != nil || claimedAt != f.clock.Now().UnixMilli() {
		t.Errorf("claimed_at %d, want the clock's %d (%v)", claimedAt, f.clock.Now().UnixMilli(), err)
	}
	if err := f.admins.MarkFirstAdminGiven(f.ctx, "b"); err == nil {
		t.Error("a row naming another account was marked")
	}
	if row, _ := f.given(t); row.Given {
		t.Error("marking another account changed the row")
	}
	f.clock.Add(1234)
	if err := f.admins.MarkFirstAdminGiven(f.ctx, "a"); err != nil {
		t.Fatal(err)
	}
	var givenAt int64
	if err := f.store.db.QueryRow(`SELECT given_at FROM first_admin`).Scan(&givenAt); err != nil || givenAt != f.clock.Now().UnixMilli() {
		t.Errorf("given_at %d, want the clock's %d (%v)", givenAt, f.clock.Now().UnixMilli(), err)
	}
	if err := f.admins.ClearFirstAdminGiven(f.ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if row, _ := f.given(t); row.Given {
		t.Error("ClearFirstAdminGiven left the fact")
	}
	for _, sub := range []string{""} {
		if f.admins.RecordFirstAdmin(f.ctx, sub) == nil || f.admins.MarkFirstAdminGiven(f.ctx, sub) == nil {
			t.Error("an empty account id was accepted")
		}
	}
	// Claim writes no designation and stamps claimed_at from its clock.
	g := newAuthFixture(t)
	g.clock.Add(777)
	if ok, err := g.sessions.Claim(g.ctx, "c"); !ok || err != nil {
		t.Fatalf("Claim: %v %v", ok, err)
	}
	if err := g.store.db.QueryRow(`SELECT claimed_at FROM first_admin`).Scan(&claimedAt); err != nil || claimedAt != g.clock.Now().UnixMilli() {
		t.Errorf("Claim's claimed_at %d (%v)", claimedAt, err)
	}
	// A dropped table is an error.
	f.exec(t, `DROP TABLE first_admin`)
	if _, _, err := f.admins.FirstAdmin(f.ctx); err == nil {
		t.Error("a dropped table read as no row")
	}
	if NewFirstAdminsOrNil(t) {
		t.Error("NewFirstAdmins accepted a nil collaborator")
	}
}

// NewFirstAdminsOrNil reports whether NewFirstAdmins accepts a nil store or
// clock.
func NewFirstAdminsOrNil(t *testing.T) bool {
	t.Helper()
	f := newAuthFixture(t)
	_, e1 := NewFirstAdmins(nil, f.clock.Now)
	_, e2 := NewFirstAdmins(f.store, nil)
	return e1 == nil || e2 == nil
}

// TC-1167-13: a database from before #1167 has first_admin without
// given_at; opening it adds the column and keeps the row, and opening it
// again is not an error.
func TestOpenStore_TC1167_13_GivenAtUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rasputin.db")
	prev, err := OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE first_admin`,
		`CREATE TABLE first_admin (id INTEGER PRIMARY KEY CHECK (id = 1), sub TEXT NOT NULL, claimed_at INTEGER NOT NULL)`,
		`INSERT INTO first_admin (id, sub, claimed_at) VALUES (1, 'old', 5)`} {
		if _, err := prev.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = prev.Close()
	for range 2 {
		st, err := OpenStore(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		admins, _ := NewFirstAdmins(st, newTestClock().Now)
		row, ok, err := admins.FirstAdmin(t.Context())
		if err != nil || !ok || row.Sub != "old" || row.Given {
			t.Errorf("after the upgrade: %+v %v %v", row, ok, err)
		}
		_ = st.Close()
	}
}

// TC-1167-11: NewSignIn refuses a missing first-account or setup
// collaborator.
func TestNewSignIn_TC1167_RefusesMissing(t *testing.T) {
	r := newSigninRig(t)
	for name, mut := range map[string]func(*SignInDeps){
		"FirstAdmins": func(d *SignInDeps) { d.FirstAdmins = nil },
		"FirstAdmin":  func(d *SignInDeps) { d.FirstAdmin = nil },
		"Setup":       func(d *SignInDeps) { d.Setup = nil },
		"CodesSetup":  func(d *SignInDeps) { d.CodesSetup = nil },
		"RequireMFA":  func(d *SignInDeps) { d.RequireMFA = nil },
	} {
		d := r.si.d
		mut(&d)
		if _, err := NewSignIn(d); err == nil {
			t.Errorf("NewSignIn with no %s succeeded", name)
		}
	}
}
