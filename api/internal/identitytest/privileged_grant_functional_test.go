package identitytest

// A privileged grant against the real identity service and the real
// sign-in rules (geekdojo/geekdojo-brain#991, Identity 4.9; TC-991-31,
// TS-18; revised by geekdojo/geekdojo-brain#1167, TC-1167-46: C23 is
// superseded, so a raise ends no session). It runs in
// TestSignInRules_AgainstPinnedKeycloak, whose rig has the rules converged.

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/sessions"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// tc991privileged is TC-991-31, revised by TC-1167-46: a household account
// signs in at the app door with its password alone, and that session
// resumes. After Access.Grant(admin) and the drain past its events, the
// session still resumes with a code and no password, and its identity
// session is still listed. (The open console's refresh is TC-1167-46's other
// half, in the accounts rig's methodRestart, which has a console.)
func (r *rulesRig) tc991privileged(t *testing.T) {
	log, _ := logkittest.New()
	store, err := removednames.OpenStore(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"), testMAC(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: r.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	access, err := accounts.NewAccess(accounts.AccessDeps{Users: users, Sessions: sessions.Ender{Admin: r.session},
		Facts: store.Facts(), Lock: &sync.Mutex{}})
	if err != nil {
		t.Fatal(err)
	}

	a := r.account(t, "tc991-31-household", map[string][]string{"rasputin_app_role": {"user"}})
	g := r.fresh(t)
	g.signIn(r.appClient(rulesAppClients), a.name, a.pw).code(t)
	if identityOf(g.jar, r.sites.Table.App.Host) == "" {
		t.Fatal("the password sign-in left no app-door session")
	}
	g.follow(r.appClient(rulesAppClients)).code(t) // the precondition: the session resumes with no page
	before := r.sessionCount(t, a.id)

	if err := access.Grant(t.Context(), a.id, accounts.AppAdmin); err != nil {
		t.Fatal(err)
	}
	r.settle(t)

	page := g.follow(r.appClient(rulesAppClients))
	if page.loc == nil || page.loc.Query().Get("code") == "" {
		t.Fatalf("after the grant the password-only session did not resume: %q", page.pageID())
	}
	if n := r.sessionCount(t, a.id); n == 0 || n < before {
		t.Errorf("after the grant %d identity sessions, want the %d still listed", n, before)
	}
}
