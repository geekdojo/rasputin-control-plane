package main

import (
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

func accountWiringDeps(t *testing.T, mode string, doorsOn bool) accountSignInDeps {
	t.Helper()
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	return accountSignInDeps{mode: mode, doorsOn: doorsOn, table: table, client: idclient.Disabled{Kind: idclient.ErrDisabled},
		session: &recordingAdmin{}, ready: readyNow{}, sessions: accountStore(t), actions: map[string]auth.Action{"x": nil},
		accounts: fakeSignInAccounts(), clock: syncedClock{}, now: time.Now, log: slog.New(slog.DiscardHandler)}
}

// The account sign-in (geekdojo/geekdojo-brain#319) is built under keycloak
// with the doors on, for rasputin-account at the app door with its own
// cookies and landings, and installs as the service's account instance; in
// every other combination nothing is built; a missing collaborator is
// refused.
func TestAccountSignInWiring_TC319_37(t *testing.T) {
	for _, mode := range []string{identityModeOff, identityModeMock, identityModeKeycloak} {
		for _, doorsOn := range []bool{false, true} {
			si, err := accountSignInWiring(t.Context(), accountWiringDeps(t, mode, doorsOn))
			if err != nil {
				t.Fatalf("%s doors %v: %v", mode, doorsOn, err)
			}
			if (si != nil) != (mode == identityModeKeycloak && doorsOn) {
				t.Errorf("%s doors %v: built %v", mode, doorsOn, si != nil)
			}
		}
	}
	d := accountWiringDeps(t, identityModeKeycloak, true)
	si, err := accountSignInWiring(t.Context(), d)
	if err != nil || si == nil {
		t.Fatal(err)
	}
	svc, _ := consoleAuth(t)
	if err := installAccountSignIn(svc, si); err != nil {
		t.Fatal(err)
	}
	if o := svc.AccountOrigins(); o == nil || len(o.Origins()) != 1 || o.Origins()[0] != "https://signin.ci.internal" {
		t.Errorf("account origins %v", o)
	}
	if err := installAccountSignIn(svc, nil); err != nil {
		t.Errorf("nothing to install: %v", err)
	}
	for name, mut := range map[string]func(*accountSignInDeps){
		"client":   func(d *accountSignInDeps) { d.client = nil },
		"sessions": func(d *accountSignInDeps) { d.sessions = nil },
		"actions":  func(d *accountSignInDeps) { d.actions = nil },
		"clock":    func(d *accountSignInDeps) { d.clock = nil },
		"accounts": func(d *accountSignInDeps) { d.accounts = signInAccounts{} },
	} {
		d := accountWiringDeps(t, identityModeKeycloak, true)
		mut(&d)
		if _, err := accountSignInWiring(t.Context(), d); err == nil {
			t.Errorf("a nil %s was accepted", name)
		}
	}
	if got := accountRedirectURI(d.table); got != "https://signin.ci.internal/api/auth/callback" {
		t.Errorf("redirect URI %s", got)
	}
}

type accountMuxFake struct {
	h   http.Handler
	err error
}

func (f accountMuxFake) AccountHandler() (http.Handler, error) { return f.h, f.err }

// The doors get the account mux only with the account sign-in built, and
// the issued set over both instances; either missing keeps the doors
// closed. A mux that does not build is one configfault ERROR.
func TestAccountDoorWiring_TC319_40(t *testing.T) {
	si, err := accountSignInWiring(t.Context(), accountWiringDeps(t, identityModeKeycloak, true))
	if err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	if h := accountHandler(t.Context(), accountMuxFake{h: http.NotFoundHandler()}, nil, log); h != nil {
		t.Error("an account mux without the account sign-in")
	}
	if h := accountHandler(t.Context(), accountMuxFake{h: http.NotFoundHandler()}, si, log); h == nil {
		t.Error("no account mux with the account sign-in")
	}
	if h := accountHandler(t.Context(), accountMuxFake{err: errors.New("x")}, si, log); h != nil {
		t.Error("a failed mux was used")
	}
	if recs := rec.Matching(slog.LevelError, "Your account not served"); len(recs) != 1 {
		t.Errorf("%d ERROR records, want 1", len(recs))
	}
	if a := (consoleSignIn{}).doorActions(si); a != nil {
		t.Error("issued actions without the console's sign-in")
	}
	f := newMountFixture(t)
	f.deps.account = nil
	if h, a := mountDoors(t.Context(), f.deps); h != nil || a != nil {
		t.Error("built doors with no account mux")
	}
}

// TC-319-47 (wiring): GET /api/me's appDoor is the app door's /account
// while the doors are on with a table, and "" otherwise.
func TestAppDoorAccount_TC319_47(t *testing.T) {
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	if got := appDoorAccount(table, nil, true); got != "https://signin.ci.internal/account" {
		t.Errorf("appDoor %q", got)
	}
	if appDoorAccount(table, errors.New("no table"), true) != "" || appDoorAccount(table, nil, false) != "" {
		t.Error("an appDoor without a table or with the doors off")
	}
}
