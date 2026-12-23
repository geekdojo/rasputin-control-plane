package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/sessions"
	"github.com/geekdojo/rasputin-control-plane/api/internal/signinname"
)

// recordingAdmin records each Admin API call the ender makes.
type recordingAdmin struct{ calls []string }

func (a *recordingAdmin) Admin(_ context.Context, method, path string, _, _ any) (idclient.Response, error) {
	a.calls = append(a.calls, method+" "+path)
	return idclient.Response{Status: http.StatusNoContent}, nil
}

// notFirstRun, noClaimer and noObserver are the #990 collaborators the
// sign-in requires; nothing here signs anyone in.
type notFirstRun struct{}

func (notFirstRun) FirstRun(context.Context) (bool, error) { return false, nil }

type noClaimer struct{}

func (noClaimer) Earliest(context.Context) (string, error) { return "", errors.New("no person") }

type noObserver struct{}

func (noObserver) SignedIn(context.Context, string) {}

// syncedClock is a clock-sync fact that holds.
type syncedClock struct{}

func (syncedClock) Synced(context.Context) bool { return true }

// fakeSignInAccounts are the accounts' parts of the sign-in, none of them
// called by the wiring (geekdojo/geekdojo-brain#1167).
func fakeSignInAccounts() signInAccounts {
	return signInAccounts{firstAdmins: noFirstAdmin{}, firstAdmin: noGive{}, setup: noSetup{}, codesSetup: noCodes{},
		requireMFA: noRequire{}, roles: noRoles{}}
}

type noFirstAdmin struct{}

func (noFirstAdmin) FirstAdmin(context.Context) (auth.FirstAdminRow, bool, error) {
	return auth.FirstAdminRow{}, false, nil
}

type noGive struct{}

func (noGive) Give(context.Context, string) error       { return nil }
func (noGive) GiveLocked(context.Context, string) error { return nil }

type noSetup struct{}

func (noSetup) Check(context.Context, string) (auth.Setup, error) { return auth.Setup{}, nil }

type noCodes struct{}

func (noCodes) Ensure(context.Context, string) (bool, error) { return false, nil }
func (noCodes) Remove(context.Context, string) error         { return nil }

type noRequire struct{}

func (noRequire) Enable(context.Context, auth.Principal) (string, error) {
	return "", errors.New("unused")
}

type noRoles struct{}

func (noRoles) ConsoleRoles(context.Context, string) ([]string, error) { return nil, nil }

type readyNow struct{}

func (readyNow) Ready(context.Context) error { return nil }

func consoleAuth(t *testing.T) (*auth.Service, *auth.ConsoleSessions) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.db")
	store, err := auth.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sessions, err := auth.NewConsoleSessions(store, time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := auth.NewService(store, auth.Config{RPID: "ci.local", RPOrigins: []string{"https://ci.local"}, Sessions: sessions}, discardRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	return svc, sessions
}

// accountStore is an account session store over its own database, for the
// tests that only need wireMe to build.
func accountStore(t *testing.T) *auth.AccountSessions {
	t.Helper()
	a, err := auth.NewAccountSessions(store(t), time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TC-989-03: the sign-in is built only under keycloak with the doors on.
// In every other combination nothing is built, so /api/auth/signin is
// unavailable, status says ready:false and a gated route answers 401.
func TestConsoleSignInWiring_OnlyUnderKeycloakWithDoors(t *testing.T) {
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{identityModeOff, identityModeMock, identityModeKeycloak} {
		for _, doorsOn := range []bool{false, true} {
			svc, sessions := consoleAuth(t)
			me, err := wireMe(sessions, accountStore(t))
			if err != nil {
				t.Fatal(err)
			}
			w, err := consoleSignInWiring(t.Context(), consoleSignInDeps{mode: mode, doorsOn: doorsOn, table: table, host: "ci.local",
				client: idclient.Disabled{Kind: idclient.ErrDisabled}, session: &recordingAdmin{}, ready: readyNow{},
				sessions: sessions, me: me, identity: sessionsEnder(), firstRun: notFirstRun{}, claimer: noClaimer{}, observer: noObserver{},
				accounts: fakeSignInAccounts(), clock: syncedClock{}, name: upName(), now: time.Now, log: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatalf("%s doors=%v: %v", mode, doorsOn, err)
			}
			built := mode == identityModeKeycloak && doorsOn
			if (w.signIn != nil) != built || (w.sink != nil) != built || (w.resetHome != nil) != built || (w.appResetDone() != nil) != built {
				t.Errorf("%s doors=%v: built sign-in %v sink %v resets %v %v, want %v", mode, doorsOn, w.signIn != nil, w.sink != nil,
					w.resetHome != nil, w.appResetDone() != nil, built)
			}
			w.install(svc)
			mux := http.NewServeMux()
			svc.RegisterRoutes(mux)
			mux.Handle("GET /api/nodes", svc.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })))
			req := func(path string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodGet, "https://ci.local"+path, nil)
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, r)
				return rec
			}
			var st map[string]any
			_ = json.Unmarshal(req("/api/auth/status").Body.Bytes(), &st)
			if st["ready"] != built {
				t.Errorf("%s doors=%v: status ready = %v", mode, doorsOn, st["ready"])
			}
			// TC-1023-13: install sets the built name, so status reads it;
			// with nothing built the key is absent.
			if up, ok := st["signInNameUp"]; ok != built || (built && up != true) {
				t.Errorf("%s doors=%v: status signInNameUp = %v (present %v)", mode, doorsOn, up, ok)
			}
			if !built {
				if loc := req("/api/auth/signin").Header().Get("Location"); loc != "/login?signin=unavailable" {
					t.Errorf("%s doors=%v: signin -> %s", mode, doorsOn, loc)
				}
			}
			// The console's reset return is installed with the sign-in: the
			// disabled client refuses the exchange, so a built one answers
			// reset-failed through ResetDone, and an unbuilt one the same
			// answer from the route itself.
			if loc := req("/api/auth/reset-done?code=c&iss=" + table.Home.Issuer).Header().Get("Location"); loc != "/login?signin=reset-failed" {
				t.Errorf("%s doors=%v: reset-done -> %s", mode, doorsOn, loc)
			}
			if code := req("/api/nodes").Code; code != http.StatusUnauthorized {
				t.Errorf("%s doors=%v: gated route %d", mode, doorsOn, code)
			}
			sinks := w.adminSinks(convergeSinks{admin: []events.AdminSink{nil}})
			if want := 1 + map[bool]int{true: 1, false: 0}[built]; len(sinks.admin) != want {
				t.Errorf("%s doors=%v: %d admin sinks, want %d", mode, doorsOn, len(sinks.admin), want)
			}
		}
	}
	if _, err := consoleSignInWiring(t.Context(), consoleSignInDeps{mode: identityModeKeycloak, doorsOn: true, table: table, host: "ci.local"}); err == nil {
		t.Error("a nil collaborator under keycloak with the doors on was accepted")
	}
}

// TC-989-28 (wiring part): converge is given the console's redirect URI and
// back-channel URL only while the doors are on. TC-992-12 (wiring part): the
// reset clients' redirect URIs and each door's reset start likewise.
func TestConsoleConvergeInputs(t *testing.T) {
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	on := consoleConvergeInputs(true, "ci.local", table, "")
	if !slices.Equal(on.redirectURIs["rasputin-console"], []string{"https://ci.local/api/auth/callback"}) ||
		on.backchannel["rasputin-console"] != "https://127.0.0.1/api/identity/backchannel/rasputin-console" {
		t.Errorf("doors on: %+v", on)
	}
	// TC-319-45 (wiring part): the account client's redirect URI and
	// back-channel URL while the doors are on.
	if !slices.Equal(on.redirectURIs["rasputin-account"], []string{"https://signin.ci.internal/api/auth/callback"}) ||
		on.backchannel["rasputin-account"] != "https://127.0.0.1/api/identity/backchannel/rasputin-account" {
		t.Errorf("doors on, account: %+v", on)
	}
	appReturn := "https://" + table.App.Host + "/api/auth/reset-done"
	if !slices.Equal(on.redirectURIs["rasputin-reset-home"], []string{"https://ci.local/api/auth/reset-done"}) ||
		!slices.Equal(on.redirectURIs["rasputin-reset-app"], []string{appReturn}) ||
		on.resetHome != auth.ResetStartURL(table.Home, "rasputin-reset-home", "https://ci.local/api/auth/reset-done") ||
		on.resetApp != auth.ResetStartURL(table.App, "rasputin-reset-app", appReturn) {
		t.Errorf("doors on, resets: %+v", on)
	}
	for _, off := range []consoleInputs{consoleConvergeInputs(false, "ci.local", table, ""), consoleConvergeInputs(true, "", table, "")} {
		if len(off.redirectURIs) != 0 || len(off.backchannel) != 0 || off.redirectURIs == nil || off.backchannel == nil ||
			off.resetHome != "" || off.resetApp != "" {
			t.Errorf("doors off: %+v, want empty maps", off)
		}
	}
}

// The ender ends an identity session through the Admin API by its id.
func TestSidEnder(t *testing.T) {
	a := &recordingAdmin{}
	if err := (sidEnder{session: a}).EndSession(t.Context(), "sid/1"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.calls, []string{"DELETE /admin/realms/rasputin/sessions/sid%2F1"}) {
		t.Errorf("calls %v", a.calls)
	}
	if err := (sidEnder{session: a}).EndSession(t.Context(), ""); err == nil {
		t.Error("an empty sid was sent")
	}
}

// sessionsEnder is #991's ender over an Admin API that records.
func sessionsEnder() sessions.Ender { return sessions.Ender{Admin: &recordingAdmin{}} }

// askedState is a signinNameState that answers state and records the time
// it was asked with.
type askedState struct {
	state string
	asked []time.Time
}

func (a *askedState) MetricState(now time.Time) (string, bool) {
	a.asked = append(a.asked, now)
	return a.state, true
}

// TC-1023-13 (the adapter): the name is up only while the responder says
// signinname.StateOK at the injected clock's time; a typed nil responder,
// a nil state, a conflict and an unpublished name read down.
func TestSigninNamePublished(t *testing.T) {
	at := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return at }
	var none *signinname.Responder
	if (signinNamePublished{state: none, now: clock}).Published() {
		t.Error("a typed nil responder reads published")
	}
	if (signinNamePublished{now: clock}).Published() {
		t.Error("a nil state reads published")
	}
	for state, want := range map[string]bool{
		string(signinname.StateConflict):    false,
		string(signinname.StateUnpublished): false,
		"":                                  false,
		string(signinname.StateOK):          true,
	} {
		a := &askedState{state: state}
		if got := (signinNamePublished{state: a, now: clock}).Published(); got != want {
			t.Errorf("state %q: published %v, want %v", state, got, want)
		}
		if !slices.Equal(a.asked, []time.Time{at}) {
			t.Errorf("state %q: asked at %v, want once at the clock's %v", state, a.asked, at)
		}
	}
}

// upName is the sign-in name's adapter over a state that reads published.
func upName() signinNamePublished {
	return signinNamePublished{state: &askedState{state: string(signinname.StateOK)}, now: time.Now}
}

// TC-1023-13 (the wiring): under keycloak with the doors on, a nil name is
// refused; with the doors off nothing is built and no error is returned.
func TestConsoleSignInWiring_TC1023_13_RefusesNilName(t *testing.T) {
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	for _, doorsOn := range []bool{true, false} {
		_, sessions := consoleAuth(t)
		me, err := wireMe(sessions, accountStore(t))
		if err != nil {
			t.Fatal(err)
		}
		w, err := consoleSignInWiring(t.Context(), consoleSignInDeps{mode: identityModeKeycloak, doorsOn: doorsOn, table: table, host: "ci.local",
			client: idclient.Disabled{Kind: idclient.ErrDisabled}, session: &recordingAdmin{}, ready: readyNow{},
			sessions: sessions, me: me, identity: sessionsEnder(), firstRun: notFirstRun{}, claimer: noClaimer{}, observer: noObserver{},
			accounts: fakeSignInAccounts(), clock: syncedClock{}, now: time.Now, log: slog.New(slog.DiscardHandler)})
		if doorsOn && err == nil {
			t.Error("a nil name under keycloak with the doors on was accepted")
		}
		if !doorsOn && (err != nil || w.signIn != nil) {
			t.Errorf("doors off: built %v, err %v; want nothing and no error", w.signIn != nil, err)
		}
	}
}

// discardRecorder takes every audit record and keeps none: the auth service's
// signout records are not what these tests read.
type discardRecorder struct{}

func (discardRecorder) Record(context.Context, audit.Record) error { return nil }
