package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// mainSSO is appSSOWiring as main calls it, over store (a fresh one when
// nil), with the vault in a temporary directory.
func mainSSO(t *testing.T, mode string, store *apps.Store) appSSO {
	t.Helper()
	if store == nil {
		store = openAppsStore(t)
	}
	w, err := appSSOWiring(appSSODeps{mode: mode, dir: t.TempDir(), store: store, secrets: fixedSecret{"s3cret"}, storeState: appStoreState{},
		clusterID: "c1", write: writeAsMe, remove: os.Remove, log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// writeAsMe is the vault's write with the test's own owner: a test is not
// root, so it cannot give a file to the identity service's uid.
func writeAsMe(path string, data []byte, mode os.FileMode, _, _ int) error {
	return atrest.WriteOwnedSecretFile(path, data, mode, os.Getuid(), os.Getgid())
}

// fixedSecret resolves the sign-in secret to v.
type fixedSecret struct{ v string }

func (f fixedSecret) ResolveCompose(_ context.Context, _, compose string) (secret.Value, map[string]secret.Value, error) {
	return secret.New([]byte(compose)), map[string]secret.Value{"RASPUTIN_SECRET_OIDC_CLIENT_SECRET": secret.New([]byte(f.v))}, nil
}

const ssoAppID = "01JQ3K7Z9V2M8X4N6R5T0B1C2D"

// recordedApp adds an app whose tile signs in with a client of kind, and
// records its client as record.
func recordedApp(t *testing.T, store *apps.Store, id, kind, record string) {
	t.Helper()
	sso := &tileschema.SSO{Delivery: "env", Client: kind, URLs: "single", RedirectPaths: []string{"/cb"}, AccountKey: "sub"}
	if err := store.Create(t.Context(), &apps.App{ID: id, Name: "app-" + id[len(id)-4:], ComposeYAML: "services: {}", TargetNode: "n", SSO: sso}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSSOClient(t.Context(), id, record); err != nil {
		t.Fatal(err)
	}
}

// TC-1027-18: the identity monitor reads apps-paused from PausedFact, the
// fact main passes as AppsPaused: one vault-backed client whose record is a
// hash and which is not materialized makes the state apps-paused, with one
// identity:apps-paused alert and Ready nil; once materialized the state is
// ready; a public client, or a pending or removing record, never pauses; a
// store read error reads as paused. identityStateWiring refuses a nil fact
// under keycloak.
func TestAppsPaused_TC1027_18(t *testing.T) {
	store := openAppsStore(t)
	hash := flows.RenderAppClient(flows.AppClient{ClientID: "x"}).Hash()
	recordedApp(t, store, ssoAppID, "confidential", hash)
	w := mainSSO(t, identityModeKeycloak, store)
	mon := pausedMonitor(t, w.clients.PausedFact)
	if st, _ := mon.State(t.Context()); st != identitystate.AppsPaused {
		t.Fatalf("state %s, want apps-paused", st)
	}
	if err := mon.Ready(t.Context()); err != nil {
		t.Errorf("Ready = %v, want nil while only apps are paused", err)
	}
	alerts := mon.Alerts(t.Context(), time.Now())
	if len(alerts) != 1 || alerts[0].ID != "identity:apps-paused" {
		t.Errorf("alerts = %+v, want one identity:apps-paused", alerts)
	}
	if err := w.clients.Materialize(t.Context(), ssoAppID); err != nil {
		t.Fatal(err)
	}
	if st, _ := mon.State(t.Context()); st != identitystate.Ready {
		t.Errorf("state %s after materializing, want ready", st)
	}

	for _, c := range []struct{ kind, record string }{
		{"public", hash}, {"confidential", apps.SSOClientPending}, {"confidential", apps.SSOClientRemoving},
	} {
		s := openAppsStore(t)
		recordedApp(t, s, ssoAppID, c.kind, c.record)
		if paused, err := mainSSO(t, identityModeKeycloak, s).clients.PausedFact(t.Context()); paused || err != nil {
			t.Errorf("%s client with record %q: paused %t, %v", c.kind, c.record, paused, err)
		}
	}
	closed := openAppsStore(t)
	cw := mainSSO(t, identityModeKeycloak, closed)
	_ = closed.Close()
	if paused, err := cw.clients.PausedFact(t.Context()); !paused || err == nil {
		t.Errorf("a store read error: paused %t, %v; want paused with the error", paused, err)
	}

	d := identityDeps(t, identityModeKeycloak, &identityCounts{})
	d.appsPaused = nil
	if _, err := identityStateWiring(d); err == nil {
		t.Error("identityStateWiring accepted a nil apps-paused fact under keycloak")
	}
}

// pausedMonitor is an identity monitor whose every fact but apps-paused is
// healthy.
func pausedMonitor(t *testing.T, appsPaused identitystate.Fact) *identitystate.Monitor {
	t.Helper()
	r := newRestoredDB(t, false)
	r.setBoot("boot-n")
	mon, err := identitystate.New(identitystate.Deps{
		Units:       fixedUnits,
		Exits:       func(context.Context) (identitystate.ExitDir, error) { return identitystate.ExitDir{}, nil },
		RemoveExit:  func(context.Context, string) error { return nil },
		Health:      upHealth{},
		Ledger:      r.ledger,
		ReadRecords: func(context.Context) {},
		StartHold:   func(context.Context) (identitystate.StartHold, error) { return identitystate.StartHold{}, nil },
		Marker:      func(context.Context) (string, error) { return "26.8.2", nil },
		Settings:    r.settings,
		JobRunning:  func(context.Context, string) (bool, error) { return false, nil },
		Blank:       r.guard.Blank, AppsPaused: appsPaused, HistoryBehind: identityFactAbsent,
		Features:      func(context.Context, string) (bool, error) { return false, nil },
		RealmReplaced: r.guard.RealmReplaced,
		Now:           time.Now, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return mon
}

// TC-1027-17 (wiring): the door policy's AppClients is the sign-in client
// service, no longer NoAppClients.
func TestDoorPolicy_AppClientsAreTheSSOClients_TC1027_17(t *testing.T) {
	w := mainSSO(t, identityModeKeycloak, nil)
	if got := doorPolicyDeps(doorMountDeps{appClients: w.clients}).AppClients; got != any(w.clients) {
		t.Errorf("AppClients = %T, want the SSOClients", got)
	}
}

// TC-1027-19: on the store's first ready reading MaterializeAll writes every
// recorded vault-backed client's entry, 0400 with the exact bytes, and the
// pause lifts; with no store it runs once at start.
func TestMaterializeOnStoreReady_TC1027_19(t *testing.T) {
	store := openAppsStore(t)
	hash := flows.RenderAppClient(flows.AppClient{ClientID: "x"}).Hash()
	recordedApp(t, store, ssoAppID, "confidential", hash)
	dir := t.TempDir()
	w, err := appSSOWiring(appSSODeps{mode: identityModeKeycloak, dir: dir, store: store, secrets: fixedSecret{"s3cret"}, storeState: appStoreState{},
		clusterID: "c1", write: writeAsMe, remove: os.Remove, log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	first := &heldFirstReady{}
	w.materializeOnStoreReady(t.Context(), first)
	if paused, _ := w.clients.PausedFact(t.Context()); !paused {
		t.Fatal("not paused before the store's first ready reading")
	}
	first.fire(t.Context())
	path := filepath.Join(dir, identityRealm+"_app-"+ssoAppID+"-oidc")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "s3cret" || info.Mode().Perm() != 0o400 {
		t.Errorf("entry %q mode %v", b, info.Mode().Perm())
	}
	if paused, _ := w.clients.PausedFact(t.Context()); paused {
		t.Error("still paused after the first ready reading")
	}

	// No store: once, now.
	w2, err := appSSOWiring(appSSODeps{mode: identityModeKeycloak, dir: t.TempDir(), store: store, secrets: fixedSecret{"s3cret"}, storeState: appStoreState{},
		clusterID: "c1", write: writeAsMe, remove: os.Remove, log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	w2.materializeOnStoreReady(t.Context(), nil)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if paused, _ := w2.clients.PausedFact(t.Context()); !paused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("with no store, start's materialization never ran within 10s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// heldFirstReady holds the first-ready callback until fire runs it, inline.
type heldFirstReady struct{ fn func(context.Context) }

func (h *heldFirstReady) OnFirstReady(_ context.Context, fn func(context.Context)) { h.fn = fn }
func (h *heldFirstReady) fire(ctx context.Context)                                 { h.fn(ctx) }

// The late-bound identity side reads not ready until bind, and every write
// through it refuses; outside keycloak there is none and no sweep.
func TestSSOIdentityLate_UnboundIsNotReady(t *testing.T) {
	l := &ssoIdentityLate{}
	if err := l.Ready(t.Context()); !errors.Is(err, errIdentityNotStarted) {
		t.Errorf("Ready = %v", err)
	}
	if _, err := l.EnsureAppClient(t.Context(), flows.AppClient{}); !errors.Is(err, errIdentityNotStarted) {
		t.Errorf("Ensure = %v", err)
	}
	if err := l.RemoveAppClient(t.Context(), "app-x"); !errors.Is(err, errIdentityNotStarted) {
		t.Errorf("Remove = %v", err)
	}
	if _, _, err := l.Lagging(t.Context()); !errors.Is(err, errIdentityNotStarted) {
		t.Errorf("Lagging = %v", err)
	}
	if l.Generation() != 0 {
		t.Error("Generation before bind")
	}
	off := mainSSO(t, identityModeOff, nil)
	if off.late != nil {
		t.Error("an identity side outside keycloak")
	}
	if wf, e, err := off.bindIdentity(identityConverge{}, nil, nil, nil); wf != nil || e != nil || err != nil {
		t.Errorf("bindIdentity outside keycloak = %v %v %v", wf, e, err)
	}
}

// TC-1027-23 (wiring): converge's inputs carry the app bindings, and their
// read error fails the inputs, so converge writes nothing.
func TestConvergeInputs_AppBindings_TC1027_23(t *testing.T) {
	st, err := identityStateWiring(identityDeps(t, identityModeKeycloak, &identityCounts{}))
	if err != nil {
		t.Fatal(err)
	}
	d := convergeDeps(t, identityModeKeycloak, &st)
	d.appBindings = func(context.Context) (map[string]flows.Variant, error) {
		return map[string]flows.Variant{"app-" + ssoAppID: flows.AppClients}, nil
	}
	in, err := d.inputs(func(context.Context) bool { return true })(t.Context())
	if err != nil || in.AppBindings["app-"+ssoAppID] != flows.AppClients || len(in.AppBindings) != 1 {
		t.Errorf("inputs %v, %v", in.AppBindings, err)
	}
	d.appBindings = func(context.Context) (map[string]flows.Variant, error) { return nil, errors.New("apps db locked") }
	if _, err := d.inputs(func(context.Context) bool { return true })(t.Context()); err == nil {
		t.Error("an app bindings read error did not fail the inputs")
	}
}
