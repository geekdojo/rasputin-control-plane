package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// netFakeRunner is the radius fake runner with a person's submit, which
// these cases never reach.
type netFakeRunner struct{ radiusFakeRunner }

func (*netFakeRunner) SubmitFor(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
	return nil, errors.New("not here")
}

// netSrv records SetNetworkCredentials.
type netSrv struct {
	got   apipkg.NetworkCredentials
	reads apipkg.NetworkReads
}

func (s *netSrv) SetNetworkCredentials(c apipkg.NetworkCredentials) { s.got = c }

func (s *netSrv) SetNetworkReads(r apipkg.NetworkReads) { s.reads = r }

// netCredFixture is a 9.2-era RADIUS state: enabled, with its
// network-access CA, in one store.
func netCredFixture(t *testing.T, mode, cid string) (networkCredentialDeps, *netFakeRunner) {
	t.Helper()
	dir := t.TempDir()
	store, err := radius.OpenStore(t.Context(), filepath.Join(dir, "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.SetEnabled(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	trust := filepath.Join(dir, "trust")
	if _, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), trust, "home1", tlscatest.Deps()); err != nil {
		t.Fatal(err)
	}
	lists := filepath.Join(dir, "lists")
	if err := os.MkdirAll(lists, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lists, flows.DenylistFile), []byte("listedpassword15\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: refusingAdmin{}, Realm: identityRealm, ConsoleClient: flows.ConsoleClient})
	if err != nil {
		t.Fatal(err)
	}
	r := &netFakeRunner{}
	signOff := testDisconnector(t, store)
	if mode != identityModeKeycloak {
		signOff = nil
	}
	return networkCredentialDeps{mode: mode, admin: radiusFakeAdmin{}, users: users, fresh: accounts.NewFresh(), lock: &sync.Mutex{},
		signOff: signOff,
		store:   store, listDir: lists, trustDir: trust, clusterID: cid, caDeps: tlscatest.Deps(),
		cpCA: tlscatest.Controlplane(t, filepath.Join(dir, "cp")), runner: r, rand: rand.Reader, now: time.Now,
		log: slog.New(slog.DiscardHandler)}, r
}

// TC-1044-25: upgrading from 9.2. Under keycloak the credentials register
// their four workflows beside RADIUS's five on the one runner, install the
// routes and the two actions, and read the RADIUS state from the one store
// main opened, which wireRadius uses instead of opening its own; outside
// keycloak, or with no cluster id, nothing is wired. The revoker's network
// step is the NetworkHook; and main opens the store once, hands that handle
// to both, and gives the decider a LockedClearer over the one accounts lock.
func TestWireNetworkCredentials_TC1044_25(t *testing.T) {
	for _, tc := range []struct{ mode, cid string }{{identityModeOff, "home1"}, {identityModeMock, "home1"}, {identityModeKeycloak, ""}} {
		d, r := netCredFixture(t, tc.mode, tc.cid)
		w, err := wireNetworkCredentials(t.Context(), d)
		var srv netSrv
		w.install(&srv)
		// TC-1047-41: and no network views either.
		if err != nil || w.creds != nil || len(r.workflows) != 0 || srv.got != nil || srv.reads != nil || w.actions() != nil {
			t.Errorf("mode %q cid %q: wired %v, %v", tc.mode, tc.cid, w.creds != nil, err)
		}
	}
	d, r := netCredFixture(t, identityModeKeycloak, "home1")
	w, err := wireNetworkCredentials(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	// wireRadius on the same runner and the same store: its dbPath is a
	// directory, which would not open, so it must use the handle.
	rw, _ := radiusTestWiring(t, identityModeOff, &radiusFakeSrv{}, nil)
	rw.runner, rw.store, rw.dbPath = &r.radiusFakeRunner, d.store, t.TempDir()
	if err := wireRadius(t.Context(), rw); err != nil {
		t.Fatalf("wireRadius with main's store: %v", err)
	}
	kinds := map[string]bool{}
	for _, wf := range r.workflows {
		kinds[wf.Kind] = true
	}
	for _, k := range []string{accounts.KindSetNetworkPassword, accounts.KindIssueDeviceCertificate, accounts.KindRevokeDeviceCertificate,
		accounts.KindClearNetworkPassword, radius.KindEnable, radius.KindDisable, radius.KindSetPasswordWiFi, radius.KindSetWiFiNames,
		radius.KindConverge, radius.KindDeviceAdd, radius.KindDeviceEdit, radius.KindDeviceRemove} {
		if !kinds[k] || !authz.Known(k) {
			t.Errorf("%s registered %v", k, kinds[k])
		}
	}
	// Nine, and the device registry's three (geekdojo/geekdojo-brain#1045).
	if len(r.workflows) != 12 {
		t.Errorf("%d workflows, want 12", len(r.workflows))
	}
	var srv netSrv
	w.install(&srv)
	if srv.got == nil {
		t.Error("the routes' credentials are not installed")
	}
	// TC-1047-41: the network views are the same credentials.
	if reads, ok := srv.reads.(*radius.Credentials); !ok || reads != w.creds {
		t.Errorf("the network views are %T, want the wired credentials", srv.reads)
	}
	acts := w.actions()
	if len(acts) != 2 || acts[accounts.KindSetNetworkPassword] == nil || acts[accounts.KindIssueDeviceCertificate] == nil {
		t.Errorf("actions %v", acts)
	}
	// The state the check reads is the 9.2 store's: enabled, so join is
	// what decides.
	p := auth.Principal{Sub: "11111111-1111-4111-8111-111111111111"}
	_, err = w.creds.CheckIssue(t.Context(), p, radius.IssueRequest{Platform: radius.PlatformLinux, Name: "x",
		ImportPassword: secret.New([]byte("import-pw-1"))})
	var refused *radius.Refused
	if !errors.As(err, &refused) || refused.Code != radius.CodeNotPermitted ||
		refused.Sentence != "You don't have the join grant, so you can't get a Wi-Fi certificate." {
		t.Errorf("CheckIssue over the 9.2 state: %v, want the join refusal (enabled; the fixture holds gear-read)", err)
	}

	// The accounts' network step.
	ad, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	plain, err := wireAccounts(t.Context(), ad)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := plain.network.(accounts.NoHook); !ok {
		t.Errorf("with no networkHook the step is %T", plain.network)
	}
	if _, err := networkHookFor(radiusFakeAdmin{}, rand.Reader, ad.lock, nil)(nil); err == nil {
		t.Error("TC-1046-26: networkHookFor accepted no Disconnector")
	}
	ad.networkHook = networkHookFor(radiusFakeAdmin{}, rand.Reader, ad.lock, testDisconnector(t, nil))
	hooked, err := wireAccounts(t.Context(), ad)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hooked.network.(*radius.NetworkHook); !ok {
		t.Errorf("the network step is %T, want *radius.NetworkHook", hooked.network)
	}
	hooked.more = acts
	for k := range acts {
		if hooked.actions()[k] == nil {
			t.Errorf("the sign-in's actions lack %s", k)
		}
	}

	mainWiring(t)
}

// mainWiring reads main.go: the RADIUS store is opened once, and that
// handle is the credentials' and wireRadius's; the decider's clearer is a
// LockedClearer over the one accounts lock, which the accounts, their
// network step and the credentials are given too.
func mainWiring(t *testing.T) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	src := func(n ast.Node) string {
		var b bytes.Buffer
		if err := printer.Fprint(&b, fset, n); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	opens := 0
	fields := map[string]map[string]string{} // literal type → field → value
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if src(x.Fun) == "radius.OpenStore" {
				opens++
				if src(x) != "radius.OpenStore(ctx, dbPath)" {
					t.Errorf("the store opens as %s", src(x))
				}
			}
		case *ast.CompositeLit:
			if x.Type == nil {
				return true
			}
			typ := src(x.Type)
			if typ != "radiusWiring" && typ != "networkCredentialDeps" && typ != "accountsDeps" {
				return true
			}
			m := map[string]string{}
			for _, el := range x.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					m[src(kv.Key)] = src(kv.Value)
				}
			}
			fields[typ] = m
		}
		return true
	})
	if opens != 1 {
		t.Errorf("main opens the RADIUS store %d times, want once", opens)
	}
	for typ, want := range map[string]map[string]string{
		"radiusWiring":          {"store": "radiusStore", "clearer": "radius.LockedClearer{Users: acct.users, Lock: accountsLock}", "disconnects": "signOff"},
		"networkCredentialDeps": {"store": "radiusStore", "lock": "accountsLock", "fresh": "acct.fresh", "users": "acct.users", "signOff": "signOff"},
		"accountsDeps":          {"lock": "accountsLock", "networkHook": "networkHookFor(identityW.session, cryptorand.Reader, accountsLock, signOff)"},
	} {
		for k, v := range want {
			if got := fields[typ][k]; got != v {
				t.Errorf("main's %s.%s is %q, want %q", typ, k, got, v)
			}
		}
	}
}
