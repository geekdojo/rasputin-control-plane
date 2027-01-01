package main

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalog"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
)

// noAppSecretDeletes is an apps.AppSecretDeleter this test never reaches: it
// only registers the sagas, it runs none of them.
type noAppSecretDeletes struct{}

func (noAppSecretDeletes) Delete(context.Context, secrets.Actor, secrets.Ref) error { return nil }
func (noAppSecretDeletes) DestroyKey(context.Context, secrets.Actor, secrets.Ref) error {
	return nil
}

// The four push-family app sagas register through main's helper with the
// app-identity switch it builds off (geekdojo/geekdojo-brain#1080), and none of
// their constructors refuses that wiring: the api comes up with all four. The
// switch being off is what each constructor is handed here; that the zero value
// sends the agent what it always has is TC-1080-01's golden, in the apps
// package.
func TestRegisterAppPushWorkflows_RegistersTheFourWithTheSwitchOff(t *testing.T) {
	log, _ := logkittest.New()
	_, hkdf := loadAppSecrets(t.Context(), log, func(code int) { t.Fatalf("loadAppSecrets exited %d", code) }, t.TempDir())

	var kinds []string
	register := func(w jobs.Workflow) { kinds = append(kinds, w.Kind) }
	must := func(w jobs.Workflow, err error) jobs.Workflow {
		if err != nil {
			t.Fatalf("a push-family constructor refused main's wiring: %v", err)
		}
		return w
	}
	registerAppPushWorkflows(register, must, appPushDeps{
		Apps:       openAppsStore(t),
		Stash:      apps.NewComposeStash(),
		Secrets:    hkdf,
		SecretDeps: apps.DeleteSecretsDeps{Secrets: noAppSecretDeletes{}, Store: appStoreState{}, Log: log},
		Platform:   mainPlatformValues(t),
		SSO:        mainSSO(t, identityModeOff, nil).clients,
	})

	slices.Sort(kinds)
	want := []string{"app.deploy", "app.edit", "app.revert", "app.sso", "app.upgrade"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("registered %v, want %v", kinds, want)
	}
}

// TC-1081-05: main's app-identity switch grants nothing, with the
// controlplane CA loaded and without it (F-1081-05: the issuer is built
// either way), so no embedded catalog tile is issued a relay socket; the push
// sagas, the delete saga and the relay endpoint all accept the wiring.
func TestNewAppIdentity_ShippedWiringGrantsNothing(t *testing.T) {
	log, _ := logkittest.New()
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	inv, err := inventory.OpenStore(t.Context(), filepath.Join(t.TempDir(), "inv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inv.Close() })
	_, hkdf := loadAppSecrets(t.Context(), log, func(code int) { t.Fatalf("loadAppSecrets exited %d", code) }, t.TempDir())
	store := openAppsStore(t)
	deps := apps.DeleteSecretsDeps{Secrets: noAppSecretDeletes{}, Store: appStoreState{}, Log: log}

	for name, ca := range map[string]*tlsca.CA{
		"with a CA": tlscatest.Controlplane(t, filepath.Join(t.TempDir(), "trust")),
		"no CA":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			identity, err := newAppIdentity(ca, nc, inv)
			if err != nil {
				t.Fatalf("newAppIdentity: %v", err)
			}
			if identity.Any() {
				t.Error("the shipped grant list grants a tile")
			}
			for _, tile := range catalog.MustLoad().All() {
				if identity.Granted(&apps.App{ID: "01J9ZK3Q0M8X7Y6W5V4T3S2R1A", SourceTile: tile.ID}) {
					t.Errorf("tile %s is granted", tile.ID)
				}
			}
			must := func(w jobs.Workflow, err error) jobs.Workflow {
				if err != nil {
					t.Fatalf("a constructor refused main's wiring: %v", err)
				}
				return w
			}
			registerAppPushWorkflows(func(jobs.Workflow) {}, must, appPushDeps{
				Apps: store, Stash: apps.NewComposeStash(), Secrets: hkdf, SecretDeps: deps, Identity: identity,
				Platform: mainPlatformValues(t), SSO: mainSSO(t, identityModeOff, store).clients,
			})
			w := must(apps.DeleteWorkflow(store, inv, nc, nil, deps, identity, mainSSO(t, identityModeOff, store).clients))
			// stop, teardown_leaf, teardown_sso_client (#1027), remove,
			// destroy_secrets: the relay teardown runs inside teardown_leaf.
			if len(w.Steps) != 5 {
				t.Errorf("the delete saga has %d steps, want its five", len(w.Steps))
			}
			sub, err := wireAppRelay(nc, store, identity, noRuntimeSecrets{}, noTokens{}, log, func() string { return "cid" })
			if err != nil {
				t.Fatalf("wireAppRelay: %v", err)
			}
			_ = sub.Unsubscribe()
		})
	}
}

// noTokens is an apprelay.TokenIssuer this test never reaches.
type noTokens struct{}

func (noTokens) Issue(context.Context, *apps.App) (ghapp.Issued, error) { return ghapp.Issued{}, nil }

// noRuntimeSecrets is an apprelay.RuntimeSecrets this test never reaches.
type noRuntimeSecrets struct{}

func (noRuntimeSecrets) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	return secrets.Secret{}, nil
}
func (noRuntimeSecrets) Create(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, nil
}
func (noRuntimeSecrets) Replace(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, nil
}
func (noRuntimeSecrets) Delete(context.Context, secrets.Actor, secrets.Ref) error    { return nil }
func (noRuntimeSecrets) CreateKey(context.Context, secrets.Actor, secrets.Ref) error { return nil }
func (noRuntimeSecrets) Encrypt(context.Context, secrets.Actor, secrets.Ref, secret.Value) (secret.Value, error) {
	return secret.Value{}, nil
}
func (noRuntimeSecrets) Decrypt(context.Context, secrets.Actor, secrets.Ref, secret.Value) (secret.Value, error) {
	return secret.Value{}, nil
}
func (noRuntimeSecrets) DestroyKey(context.Context, secrets.Actor, secrets.Ref) error { return nil }

// mainPlatformValues is main's platform values for cluster c1 with the doors
// on and a fresh controlplane CA.
func mainPlatformValues(t *testing.T) *apps.PlatformValues {
	t.Helper()
	table, err := doors.New("c1")
	if err != nil {
		t.Fatal(err)
	}
	p, err := newPlatformValues(true, table, "c1", tlscatest.Controlplane(t, filepath.Join(t.TempDir(), "trust")))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// geekdojo/geekdojo-brain#1026: main's platform values take the app door's
// issuer while the doors are on and none while they are off, the app's
// tailnet name even when it is LAN-exposed, and the controlplane CA; without
// that CA the wiring is refused.
func TestNewPlatformValues_MainWiring(t *testing.T) {
	table, err := doors.New("c1")
	if err != nil {
		t.Fatal(err)
	}
	ca := tlscatest.Controlplane(t, filepath.Join(t.TempDir(), "trust"))
	app := &apps.App{ID: "01J9ZK3Q0M8X7Y6W5V4T3S2R1A", Name: "vault", ExposeLAN: true, SSO: &tileschema.SSO{}}

	on, err := newPlatformValues(true, table, "c1", ca)
	if err != nil {
		t.Fatal(err)
	}
	env, err := on.For(app)
	if err != nil {
		t.Fatal(err)
	}
	tailnet, _ := mesh.AppRouteHosts("c1", "vault", true)
	if env[tileschema.PlatformIssuerKey] != table.App.Issuer || env[tileschema.PlatformAppURLKey] != "https://"+tailnet ||
		env[tileschema.PlatformCAPEMKey] != string(ca.CertPEM) {
		t.Errorf("values %v; want the app door's issuer, the tailnet name and the CA", env)
	}
	if on.CAFingerprint() != proto.TrustFingerprint(ca.CertPEM) {
		t.Error("the fingerprint is not the controlplane CA's")
	}

	off, err := newPlatformValues(false, table, "c1", ca)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.For(app); err == nil {
		t.Error("doors off: a sign-in app got platform values")
	}
	if _, err := newPlatformValues(true, table, "c1", nil); err == nil {
		t.Error("no controlplane CA: the wiring was accepted")
	}
}
