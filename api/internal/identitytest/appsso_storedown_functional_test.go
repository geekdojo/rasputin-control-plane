package identitytest

// TS-33 (TC-1027-20): an app's sign-in with the secret store stopped,
// against the real pinned Keycloak, PostgreSQL and OpenBao
// (geekdojo/geekdojo-brain#1027, Identity 7.3). The app's client is written
// by the real apps.SSOClients sweep, its secret resolved through the deploy
// family's store chain (StoreSource behind the operator-secret gate and the
// store-readiness gate) and written into the Env's file vault. A second
// SSOClients over a fresh vault, with the vault file gone, stands for the
// api after a reboot: with the store stopped its materialization fails, so
// the app door it looks clients up through pauses the app's sign-in while
// console sign-in still completes; once the store is back, materialization
// writes the file and a real code exchange succeeds.
//
// It skips without RASPUTIN_IDENTITY_HOME or RASPUTIN_SECRETSTORE_BIN, and
// fails instead under either harness's =required switch, as CI's backend
// job sets both.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/appsecret"
	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/vault"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storepolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storesession"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storestate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storeswitch"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstoretest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The secret store harness's switches (secretstoretest's own names).
const (
	ts33StoreBinEnv    = "RASPUTIN_SECRETSTORE_BIN"
	ts33StoreSwitchEnv = "RASPUTIN_SECRETSTORE_FUNCTIONAL"
	// ts33StoreCallTimeout bounds one store call on loopback; it decides no
	// state, and keeps a call to the stopped store short.
	ts33StoreCallTimeout = 3 * time.Second
	ts33AppID            = "01JQ3K7Z9V2M8X4N6R5T0B1C2E"
	// ts33Sentence is the app door's paused sentence (policy's
	// sentenceAppsPaused), as a person reads it.
	ts33Sentence = "Signing in to this app is paused while the cluster's secret store is unavailable."
)

func TestAppSSO_TS33_StoreStopped(t *testing.T) {
	bin := os.Getenv(ts33StoreBinEnv)
	if bin == "" {
		functest.SkipOrFail(t, ts33StoreSwitchEnv, "%s is not set, so there is no secret store binary to run", ts33StoreBinEnv)
		return
	}
	if _, err := os.Stat(bin); err != nil {
		functest.SkipOrFail(t, ts33StoreSwitchEnv, "%s=%s: no secret store binary there: %v", ts33StoreBinEnv, bin, err)
		return
	}
	p := NewPackage(func() (Config, error) {
		c, err := ConfigFromEnv()
		c.DoorMode = true
		return c, err
	})
	if !p.RequireTheme(t) {
		return
	}
	env := p.Env(t)
	if env == nil {
		return
	}
	t.Cleanup(func() {
		if err := env.Close(context.Background()); err != nil {
			t.Errorf("identitytest: teardown proof failed: %v", err)
		}
	})
	importBaseline(t, env)
	r := newRulesRig(t, env)
	clientID := flows.AppClientID(ts33AppID)
	r.setUpRules(t)
	m, err := migrations.New(migrations.Deps{Admin: r.session, Realm: baselineRealm, Lock: r.lock, All: migrations.All,
		Rand: env.h.cfg.Rand, Now: time.Now, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Run(t.Context()); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	st := ts33Store(t, bin)
	appStore, err := apps.OpenStore(t.Context(), filepath.Join(t.TempDir(), "apps.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = appStore.Close() })
	src := ts33Source(t, st, appStore)
	if err := appStore.Create(t.Context(), &apps.App{ID: ts33AppID, Name: "ts33", ComposeYAML: "services: {}\n", TargetNode: "n1",
		SSO: &tileschema.SSO{Delivery: "env", Client: "confidential", URLs: "request", RedirectPaths: []string{callbackPath},
			Scopes: []string{"openid", "email", "profile"}, Role: &tileschema.SSORole{Claim: "role", Shape: "string"}, AccountKey: "sub"},
		CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	newVault := func() *vault.Vault {
		v, err := vault.New(vault.Deps{Dir: env.VaultDir(), Realm: baselineRealm, UID: os.Getuid(), GID: os.Getgid(),
			Write: atrest.WriteOwnedSecretFile, Remove: os.Remove, Log: env.log})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	newSSO := func(v *vault.Vault) *apps.SSOClients {
		s, err := apps.NewSSOClients(apps.SSODeps{Store: appStore, Vault: v, Secrets: src, StoreState: ts33StoreState{},
			RouteHosts: func(string, bool) []string { return []string{AppSiteHost} },
			Clients:    r.conv, Ready: doorReady{}, Migrated: m, GroupApps: noGroupApps1205{}, Log: env.log})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// The deploy: the sweep writes the client and its vault file through
	// the real chain, with the store up.
	first := newVault()
	ran, err := newSSO(first).SSOConvergeWorkflow().Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "ts33-sweep"})
	if err != nil || string(ran) != `{"failed":0,"ok":1}` {
		t.Fatalf("the sweep: %s, %v", ran, err)
	}
	// Once the sweep has written the client and its record holds the hash,
	// the client is bound to the gated app-client flow, as main's
	// AppBindings binds only an app whose record is a hash: a binding for a
	// client the identity service does not hold is drift no write repairs.
	// A copy: the rig's map is the package's.
	r.setInputs(func(in *converge.Inputs) {
		b := maps.Clone(in.AppBindings)
		b[clientID] = flows.AppClients
		in.AppBindings = b
	})
	if _, err := r.conv.Run(t.Context()); err != nil || r.conv.State() != converge.Intact {
		t.Fatalf("converge with the app client bound: %v, %s", err, r.conv.State())
	}
	vaultFile := filepath.Join(env.VaultDir(), baselineRealm+"_app-"+ts33AppID+"-oidc")
	// A reboot: the tmpfs vault is empty, and the api is a fresh process
	// with a fresh vault.
	if err := first.Remove(ts33AppID); err != nil {
		t.Fatal(err)
	}
	sso := newSSO(newVault())
	sites := r.ts33Door(t, sso, nil)
	person := r.account(t, "ts33-person", map[string][]string{"rasputin_app_role": {"user"}})
	appAuth := "https://" + sites.Table.App.Host + "/realms/rasputin/protocol/openid-connect/auth?" +
		doorAuthQuery(clientID, AppSiteHost, map[string]string{"scope": "openid email profile"})

	if err := st.Stop(t.Context()); err != nil {
		t.Fatalf("stop the store: %v", err)
	}
	t.Run("TC-1027-20 store stopped: console signs in, the app is paused", func(t *testing.T) {
		sso.MaterializeAll(t.Context())
		if paused, err := sso.PausedFact(t.Context()); err != nil || !paused {
			t.Errorf("PausedFact = %t, %v; want paused", paused, err)
		}
		if _, err := os.Stat(vaultFile); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a vault file was written with the store stopped: %v", err)
		}
		g := r.ts33Client(t, sites)
		console := "https://" + sites.Table.Home.Host + "/realms/rasputin/protocol/openid-connect/auth?" + doorAuthQuery(baselineConsole, ConsoleHost, nil)
		g.signIn(console, person.name, person.pw).code(t)
		a := g.send(http.MethodGet, appAuth, nil, nil)
		body := string(a.body)
		if a.status != http.StatusServiceUnavailable ||
			(!strings.Contains(body, ts33Sentence) && !strings.Contains(body, strings.ReplaceAll(ts33Sentence, "'", "&#39;"))) {
			t.Errorf("the app's sign-in with the store stopped answered %d %.300q; want 503 with the paused sentence", a.status, body)
		}
		tok := g.send(http.MethodPost, "https://"+sites.Table.App.Host+"/realms/rasputin/protocol/openid-connect/token",
			url.Values{"grant_type": {"authorization_code"}, "code": {"no-such-code"}, "client_id": {clientID}}, nil)
		if tok.status != http.StatusServiceUnavailable {
			t.Errorf("the app's token request with the store stopped answered %d, want 503", tok.status)
		}
	})

	if err := st.Restart(t.Context()); err != nil {
		t.Fatalf("restart the store: %v", err)
	}
	t.Run("TC-1027-20 store restarted: materialized, a real code exchange succeeds", func(t *testing.T) {
		sso.MaterializeAll(t.Context())
		if paused, err := sso.PausedFact(t.Context()); err != nil || paused {
			t.Fatalf("PausedFact = %t, %v; want not paused", paused, err)
		}
		info, err := os.Stat(vaultFile)
		if err != nil || info.Mode().Perm() != 0o400 {
			t.Fatalf("vault file: %v %v", info, err)
		}
		sec, err := os.ReadFile(vaultFile)
		if err != nil || len(sec) == 0 {
			t.Fatalf("read the vault file: %v", err)
		}
		g := r.ts33Client(t, sites)
		code := g.signIn(appAuth, person.name, person.pw).code(t)
		ans := g.send(http.MethodPost, "https://"+sites.Table.App.Host+"/realms/rasputin/protocol/openid-connect/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
			"client_secret": {string(sec)}, "redirect_uri": {callbackOn(AppSiteHost)}, "code_verifier": {doorPKCE}}, nil)
		var out struct {
			IDToken string `json:"id_token"`
		}
		if ans.status != http.StatusOK || json.Unmarshal(ans.body, &out) != nil || out.IDToken == "" {
			t.Errorf("the code exchange after the restart answered %d", ans.status)
		}
	})
}

// ts33Store starts the real pinned store under the shipped rasputin-api
// policy.
func ts33Store(t *testing.T, bin string) *secretstoretest.Store {
	t.Helper()
	apiPolicy, err := storepolicy.Text(storepolicy.APIPolicy)
	if err != nil {
		t.Fatal(err)
	}
	h, err := secretstoretest.New(secretstoretest.Config{BinaryPath: bin, TempParent: t.TempDir(),
		Logger: slog.New(slog.DiscardHandler), Now: time.Now, Rand: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	st, err := h.StartWith(t.Context(), secretstoretest.Bootstrap{Mount: storepolicy.Mount, Roles: []secretstoretest.Role{
		{Name: storepolicy.APIPolicy, Policy: storepolicy.APIPolicy, PolicyText: apiPolicy},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(context.Background()); err != nil {
			t.Errorf("close the store: %v", err)
		}
	})
	return st
}

// ts33Source is the deploy family's secret source as main wires it: the
// store-readiness gate around the operator-secret gate around StoreSource,
// over the real client, monitor, session, repository and secrets service.
func ts33Source(t *testing.T, st *secretstoretest.Store, appStore *apps.Store) apps.SecretSource {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	tc, err := st.ClientTLSFor(storepolicy.APIPolicy)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := url.Parse(st.URL())
	if err != nil {
		t.Fatal(err)
	}
	client, err := secretstore.New(secretstore.Config{Addr: addr, TLS: tc, CallTimeout: ts33StoreCallTimeout, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	monitor, err := storestate.New(storestate.Deps{Store: client, Now: time.Now, Log: log,
		JobRunning: func(context.Context, string) (bool, error) { return false, nil },
		Blank:      func(context.Context) (bool, error) { return false, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := storestate.NewObservedStore(client, monitor)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := storesession.New(storesession.Config{Role: storepolicy.APIPolicy, Login: client, Store: observed, Observer: monitor, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	repo, err := secrets.NewRepository(sess)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := setup.OpenStore(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = settings.Close() })
	sw, err := storeswitch.New(storeswitch.Deps{Settings: settings, Now: time.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	nodes := ts33Apps{s: appStore}
	svc, err := secrets.NewService(secrets.Deps{Repo: repo, Transit: secretstoretest.NoTransit{}, Apps: nodes, Switch: sw, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, appsecret.SeedLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	seed, err := appsecret.NewSeed(key, appsecret.DerivationVersion)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := appsecret.NewStoreSource(appsecret.StoreSourceDeps{Secrets: svc, Apps: nodes, Refs: appStore, Seed: seed, Operator: nodes, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	opGate, err := apps.NewOperatorSecretGate(apps.OperatorSecretGateDeps{Next: inner, Apps: appStore, Secrets: svc, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := storestate.NewGate(opGate, monitor, log)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

// ts33Apps is the apps table as the secrets service and StoreSource read
// it, as main's appTargetNodes and appOperatorSecrets are.
type ts33Apps struct{ s *apps.Store }

func (a ts33Apps) TargetNode(ctx context.Context, appID string) (string, bool, error) {
	app, err := a.s.Get(ctx, appID)
	if err != nil || app == nil {
		return "", false, err
	}
	return app.TargetNode, true, nil
}

func (a ts33Apps) OperatorSecrets(ctx context.Context, appID string) ([]tileschema.OperatorSecret, error) {
	app, err := a.s.Get(ctx, appID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, errors.New("the app does not exist")
	}
	return app.OperatorSecrets, nil
}

// ts33Door serves a second pair of sign-in doors over the rig's realm,
// throttle, drainer and converger, whose app clients are looked up through
// lookup, as main's doorPolicyDeps wires SSOClients, and whose app clients'
// code exchanges are reported to exchanges (nil reports none). Its sites
// close with the Env.
func (r *rulesRig) ts33Door(t *testing.T, lookup policy.AppClients, exchanges policy.Exchanges) *DoorSites {
	t.Helper()
	table, err := doors.New(DoorClusterID)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.New(policy.Deps{Table: table, Readiness: doorReady{}, Throttle: r.th, AppClients: lookup,
		Actions: r.actions, Network: doorNetwork{}, Waiting: doorWaiting{}, Removed: noRemovedNames{}, Emails: noEmails{}, Now: time.Now, Bindings: r.conv, Exchanges: exchanges})
	if err != nil {
		t.Fatal(err)
	}
	theme := r.env.h.cfg.ThemeDir
	raw, err := os.ReadFile(filepath.Join(theme, "resource-allowlist.json"))
	if err != nil {
		t.Fatal(err)
	}
	allow, err := door.ParseAllowlist(raw)
	if err != nil {
		t.Fatal(err)
	}
	assets, err := door.ThemeAssets(theme, allow)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := r.env.DoorTransport()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.CloseIdleConnections)
	home, app, err := door.Build(table, door.Shared{
		ConsoleOrigin: "https://" + ConsoleHost, Policy: pol, Throttle: r.th, Transport: relay,
		Upstream: r.env.KeycloakUpstream(), Theme: allow, Assets: assets, Version: r.version,
		InstallName: func(context.Context) (string, error) { return rulesInstall, nil }, Dirty: r.drainer,
		IDs: func() string { return fmt.Sprintf("ts33-%d", r.ids.Add(1)) }, Breach: neverListed{}, ResetDone: noResetReturn{},
		Account: http.NotFoundHandler(), Log: r.env.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	stub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, stubPage)
	})
	sites, err := apipkg.NewSites(apipkg.SitesConfig{
		Console: stub, Home: home, App: app,
		HomeHost: table.Home.Host, AppHost: table.App.Host, RequestLifetime: time.Minute, Now: time.Now,
		IDs: func() string { return fmt.Sprintf("ts33-site-%d", r.ids.Add(1)) }, Log: r.env.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	ds, err := r.env.ServeDoors(sites, stub)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// ts33Client is a fresh Go client to sites from a loopback address of its
// own.
func (r *rulesRig) ts33Client(t *testing.T, sites *DoorSites) *goClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	n := r.ids.Add(1)
	g := &goClient{t: t, jar: jar}
	g.c = sites.Client(netip.AddrFrom4([4]byte{127, 0, byte(1 + n/250), byte(1 + n%250)}), jar)
	return g
}

// ts33StoreState is the store's state as SweepKey reads it. TS-33 runs the
// sweep's step directly, so the key, and this state, decide nothing here.
type ts33StoreState struct{}

func (ts33StoreState) Configured() bool { return true }
func (ts33StoreState) State(context.Context) (storestate.State, error) {
	return storestate.Ready, nil
}
