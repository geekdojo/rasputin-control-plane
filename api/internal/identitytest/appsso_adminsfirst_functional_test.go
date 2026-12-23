package identitytest

// AS-5, with IA-F2's app leg and TS-17's app leg (TC-1028-17 to TC-1028-23):
// an app whose tile makes its first user its administrator, end to end
// against the real pinned Keycloak (geekdojo/geekdojo-brain#1028, Identity
// 7.4). The app is a real SQLite apps row; its client is written by the real
// apps.SSOClients sweep; the rules rig's converger is fed SSOClients.Bindings
// after every write to the row, as main's Inputs reads them; and sign-ins go
// through a real app door whose app clients are SSOClients' and whose code
// exchanges are reported to it. The window opens, refuses everyone but app
// administrators, closes on an administrator's code exchange, reopens through
// jobs.Submit, and pauses when its binding is lost.
//
// It skips without RASPUTIN_IDENTITY_HOME and fails instead under
// RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/vault"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// afAppID is the administrators-first app.
const afAppID = "01JQ3K7Z9V2M8X4N6R5T0B1C2G"

// afPausedSentence is the app door's paused-client sentence.
const afPausedSentence = "Signing in to this app is paused because its sign-in settings changed. An administrator can see why in Rasputin's alerts."

// afFeedStore is the apps store, feeding the converger the app clients'
// bindings after each write that can change them.
type afFeedStore struct {
	*apps.Store
	feed func()
}

func (s afFeedStore) SetSSOClient(ctx context.Context, id, record string) error {
	err := s.Store.SetSSOClient(ctx, id, record)
	s.feed()
	return err
}

func (s afFeedStore) SetSSOFirstExchange(ctx context.Context, id string, seen bool) (bool, error) {
	changed, err := s.Store.SetSSOFirstExchange(ctx, id, seen)
	s.feed()
	return changed, err
}

// afCall is one EnsureAppClient: what was written, and whether the door
// paused the client just before and just after.
type afCall struct {
	a                         flows.AppClient
	pausedBefore, pausedAfter bool
}

// afProbe is the converger as SSOClients writes clients through it,
// recording each Ensure.
type afProbe struct {
	conv   *converge.Converger
	client string
	mu     sync.Mutex
	calls  []afCall
}

func (p *afProbe) EnsureAppClient(ctx context.Context, a flows.AppClient) (converge.AppClientOutcome, error) {
	c := afCall{a: a, pausedBefore: p.conv.ClientPaused(p.client)}
	out, err := p.conv.EnsureAppClient(ctx, a)
	c.pausedAfter = p.conv.ClientPaused(p.client)
	p.mu.Lock()
	p.calls = append(p.calls, c)
	p.mu.Unlock()
	return out, err
}

func (p *afProbe) RemoveAppClient(ctx context.Context, id string) error {
	return p.conv.RemoveAppClient(ctx, id)
}

func (p *afProbe) Generation() uint64 { return p.conv.Generation() }

func (p *afProbe) since(n int) []afCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls[n:])
}

func (p *afProbe) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

// afNoSecrets resolves nothing: the app's client is public, so nothing asks.
type afNoSecrets struct{}

func (afNoSecrets) ResolveCompose(context.Context, string, string) (secret.Value, map[string]secret.Value, error) {
	return secret.Value{}, nil, errors.New("a public client resolves no secret")
}

// afFacts are the app's facts as the kind policy reads them: a catalog tile
// at the routine tier.
type afFacts struct{}

func (afFacts) AppFacts(context.Context, string, string) (authz.AppFacts, error) {
	return authz.AppFacts{}, nil
}

func TestAppSSO_AdminsFirst_AgainstPinnedKeycloak(t *testing.T) {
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
	r.setUpRules(t)
	m, err := migrations.New(migrations.Deps{Admin: r.session, Realm: baselineRealm, Lock: r.lock, All: migrations.All,
		Rand: env.h.cfg.Rand, Now: time.Now, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Run(t.Context()); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	appStore, err := apps.OpenStore(t.Context(), filepath.Join(t.TempDir(), "apps.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = appStore.Close() })
	// The tile: a public PKCE client that declares no role, so it also
	// carries the default role claim (F-1028-05).
	if err := appStore.Create(t.Context(), &apps.App{ID: afAppID, Name: "adminsfirst", ComposeYAML: "services: {}\n", TargetNode: "n1",
		SSO: &tileschema.SSO{Delivery: "env", Client: "public", URLs: "single", RedirectPaths: []string{callbackPath},
			Scopes: []string{"openid", "profile", "email"}, FirstUserIsAdmin: true, AccountKey: "sub"},
		CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(vault.Deps{Dir: env.VaultDir(), Realm: baselineRealm, UID: os.Getuid(), GID: os.Getgid(),
		Write: atrest.WriteOwnedSecretFile, Remove: os.Remove, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	clientID := flows.AppClientID(afAppID)
	probe := &afProbe{conv: r.conv, client: clientID}
	ssoLog, ssoRec := logkittest.New()
	var sso *apps.SSOClients
	feed := func() {
		b, err := sso.Bindings(context.Background())
		if err != nil {
			t.Errorf("the bindings the converger is fed: %v", err)
			return
		}
		merged := maps.Clone(rulesAppBindings)
		maps.Copy(merged, b)
		r.setInputs(func(in *converge.Inputs) { in.AppBindings = merged })
	}
	sso, err = apps.NewSSOClients(apps.SSODeps{Store: afFeedStore{Store: appStore, feed: feed}, Vault: v, Secrets: afNoSecrets{},
		StoreState: ts33StoreState{}, RouteHosts: func(string, bool) []string { return []string{AppSiteHost} },
		Clients: probe, Ready: doorReady{}, Migrated: m, GroupApps: noGroupApps1205{}, Log: ssoLog})
	if err != nil {
		t.Fatal(err)
	}
	sites := r.ts33Door(t, sso, sso)
	authURL := r.appURL("/realms/rasputin/protocol/openid-connect/auth?" +
		doorAuthQuery(clientID, AppSiteHost, map[string]string{"scope": "openid profile email"}))
	tokenURL := r.appURL("/realms/rasputin/protocol/openid-connect/token")
	exchange := func(g *goClient, code, verifier string) doorAnswer {
		return g.send(http.MethodPost, tokenURL, url.Values{"grant_type": {"authorization_code"}, "code": {code},
			"client_id": {clientID}, "redirect_uri": {callbackOn(AppSiteHost)}, "code_verifier": {verifier}}, nil)
	}
	sweep := func(t *testing.T) {
		t.Helper()
		ran, err := sso.SSOConvergeWorkflow().Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "af-sweep"})
		if err != nil || string(ran) != `{"failed":0,"ok":1}` {
			t.Fatalf("the sweep: %s, %v", ran, err)
		}
	}
	state := func(t *testing.T) string {
		t.Helper()
		app, err := appStore.Get(t.Context(), afAppID)
		if err != nil || app == nil {
			t.Fatalf("read the app: %v", err)
		}
		st, _ := apps.SSOStateOf(app, "")
		return st.AdminsFirst
	}
	fact := func(t *testing.T) bool {
		t.Helper()
		app, err := appStore.Get(t.Context(), afAppID)
		if err != nil || app == nil {
			t.Fatalf("read the app: %v", err)
		}
		return app.SSOFirstExchange
	}
	user := r.account(t, "af-user", map[string][]string{"rasputin_app_role": {"user"}})
	windowRefuses := func(t *testing.T, what string, a account) {
		t.Helper()
		got := r.ts33Client(t, sites).signIn(authURL, a.name, a.pw)
		refused(t, what, got, flows.SentenceAdminsFirst)
	}
	paused := func(t *testing.T, where string) {
		t.Helper()
		if r.conv.ClientPaused(clientID) {
			t.Errorf("%s: the client is paused", where)
		}
	}

	t.Run("TC-1028-17 AS-5 the window opens and refuses", func(t *testing.T) {
		sweep(t)
		if _, err := r.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge: %v", err)
		}
		if got := r.bindingAlias(t, clientID); got != flows.AdminsFirst.Alias() {
			t.Errorf("browser binding %q, want %s", got, flows.AdminsFirst.Alias())
		}
		windowRefuses(t, "a user", user)
		none := r.account(t, "af-none", nil)
		windowRefuses(t, "a role-less account", none)
		if got := state(t); got != apps.AdminsFirstOpen {
			t.Errorf("the drawer reads %q, want open", got)
		}
		r.conv.Recheck(t.Context())
		if s := r.conv.State(); s != converge.Intact {
			t.Errorf("integrity %s, want intact", s)
		}
	})

	t.Run("TC-1028-18 IA-F2 an app admin holding a second step needs it", func(t *testing.T) {
		a := r.account(t, "af-admin-totp", nil)
		_, codes := r.enrol(t, a, true, true)
		r.setAttributes(t, a, map[string][]string{"rasputin_app_role": {"admin"}})
		g := r.ts33Client(t, sites)
		step := g.signIn(authURL, a.name, a.pw)
		if step.loc != nil && step.loc.Query().Get("code") != "" {
			t.Fatal("the password alone got a code")
		}
		r.answerRecovery(t, g, r.recoveryInstead(t, g, step), codes[0]).code(t)
		if fact(t) {
			t.Error("a code that was never exchanged closed the window")
		}
	})

	admin := r.account(t, "af-admin", map[string][]string{"rasputin_app_role": {"admin"}})

	t.Run("TC-1028-20 AS-5 a failed exchange records nothing", func(t *testing.T) {
		g := r.ts33Client(t, sites)
		code := g.signIn(authURL, admin.name, admin.pw).code(t)
		r.settle(t)
		if got := exchange(g, code, "not-the-verifier-0000000000000000000000000000"); got.status != http.StatusBadRequest {
			t.Errorf("a wrong code_verifier answered %d, want Keycloak's 400", got.status)
		}
		if fact(t) {
			t.Error("a failed exchange recorded the fact")
		}
		windowRefuses(t, "a user after a failed exchange", user)
	})

	t.Run("TC-1028-19 AS-5 an admin's exchange closes the window", func(t *testing.T) {
		g := r.ts33Client(t, sites)
		got := g.signIn(authURL, admin.name, admin.pw)
		if isSecondStep(got.pageID()) {
			t.Fatalf("an admin with no second step was asked for %s", got.pageID())
		}
		code := got.code(t)
		r.settle(t)
		ans := exchange(g, code, doorPKCE)
		var tok struct {
			IDToken string `json:"id_token"`
		}
		if ans.status != http.StatusOK || json.Unmarshal(ans.body, &tok) != nil || tok.IDToken == "" {
			t.Fatalf("the exchange answered %d", ans.status)
		}
		if role := jwtClaims(t, tok.IDToken)[flows.DefaultRoleClaim]; role != "admin" {
			t.Errorf("the ID token's %s is %v, want admin", flows.DefaultRoleClaim, role)
		}
		if !fact(t) {
			t.Error("the fact was not recorded")
		}
		if n := len(ssoRec.Matching(slog.LevelInfo, "An app's first sign-in was recorded.")); n != 1 {
			t.Errorf("%d first-sign-in records, want 1", n)
		}
		if got := state(t); got != apps.AdminsFirstClosed {
			t.Errorf("the drawer reads %q, want closed", got)
		}
	})

	t.Run("TC-1028-21 AS-5 the window closes and admits user", func(t *testing.T) {
		sweep(t)
		if _, err := r.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge: %v", err)
		}
		if got := r.bindingAlias(t, clientID); got != flows.AppClients.Alias() {
			t.Errorf("browser binding %q, want %s", got, flows.AppClients.Alias())
		}
		if s := r.conv.State(); s != converge.Intact {
			t.Errorf("integrity %s, want intact", s)
		}
		paused(t, "after the close")
		g := r.ts33Client(t, sites)
		code := g.signIn(authURL, user.name, user.pw).code(t)
		r.settle(t)
		if ans := exchange(g, code, doorPKCE); ans.status != http.StatusOK {
			t.Errorf("the user's exchange answered %d", ans.status)
		}
	})

	t.Run("TC-1028-22 the reopen writes the binding before it clears the fact", func(t *testing.T) {
		js, err := jobs.OpenStore(t.Context(), filepath.Join(t.TempDir(), "jobs.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = js.Close() })
		pol, err := authz.NewKindPolicy(afFacts{})
		if err != nil {
			t.Fatal(err)
		}
		runner, err := jobs.NewAuthorizedRunner(js, nil, pol)
		if err != nil {
			t.Fatal(err)
		}
		runner.Register(sso.ReopenWindowWorkflow())
		before := probe.count()
		operator := authz.Person(authz.Subject{Sub: "af-operator", Roles: []string{string(authz.Operator)}})
		j, err := runner.SubmitFor(t.Context(), operator, apps.SSOReopenWindowKind, apps.SSOReopenSpec{AppID: afAppID}, nil)
		if err != nil {
			t.Fatalf("submit: %v", err)
		}
		runner.Wait()
		job, err := js.GetJob(t.Context(), j.ID)
		if err != nil || job.Status != jobs.StatusSucceeded {
			t.Fatalf("the job: %+v %v", job, err)
		}
		steps, err := js.ListSteps(t.Context(), j.ID)
		if err != nil || len(steps) != 2 || steps[0].Name != "reopen" || steps[1].Name != "sso_client" ||
			steps[0].Status != jobs.StepSucceeded || steps[1].Status != jobs.StepSucceeded {
			t.Fatalf("the steps: %v", err)
		}
		calls := probe.since(before)
		if len(calls) != 2 {
			t.Fatalf("%d client writes, want 2", len(calls))
		}
		for i, c := range calls {
			if !c.a.AdminsFirst || c.pausedBefore || c.pausedAfter {
				t.Errorf("write %d: AdminsFirst %t, paused before %t after %t", i, c.a.AdminsFirst, c.pausedBefore, c.pausedAfter)
			}
		}
		if got := r.bindingAlias(t, clientID); got != flows.AdminsFirst.Alias() {
			t.Errorf("browser binding %q, want %s", got, flows.AdminsFirst.Alias())
		}
		app, err := appStore.Get(t.Context(), afAppID)
		if err != nil || app.SSOClient != flows.RenderAppClient(calls[1].a).Hash() {
			t.Errorf("the client record is not the reopened render's hash (%v)", err)
		}
		if got := state(t); got != apps.AdminsFirstOpen {
			t.Errorf("the drawer reads %q, want open", got)
		}
		r.settle(t)
		r.conv.Recheck(t.Context())
		if s := r.conv.State(); s != converge.Intact {
			t.Errorf("Recheck after the job: integrity %s, want intact", s)
		}
		paused(t, "after the reopen")
		windowRefuses(t, "a user after the reopen", user)
	})

	t.Run("TC-1028-23 TS-17 a lost binding pauses the open window", func(t *testing.T) {
		api := r.admin(t)
		id, _ := api.clientRep(clientID)
		api.must(http.StatusNoContent, http.MethodPut, "/clients/"+id, map[string]any{"authenticationFlowBindingOverrides": map[string]string{"browser": ""}})
		r.settle(t)
		g := r.ts33Client(t, sites)
		got := g.follow(authURL)
		if got.status != http.StatusServiceUnavailable || got.pageID() != "rasputin-door-refusal" || got.sentence() != afPausedSentence {
			t.Errorf("paused: %d %q %q, want the door's own 503 refusal", got.status, got.pageID(), got.sentence())
		}
		if got.loc != nil && got.loc.Query().Get("code") != "" {
			t.Error("a code was issued while paused")
		}
		if _, err := r.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge: %v", err)
		}
		if got := r.bindingAlias(t, clientID); got != flows.AdminsFirst.Alias() {
			t.Errorf("the binding converge restored is %q", got)
		}
		windowRefuses(t, "a user after the binding is restored", user)
	})
}

// bindingAlias is the alias of the browser flow client is bound to, "" for
// none.
func (r *rulesRig) bindingAlias(t *testing.T, client string) string {
	t.Helper()
	api := r.admin(t)
	_, rep := api.clientRep(client)
	over, _ := rep["authenticationFlowBindingOverrides"].(map[string]any)
	flowID, _ := over["browser"].(string)
	_, out := api.must(http.StatusOK, http.MethodGet, "/authentication/flows", nil)
	var top []struct{ ID, Alias string }
	if err := json.Unmarshal(out, &top); err != nil {
		t.Fatal(err)
	}
	for _, f := range top {
		if f.ID == flowID {
			return f.Alias
		}
	}
	return ""
}
