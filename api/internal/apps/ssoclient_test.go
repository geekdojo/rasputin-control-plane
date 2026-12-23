package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storestate"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// ssoValue is the sign-in secret the fakes resolve: no log, error or result
// may hold it (TC-1027-02).
const ssoValue = "very-secret-client-value"

// ssoRig is SSOClients over a real apps store, with every other
// collaborator a fake writing to one ordered call log.
type ssoRig struct {
	t     *testing.T
	store *Store
	rec   *logkittest.Recorder
	svc   *SSOClients

	mu       sync.Mutex
	calls    []string
	records  []string
	vault    *logVault
	secrets  *logSecrets
	clients  *logClients
	ready    *logReady
	migrated *logMigrated
	// groupApps is the groups' side of the client (#1205).
	groupApps *logGroupApps
	// storeState is the secret store's state SweepKey reads.
	storeState *fakeStoreState
	// failRecord fails the record write of this value.
	failRecord string
	// failFact fails every first-sign-in fact write.
	failFact bool
}

func (r *ssoRig) log(call string) {
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
}

func (r *ssoRig) callLog() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// rigStore is the store, logging each record write.
type rigStore struct{ r *ssoRig }

func (s rigStore) Get(ctx context.Context, id string) (*App, error) { return s.r.store.Get(ctx, id) }
func (s rigStore) List(ctx context.Context) ([]*App, error)         { return s.r.store.List(ctx) }
func (s rigStore) SetSSOClient(ctx context.Context, id, record string) error {
	shown := record
	if clientHash(record) {
		shown = "hash"
	}
	s.r.log("record " + shown)
	if s.r.failRecord != "" && s.r.failRecord == shown {
		return errors.New("disk full")
	}
	s.r.mu.Lock()
	s.r.records = append(s.r.records, shown)
	s.r.mu.Unlock()
	return s.r.store.SetSSOClient(ctx, id, record)
}

func (s rigStore) SetSSOFirstExchange(ctx context.Context, id string, seen bool) (bool, error) {
	s.r.log(fmt.Sprintf("fact %t", seen))
	if s.r.failFact {
		return false, errors.New("disk full")
	}
	return s.r.store.SetSSOFirstExchange(ctx, id, seen)
}

type logVault struct {
	r      *ssoRig
	put    map[string]string
	putErr error
}

func (v *logVault) Put(appID string, value secret.Value) error {
	v.r.log("vault put")
	if v.putErr != nil {
		return v.putErr
	}
	v.put[appID] = string(value.Reveal())
	return nil
}
func (v *logVault) Remove(appID string) error {
	v.r.log("vault remove")
	delete(v.put, appID)
	return nil
}
func (v *logVault) Materialized(appID string) bool { _, ok := v.put[appID]; return ok }

type logSecrets struct {
	r     *ssoRig
	value string
	err   error
	// failFor fails the resolve of this app.
	failFor string
}

func (s *logSecrets) ResolveCompose(_ context.Context, appID, compose string) (secret.Value, map[string]secret.Value, error) {
	s.r.log("secret")
	if s.err != nil || appID == s.failFor {
		return secret.Value{}, nil, errors.Join(s.err, errors.New("the secret store is sealed"))
	}
	env := map[string]secret.Value{}
	if s.value != "" {
		env["RASPUTIN_SECRET_OIDC_CLIENT_SECRET"] = secret.New([]byte(s.value))
	}
	return secret.New([]byte(compose)), env, nil
}

type logClients struct {
	r       *ssoRig
	ensured []flows.AppClient
	// factSeen is each Ensure's app's first-sign-in fact as the store held
	// it at the call (TC-1028-07).
	factSeen  []bool
	ensureErr error
	removeErr error
	gen       uint64
	// created is what each Ensure reports as AppClientOutcome.Created.
	created bool
}

func (c *logClients) EnsureAppClient(_ context.Context, a flows.AppClient) (converge.AppClientOutcome, error) {
	c.r.log("ensure")
	c.ensured = append(c.ensured, a)
	if app, err := c.r.store.Get(context.Background(), a.AppID); err == nil && app != nil {
		c.factSeen = append(c.factSeen, app.SSOFirstExchange)
	}
	return converge.AppClientOutcome{Created: c.created}, c.ensureErr
}
func (c *logClients) RemoveAppClient(_ context.Context, id string) error {
	c.r.log("delete " + id)
	err := c.removeErr
	c.removeErr = nil // fails once
	return err
}
func (c *logClients) Generation() uint64 { return c.gen }

// logGroupApps is the groups' side of an app's client: each row delete and
// each created groups client, in the call log.
type logGroupApps struct {
	r         *ssoRig
	removeErr error
}

func (g *logGroupApps) RemoveClient(_ context.Context, clientID string) error {
	g.r.log("group apps remove " + clientID)
	return g.removeErr
}

func (g *logGroupApps) GroupsClientCreated(_ context.Context, clientID string) {
	g.r.log("groups client created " + clientID)
}

type logReady struct {
	r   *ssoRig
	err error
}

func (l *logReady) Ready(context.Context) error { l.r.log("ready"); return l.err }

type logMigrated struct {
	r             *ssoRig
	applied, want int
}

func (m *logMigrated) Lagging(context.Context) (int, int, error) { return m.applied, m.want, nil }

// newSSORig builds the rig with the identity service up; identityOff
// leaves Clients nil.
func newSSORig(t *testing.T, identityOff bool) *ssoRig {
	t.Helper()
	log, rec := logkittest.New()
	r := &ssoRig{t: t, store: newStore(t), rec: rec}
	r.vault = &logVault{r: r, put: map[string]string{}}
	r.secrets = &logSecrets{r: r, value: ssoValue}
	r.clients = &logClients{r: r}
	r.ready = &logReady{r: r}
	r.migrated = &logMigrated{r: r, applied: 2, want: 2}
	r.groupApps = &logGroupApps{r: r}
	r.storeState = &fakeStoreState{}
	d := SSODeps{Store: rigStore{r}, Vault: r.vault, Secrets: r.secrets, StoreState: r.storeState, Log: log,
		RouteHosts: func(name string, lan bool) []string {
			if lan {
				return []string{name + ".c1.ts.net", name + ".lan"}
			}
			return []string{name + ".c1.ts.net", ""}
		}}
	if !identityOff {
		d.Clients, d.Ready, d.Migrated, d.GroupApps = r.clients, r.ready, r.migrated, r.groupApps
	}
	svc, err := NewSSOClients(d)
	if err != nil {
		t.Fatal(err)
	}
	r.svc = svc
	return r
}

// add creates an app; sso nil is an app without sign-in.
func (r *ssoRig) add(id string, sso *tileschema.SSO, mut func(*App)) *App {
	r.t.Helper()
	a := &App{ID: id, Name: "app" + strings.ToLower(id[len(id)-3:]), ComposeYAML: "services: {}", TargetNode: "n1", SSO: sso}
	if err := r.store.Create(r.t.Context(), a); err != nil {
		r.t.Fatal(err)
	}
	if mut != nil {
		mut(a)
		if a.SSOClient != "" {
			if err := r.store.SetSSOClient(r.t.Context(), id, a.SSOClient); err != nil {
				r.t.Fatal(err)
			}
		}
		if a.SSOOff {
			if _, err := r.store.db.Exec(`UPDATE apps SET sso_off = 1 WHERE id = ?`, id); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	return r.get(id)
}

func (r *ssoRig) get(id string) *App {
	r.t.Helper()
	a, err := r.store.Get(r.t.Context(), id)
	if err != nil || a == nil {
		r.t.Fatalf("get %s: %v", id, err)
	}
	return a
}

// run runs a step with a spec naming id.
func (r *ssoRig) run(step jobs.WorkflowStep, id string) (json.RawMessage, error) {
	spec, _ := json.Marshal(map[string]string{"appId": id})
	return step.Do(&jobs.StepCtx{Ctx: r.t.Context(), JobID: "job-1", Spec: spec})
}

// noLeak fails if the secret value is anywhere the test can see.
func (r *ssoRig) noLeak(where ...string) {
	r.t.Helper()
	if strings.Contains(r.rec.Text(), ssoValue) {
		r.t.Error("the secret value reached the log")
	}
	for _, w := range where {
		if strings.Contains(w, ssoValue) {
			r.t.Errorf("the secret value is in %.120q", w)
		}
	}
}

func confidential() *tileschema.SSO {
	return &tileschema.SSO{Delivery: "env", Client: "confidential", URLs: "single", RedirectPaths: []string{"/oidc/callback"}, AccountKey: "sub"}
}

func publicSSO() *tileschema.SSO {
	s := confidential()
	s.Client = "public"
	return s
}

func ownerSecret() *tileschema.SSO {
	s := confidential()
	s.Client = "owner-secret"
	return s
}

const (
	appA = "01JQ3K7Z9V2M8X4N6R5T0B1C2A"
	appB = "01JQ3K7Z9V2M8X4N6R5T0B1C2B"
	appC = "01JQ3K7Z9V2M8X4N6R5T0B1C2C"
)

const aHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// TC-1027-06, TC-1027-45 (first Ensure): with no sso and an empty record
// only a local vault Remove happens; a sign-in app goes secret, vault put,
// pending, Ensure, hash; with identity off a sign-in app is refused and one
// without sign-in still passes.
func TestSSOClient_TC1027_06_Order(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, nil, nil)
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
		t.Fatal(err)
	}
	if got := r.callLog(); !slices.Equal(got, []string{"vault remove"}) {
		t.Errorf("no sso: calls %v, want only the local vault remove", got)
	}

	r = newSSORig(t, false)
	r.add(appA, confidential(), nil)
	res, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"secret", "vault put", "ready", "record pending", "ensure", "record hash"}
	if got := r.callLog(); !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	if got := r.get(appA).SSOClient; !clientHash(got) || got != r.svc.desiredHash(r.get(appA)) {
		t.Errorf("record %q, want the client's hash", got)
	}
	if e := r.clients.ensured[0]; e.ClientID != "app-"+appA || !slices.Equal(e.RedirectURIs, []string{"https://app" + strings.ToLower(appA[len(appA)-3:]) + ".c1.ts.net/oidc/callback"}) {
		t.Errorf("ensured %+v", e)
	}
	r.noLeak(string(res))

	r = newSSORig(t, true)
	r.add(appA, confidential(), nil)
	r.add(appB, nil, nil)
	_, err = r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	if err == nil || err.Error() != "This app signs people in with their Rasputin account, but this cluster's sign-in service is not running, so it was not deployed." {
		t.Errorf("identity off: %v", err)
	}
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appB); err != nil {
		t.Errorf("identity off, no sign-in: %v", err)
	}
}

// TC-1027-07 (unit): the vault entry holds exactly the value the deploy
// family's chain resolves for ${secret:oidc-client-secret}, the one push
// sends, and the resolve asks for that one token.
func TestSSOClient_TC1027_07_SameSecretAsPush(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, confidential(), nil)
	var asked string
	r.svc.d.Secrets = secretFunc(func(_ context.Context, _, compose string) (secret.Value, map[string]secret.Value, error) {
		asked = compose
		return secret.New([]byte(compose)), map[string]secret.Value{"RASPUTIN_SECRET_OIDC_CLIENT_SECRET": secret.New([]byte(ssoValue))}, nil
	})
	for range 2 {
		if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
			t.Fatal(err)
		}
	}
	if asked != "${secret:oidc-client-secret}" {
		t.Errorf("resolved %q", asked)
	}
	if r.vault.put[appA] != ssoValue {
		t.Error("the vault entry is not the resolved value")
	}
}

type secretFunc func(ctx context.Context, appID, compose string) (secret.Value, map[string]secret.Value, error)

func (f secretFunc) ResolveCompose(ctx context.Context, appID, compose string) (secret.Value, map[string]secret.Value, error) {
	return f(ctx, appID, compose)
}

// TC-1027-08: an owner-secret app with no value refuses with its sentence,
// with no Put, no Ensure and the record still ”; with a value the entry
// holds it; a public client materializes nothing.
func TestSSOClient_TC1027_08_OwnerSecret(t *testing.T) {
	r := newSSORig(t, false)
	r.secrets.value = ""
	r.add(appA, ownerSecret(), nil)
	_, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	if err == nil || err.Error() != "Set this app's sign-in secret in its secrets, then deploy it again." {
		t.Errorf("unset owner secret: %v", err)
	}
	if got := r.callLog(); slices.Contains(got, "vault put") || slices.Contains(got, "ensure") || r.get(appA).SSOClient != "" {
		t.Errorf("calls %v record %q", got, r.get(appA).SSOClient)
	}

	r = newSSORig(t, false)
	r.secrets.value = "typed-by-owner"
	r.add(appA, ownerSecret(), nil)
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
		t.Fatal(err)
	}
	if r.vault.put[appA] != "typed-by-owner" {
		t.Errorf("entry %q", r.vault.put[appA])
	}

	r = newSSORig(t, false)
	r.add(appA, publicSSO(), nil)
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
		t.Fatal(err)
	}
	if got := r.callLog(); slices.Contains(got, "secret") || slices.Contains(got, "vault put") {
		t.Errorf("public client: calls %v", got)
	}
}

// TC-1027-09 (unit): a store that cannot resolve refuses the deploy with
// the source's own refusal, with no entry, no client and the record ”.
func TestSSOClient_TC1027_09_StoreDown(t *testing.T) {
	r := newSSORig(t, false)
	r.secrets.err = errors.New("sealed")
	r.add(appA, confidential(), nil)
	_, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	if err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Errorf("err %v", err)
	}
	if got := r.callLog(); slices.Contains(got, "vault put") || slices.Contains(got, "ensure") || r.get(appA).SSOClient != "" {
		t.Errorf("calls %v record %q", got, r.get(appA).SSOClient)
	}
}

// TC-1027-10 (unit): while the identity service is not ready, or its
// migrations lag, the step logs WARN apps.sso_client_deferred with app_id,
// client_id and job_id, succeeds, calls no Ensure, and leaves the record as
// it was: ” stays ” (so the door refuses it), a hash stays.
func TestSSOClient_TC1027_10_Deferred(t *testing.T) {
	for name, mut := range map[string]func(*ssoRig){
		"not ready":      func(r *ssoRig) { r.ready.err = errors.New("starting") },
		"migrations lag": func(r *ssoRig) { r.migrated.applied = 1 },
	} {
		for _, record := range []string{"", aHash} {
			r := newSSORig(t, false)
			mut(r)
			r.add(appA, confidential(), func(a *App) { a.SSOClient = record })
			if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if slices.Contains(r.callLog(), "ensure") || r.get(appA).SSOClient != record {
				t.Errorf("%s %q: calls %v record %q", name, record, r.callLog(), r.get(appA).SSOClient)
			}
			recs := r.rec.Matching(slog.LevelWarn, "")
			if len(recs) != 1 {
				t.Fatalf("%s: %d WARN records", name, len(recs))
			}
			for k, v := range map[string]string{"event": "apps.sso_client_deferred", "app_id": appA, "client_id": "app-" + appA, "job_id": "job-1"} {
				if got, _ := logkittest.Attr(recs[0], k); got != v {
					t.Errorf("%s: %s = %q, want %q", name, k, got, v)
				}
			}
			if _, ok, _ := r.svc.AppClient(t.Context(), "app-"+appA); ok != (record == aHash) {
				t.Errorf("%s %q: door lookup ok %t", name, record, ok)
			}
		}
	}
	// Readiness reached: the sweep moves '' through pending to a hash.
	r := newSSORig(t, false)
	r.add(appA, confidential(), nil)
	if _, err := r.svc.SSOConvergeWorkflow().Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "sweep"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.records, []string{"pending", "hash"}) {
		t.Errorf("records %v", r.records)
	}
	if _, ok, _ := r.svc.AppClient(t.Context(), "app-"+appA); !ok {
		t.Error("door refuses the swept client")
	}
}

// TC-1027-11: a failed Ensure fails the step with a sentence, logs ERROR
// apps.sso_client_failed with component, app_id, client_id and job_id and no
// value, leaves the record pending, and the door refuses the client.
func TestSSOClient_TC1027_11_EnsureFails(t *testing.T) {
	r := newSSORig(t, false)
	r.clients.ensureErr = fmt.Errorf("read back: %w", errors.New("redirectUris differ"))
	r.add(appA, confidential(), nil)
	_, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	if err == nil || err.Error() != "This app's sign-in settings could not be written to the cluster's sign-in service, so it was not deployed." {
		t.Errorf("err %v", err)
	}
	if got := r.get(appA).SSOClient; got != SSOClientPending {
		t.Errorf("record %q, want pending", got)
	}
	recs := r.rec.Matching(slog.LevelError, "")
	if len(recs) != 1 {
		t.Fatalf("%d ERROR records", len(recs))
	}
	for k, v := range map[string]string{"event": "apps.sso_client_failed", "component": "apps", "app_id": appA, "client_id": "app-" + appA, "job_id": "job-1"} {
		if got, _ := logkittest.Attr(recs[0], k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if _, ok, _ := r.svc.AppClient(t.Context(), "app-"+appA); ok {
		t.Error("the door admits a pending client")
	}
	r.noLeak(err.Error())
}

// TC-1027-12: the saga step orders, and each workflow refuses a nil sso.
func TestWorkflows_TC1027_12_StepOrder(t *testing.T) {
	names := func(w jobs.Workflow) string {
		var n []string
		for _, s := range w.Steps {
			n = append(n, s.Name)
		}
		return strings.Join(n, ",")
	}
	src, plat, sso := testSource(t), testPlatform(t), ssoFor(nil)
	d := DeleteSecretsDeps{Secrets: &fakeSecretDeleter{}, Store: &fakeStoreState{}, Log: slog.New(slog.DiscardHandler)}
	for want, build := range map[string]func(*SSOClients) (jobs.Workflow, error){
		"load,sso_client,push,leaf": func(s *SSOClients) (jobs.Workflow, error) {
			return DeployWorkflow(nil, nil, nil, nil, src, AppIdentity{}, plat, s)
		},
		"load,pull,apply,sso_client,push,leaf,drop_volumes": func(s *SSOClients) (jobs.Workflow, error) {
			return RevertWorkflow(nil, nil, nil, nil, src, AppIdentity{}, plat, s)
		},
		"load,pull,persist,sso_client,push,leaf,drop_volumes,release_secrets": func(s *SSOClients) (jobs.Workflow, error) {
			return EditWorkflow(nil, nil, nil, nil, nil, src, d, AppIdentity{}, plat, s)
		},
		"load,pull,persist,sso_client,push,leaf,drop_volumes,release_secrets ": func(s *SSOClients) (jobs.Workflow, error) {
			return UpgradeWorkflow(nil, nil, nil, nil, nil, src, d, AppIdentity{}, plat, s)
		},
		"stop,teardown_leaf,teardown_sso_client,remove,destroy_secrets": func(s *SSOClients) (jobs.Workflow, error) {
			return DeleteWorkflow(nil, nil, nil, nil, d, AppIdentity{}, s)
		},
	} {
		w, err := build(sso)
		if err != nil {
			t.Fatal(err)
		}
		if got := names(w); got != strings.TrimSpace(want) {
			t.Errorf("%s: steps %s, want %s", w.Kind, got, want)
		}
		if _, err := build(nil); err == nil {
			t.Errorf("%s accepted a nil sso", w.Kind)
		}
	}
}

// TC-1027-13: a teardown while the identity service is not ready, or off,
// refuses with its sentence and leaves the row; after readiness it
// completes and the record is ”.
func TestTeardown_TC1027_13_NotReady(t *testing.T) {
	const sentence = "This app's sign-in settings can't be removed because the cluster's sign-in service isn't ready. Try again once it is."
	for _, record := range []string{aHash, SSOClientPending} {
		for _, off := range []bool{false, true} {
			r := newSSORig(t, off)
			r.ready.err = errors.New("starting")
			r.add(appA, confidential(), func(a *App) { a.SSOClient = record })
			_, err := r.run(r.svc.teardownStep(), appA)
			if err == nil || err.Error() != sentence {
				t.Errorf("%q off=%t: %v", record, off, err)
			}
			if got := r.get(appA).SSOClient; got != record {
				t.Errorf("%q off=%t: record now %q", record, off, got)
			}
			if off {
				continue
			}
			r.ready.err = nil
			if _, err := r.run(r.svc.teardownStep(), appA); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if got := r.get(appA).SSOClient; got != "" {
				t.Errorf("record after retry %q", got)
			}
		}
	}
}

// TC-1027-01 (unit), TC-1027-45 (interrupted teardown): delete sets
// removing, deletes the client, removes the file and sets ”; a DELETE that
// failed once leaves removing, the door refuses the client meanwhile, and
// the retry resumes at the DELETE and finishes.
func TestTeardown_TC1027_01_Order(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, confidential(), func(a *App) { a.SSOClient = aHash })
	r.vault.put[appA] = ssoValue
	r.clients.removeErr = errors.New("connection reset")
	_, err := r.run(r.svc.teardownStep(), appA)
	if err == nil || err.Error() != "This app's sign-in settings could not be removed from the cluster's sign-in service, so it was not deleted. Try again." {
		t.Fatalf("first attempt: %v", err)
	}
	if got := r.get(appA).SSOClient; got != SSOClientRemoving {
		t.Errorf("record %q, want removing", got)
	}
	if _, ok, _ := r.svc.AppClient(t.Context(), "app-"+appA); ok {
		t.Error("the door admits a client being removed")
	}
	if _, err := r.run(r.svc.teardownStep(), appA); err != nil {
		t.Fatal(err)
	}
	// geekdojo/geekdojo-brain#1205: the group-app rows go last, once the
	// client is gone.
	want := []string{"ready", "record removing", "delete app-" + appA, "ready", "delete app-" + appA, "vault remove", "record ",
		"group apps remove app-" + appA}
	if got := r.callLog(); !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	if r.get(appA).SSOClient != "" || r.vault.Materialized(appA) {
		t.Error("record or entry left")
	}
	r.noLeak()
}

// TC-1027-14: SweepKey changes on a LAN toggle, an sso change, a record
// change, a materialization change, a Generation change and a change of the
// secret store's state (F-1027-20: the store going down and coming back),
// and not otherwise; a store read that fails is returned.
func TestSweepKey_TC1027_14(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, confidential(), nil)
	key := func() string {
		k, err := r.svc.SweepKey(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	last := key()
	if key() != last {
		t.Fatal("SweepKey is not stable")
	}
	for name, change := range map[string]func(){
		"lan": func() {
			if err := r.store.SetExposeLAN(t.Context(), appA, true, time.Now()); err != nil {
				t.Fatal(err)
			}
		},
		"record":       func() { _ = r.store.SetSSOClient(t.Context(), appA, aHash) },
		"materialized": func() { r.vault.put[appA] = "x" },
		"generation":   func() { r.clients.gen++ },
		"sso": func() {
			if _, err := r.store.db.Exec(`UPDATE apps SET sso = ? WHERE id = ?`, `{"delivery":"env","client":"confidential","urls":"single","redirectPaths":["/new"],"accountKey":"sub"}`, appA); err != nil {
				t.Fatal(err)
			}
		},
	} {
		change()
		if k := key(); k == last {
			t.Errorf("%s did not change SweepKey", name)
		} else {
			last = k
		}
	}
	for _, st := range []storestate.State{storestate.Unreachable, storestate.Ready} {
		r.storeState.state = st
		if k := key(); k == last {
			t.Errorf("the store's state becoming %s did not change SweepKey", st)
		} else {
			last = k
		}
	}
	r.storeState.err = context.Canceled
	if _, err := r.svc.SweepKey(t.Context()); !errors.Is(err, context.Canceled) {
		t.Errorf("SweepKey with the store read failing = %v, want the error", err)
	}
}

// TC-1027-15: one app failing at the secret logs WARN
// apps.sso_converge_failed; the others converge, and the step succeeds with
// 2 ok and 1 failed.
func TestSweep_TC1027_15_Isolation(t *testing.T) {
	r := newSSORig(t, false)
	for _, id := range []string{appA, appB, appC} {
		r.add(id, confidential(), nil)
	}
	r.secrets.failFor = appB
	out, err := r.svc.SSOConvergeWorkflow().Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "sweep"})
	if err != nil {
		t.Fatal(err)
	}
	var counts map[string]int
	if err := json.Unmarshal(out, &counts); err != nil || counts["ok"] != 2 || counts["failed"] != 1 {
		t.Errorf("result %s", out)
	}
	recs := r.rec.Matching(slog.LevelWarn, "")
	if len(recs) != 1 {
		t.Fatalf("%d WARN records", len(recs))
	}
	if ev, _ := logkittest.Attr(recs[0], "event"); ev != "apps.sso_converge_failed" {
		t.Errorf("event %q", ev)
	}
	if id, _ := logkittest.Attr(recs[0], "app_id"); id != appB {
		t.Errorf("app_id %q", id)
	}
	if w := r.svc.SSOConvergeWorkflow(); w.Kind != SSOConvergeKind || !w.System {
		t.Errorf("workflow %s system=%t", w.Kind, w.System)
	}
}

// TC-1027-17 (lookup), TC-1027-23 (bindings): only a hash record is a door
// client, with the tile's FormPost; Bindings lists only hash rows, bound to
// AppClients; a store error is returned.
func TestLookupAndBindings_TC1027_17_23(t *testing.T) {
	r := newSSORig(t, false)
	fp := publicSSO()
	fp.FormPost = true
	r.add(appA, fp, func(a *App) { a.SSOClient = aHash })
	r.add(appB, confidential(), func(a *App) { a.SSOClient = aHash })
	r.add(appC, confidential(), func(a *App) { a.SSOClient = SSOClientPending })
	if a, ok, err := r.svc.AppClient(t.Context(), "app-"+appA); !ok || err != nil || !a.FormPost || a.SecretPaused {
		t.Errorf("hash public client: %+v %t %v", a, ok, err)
	}
	if a, ok, _ := r.svc.AppClient(t.Context(), "app-"+appB); !ok || !a.SecretPaused {
		t.Errorf("unmaterialized confidential: %+v %t", a, ok)
	}
	for _, id := range []string{"app-" + appC, "app-nope", "immich", "app-" + appA + "x"} {
		if _, ok, err := r.svc.AppClient(t.Context(), id); ok || err != nil {
			t.Errorf("%s: ok %t %v", id, ok, err)
		}
	}
	for _, record := range []string{"", SSOClientRemoving} {
		_ = r.store.SetSSOClient(t.Context(), appC, record)
		if _, ok, _ := r.svc.AppClient(t.Context(), "app-"+appC); ok {
			t.Errorf("record %q admitted", record)
		}
	}
	b, err := r.svc.Bindings(t.Context())
	if err != nil || len(b) != 2 || b["app-"+appA] != flows.AppClients || b["app-"+appB] != flows.AppClients {
		t.Errorf("bindings %v %v", b, err)
	}
	_ = r.store.Close()
	if _, _, err := r.svc.AppClient(t.Context(), "app-"+appA); err == nil {
		t.Error("a store error was not returned")
	}
	if _, err := r.svc.Bindings(t.Context()); err == nil {
		t.Error("Bindings hid a store error")
	}
}

// TC-1027-19, TC-1027-45 (restart at pending): MaterializeAll writes every
// hash row's vault-backed client and skips ”, pending and removing and
// public clients; a per-app failure logs WARN apps.vault_materialize_failed
// with the app id and code, and the others still materialize.
func TestMaterializeAll_TC1027_19(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, confidential(), func(a *App) { a.SSOClient = aHash })
	r.add(appB, confidential(), func(a *App) { a.SSOClient = aHash })
	r.add(appC, confidential(), func(a *App) { a.SSOClient = SSOClientPending })
	const appD, appE = "01JQ3K7Z9V2M8X4N6R5T0B1C2E", "01JQ3K7Z9V2M8X4N6R5T0B1C2F"
	r.add(appD, publicSSO(), func(a *App) { a.SSOClient = aHash })
	r.add(appE, confidential(), func(a *App) { a.SSOClient = SSOClientRemoving })
	r.secrets.failFor = appA
	r.svc.MaterializeAll(t.Context())
	if _, ok := r.vault.put[appB]; !ok || len(r.vault.put) != 1 {
		t.Errorf("materialized %v, want only %s", r.vault.put, appB)
	}
	recs := r.rec.Matching(slog.LevelWarn, "")
	if len(recs) != 1 {
		t.Fatalf("%d WARN records", len(recs))
	}
	if ev, _ := logkittest.Attr(recs[0], "event"); ev != "apps.vault_materialize_failed" {
		t.Errorf("event %q", ev)
	}
	if id, _ := logkittest.Attr(recs[0], "app_id"); id != appA {
		t.Errorf("app_id %q", id)
	}
	if code, ok := logkittest.Attr(recs[0], "code"); !ok || code == "" {
		t.Error("no refusal code")
	}
	r.noLeak()
	// PausedFact ignores pending and removing rows; appA stays paused.
	if paused, err := r.svc.PausedFact(t.Context()); !paused || err != nil {
		t.Errorf("PausedFact %t %v, want paused by %s", paused, err, appA)
	}
	r.secrets.failFor = ""
	r.svc.MaterializeAll(t.Context())
	if paused, _ := r.svc.PausedFact(t.Context()); paused {
		t.Error("still paused: a pending or removing row counted")
	}
}

// TC-1027-02 (unit): the value never appears in a step result, log record or
// error across deploy, sweep, start-up materialization, an owner-secret
// re-materialization and delete; only the vault holds it.
func TestSecretNeverLeaks_TC1027_02(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, confidential(), nil)
	var seen []string
	res, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	seen = append(seen, string(res), fmt.Sprint(err))
	res, err = r.svc.SSOConvergeWorkflow().Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "sweep"})
	seen = append(seen, string(res), fmt.Sprint(err))
	r.svc.MaterializeAll(t.Context())
	seen = append(seen, fmt.Sprint(r.svc.Materialize(t.Context(), appA)))
	r.vault.putErr = errors.New("EACCES")
	seen = append(seen, fmt.Sprint(r.svc.Materialize(t.Context(), appA)))
	r.vault.putErr = nil
	if r.vault.put[appA] != ssoValue {
		t.Error("the vault does not hold the value")
	}
	res, err = r.run(r.svc.teardownStep(), appA)
	seen = append(seen, string(res), fmt.Sprint(err))
	r.noLeak(seen...)
}

// TC-1027-28 (apps half): a failed vault write fails the step with its
// sentence, and the client stays unadmitted (paused) at the door.
func TestSSOClient_TC1027_28_VaultWriteFails(t *testing.T) {
	r := newSSORig(t, false)
	r.vault.putErr = errors.New("permission denied")
	r.add(appA, confidential(), func(a *App) { a.SSOClient = aHash })
	_, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	if err == nil || err.Error() != "This app's sign-in secret could not be handed to the cluster's sign-in service, so it was not deployed." {
		t.Errorf("err %v", err)
	}
	if a, ok, _ := r.svc.AppClient(t.Context(), "app-"+appA); !ok || !a.SecretPaused {
		t.Errorf("door: %+v %t, want paused", a, ok)
	}
}

// TC-1027-42: an older install (sso, sso_off, record ”) and a row with only
// previous_sso never touch Clients, Secrets or Ready through deploy or
// delete, identity up or off; the only vault call is a local Remove, and
// the only other call the delete's local group-app row delete (identity up,
// geekdojo/geekdojo-brain#1205); the sweep selects neither.
func TestNeverHadAClient_TC1027_42(t *testing.T) {
	for _, off := range []bool{false, true} {
		r := newSSORig(t, off)
		r.ready.err = errors.New("starting")
		r.add(appA, confidential(), func(a *App) { a.SSOOff = true })
		r.add(appB, nil, nil)
		if _, err := r.store.db.Exec(`UPDATE apps SET previous_sso = ? WHERE id = ?`, `{"delivery":"env","client":"confidential","urls":"single","redirectPaths":["/cb"],"accountKey":"sub"}`, appB); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{appA, appB} {
			for _, step := range []jobs.WorkflowStep{r.svc.ssoClientStep(deploySpecAppID), r.svc.teardownStep()} {
				if _, err := r.run(step, id); err != nil {
					t.Errorf("off=%t %s %s: %v", off, id, step.Name, err)
				}
			}
		}
		for _, c := range r.callLog() {
			if c != "vault remove" && (off || !strings.HasPrefix(c, "group apps remove app-")) {
				t.Errorf("off=%t: call %q", off, c)
			}
		}
		if out, _ := r.svc.SSOConvergeWorkflow().Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "sweep"}); string(out) != `{"failed":0,"ok":0}` {
			t.Errorf("off=%t: sweep selected %s", off, out)
		}
	}
}

// TC-1027-45: a failed pending write calls no Ensure and fails the step; a
// pending app whose sign-in is turned off is torn down.
func TestClientRecord_TC1027_45(t *testing.T) {
	r := newSSORig(t, false)
	r.failRecord = "pending"
	r.add(appA, confidential(), nil)
	_, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA)
	if err == nil || err.Error() != "This app's sign-in record could not be saved, so the job stopped. Try again." {
		t.Errorf("err %v", err)
	}
	if slices.Contains(r.callLog(), "ensure") {
		t.Error("Ensure called after a failed pending write")
	}

	r = newSSORig(t, false)
	r.add(appA, confidential(), func(a *App) { a.SSOClient = SSOClientPending; a.SSOOff = true })
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
		t.Fatal(err)
	}
	want := []string{"ready", "record removing", "delete app-" + appA, "vault remove", "record "}
	if got := r.callLog(); !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
}

// F-1027-18: a removing record always continues the teardown, whatever the
// sso columns hold.
func TestRemovingContinuesTeardown_F1027_18(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, confidential(), func(a *App) { a.SSOClient = SSOClientRemoving })
	if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), appA); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(r.callLog(), "ensure") || r.get(appA).SSOClient != "" {
		t.Errorf("calls %v record %q", r.callLog(), r.get(appA).SSOClient)
	}
}

// TC-1027-43: an owner-secret write to a hash-record owner-secret app
// rematerializes; a failure logs WARN and Set still succeeds; other apps
// rematerialize nothing.
func TestOperatorSecrets_TC1027_43_Rematerialize(t *testing.T) {
	for name, c := range map[string]struct {
		sso    *tileschema.SSO
		record string
		secret string
		want   bool
	}{
		"owner-secret hash":    {ownerSecret(), aHash, tileschema.SSOClientSecretName, true},
		"owner-secret pending": {ownerSecret(), SSOClientPending, tileschema.SSOClientSecretName, false},
		"confidential hash":    {confidential(), aHash, tileschema.SSOClientSecretName, false},
		"another secret":       {ownerSecret(), aHash, "db-password", false},
	} {
		for _, fail := range []bool{false, true} {
			app := &App{ID: testAppID, SSO: c.sso, SSOClient: c.record,
				OperatorSecrets: []tileschema.OperatorSecret{{Name: c.secret}}}
			r := newOpSvcRig(t, app)
			log, rec := logkittest.New()
			r.svc.log = log
			if fail {
				r.rematErr = errors.New("permission denied")
			}
			v := secret.New([]byte(ssoValue))
			err := r.svc.Set(t.Context(), "s-admin", testAppID, c.secret, v)
			v.Destroy()
			if err != nil {
				t.Fatalf("%s: Set = %v", name, err)
			}
			if got := len(r.remats) == 1; got != c.want {
				t.Errorf("%s: rematerialized %v", name, r.remats)
			}
			warns := rec.Matching(slog.LevelWarn, "")
			if fail && c.want {
				if len(warns) != 1 {
					t.Fatalf("%s: %d WARN", name, len(warns))
				}
				if ev, _ := logkittest.Attr(warns[0], "event"); ev != "apps.vault_materialize_failed" {
					t.Errorf("%s: event %q", name, ev)
				}
				if id, _ := logkittest.Attr(warns[0], "app_id"); id != testAppID {
					t.Errorf("%s: app_id %q", name, id)
				}
			}
			if strings.Contains(rec.Text(), ssoValue) {
				t.Errorf("%s: the value reached the log", name)
			}
		}
	}
}

// TC-1027-25: an upgrade that first brings sso to a row sets sso_off, keeps
// the record ” and the platform values say the app keeps its own login,
// with no identity call; a fresh install with sso has sso_off 0 and sign-in
// on; an upgrade from sso to sso leaves sso_off as it was.
func TestOlderInstallKeepsItsLogin_TC1027_25(t *testing.T) {
	ctx := t.Context()
	r := newSSORig(t, false)
	older := r.add(appA, nil, nil)
	upgrade := func(a *App, sso *tileschema.SSO) *App {
		t.Helper()
		if err := r.store.UpgradeCompose(ctx, a.ID, a.ComposeSHA256, ComposeUpgrade{ComposeYAML: "services: {x: {}}", SSO: sso}, time.Now()); err != nil {
			t.Fatal(err)
		}
		return r.get(a.ID)
	}
	older = upgrade(older, confidential())
	if !older.SSOOff || older.SSOClient != "" {
		t.Errorf("older install after upgrade: sso_off %t record %q", older.SSOOff, older.SSOClient)
	}
	if _, err := r.run(r.svc.ssoClientStep(composeChangeSpecAppID), appA); err != nil {
		t.Fatal(err)
	}
	if got := r.callLog(); !slices.Equal(got, []string{"vault remove"}) {
		t.Errorf("older install: calls %v", got)
	}
	plat := testPlatform(t)
	env, err := plat.For(older)
	if err != nil || env[tileschema.PlatformSSOEnabledKey] != "false" || env[tileschema.PlatformLocalLoginKey] != "true" {
		t.Errorf("older install values %v %v", env, err)
	}

	fresh := r.add(appB, confidential(), nil)
	if fresh.SSOOff {
		t.Error("a fresh install with sso has sso_off set")
	}
	env, err = plat.For(fresh)
	if err != nil || env[tileschema.PlatformSSOEnabledKey] != "true" || env[tileschema.PlatformLocalLoginKey] != "false" {
		t.Errorf("fresh values %v %v", env, err)
	}
	if again := upgrade(fresh, confidential()); again.SSOOff {
		t.Error("an sso to sso upgrade set sso_off")
	}
	if again := upgrade(older, confidential()); !again.SSOOff {
		t.Error("an sso to sso upgrade cleared sso_off")
	}
}

// TC-1027-26: on a cluster upgraded from the previous release (every row's
// record ”, columns at their defaults; the schema leg is
// TestStore_SSOLifeCycle (e)), every app deploys with no identity call, and
// the door holds no app client, as NoAppClients held none before.
func TestPreviousRelease_TC1027_26(t *testing.T) {
	r := newSSORig(t, false)
	r.ready.err = errors.New("starting")
	r.add(appA, nil, nil)
	r.add(appB, nil, nil)
	for _, id := range []string{appA, appB} {
		if _, err := r.run(r.svc.ssoClientStep(deploySpecAppID), id); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := r.svc.AppClient(t.Context(), "app-"+id); ok || err != nil {
			t.Errorf("%s: the door holds it (%v)", id, err)
		}
	}
	for _, c := range r.callLog() {
		if c != "vault remove" {
			t.Errorf("call %q", c)
		}
	}
	if b, err := r.svc.Bindings(t.Context()); len(b) != 0 || err != nil {
		t.Errorf("bindings %v %v", b, err)
	}
}
