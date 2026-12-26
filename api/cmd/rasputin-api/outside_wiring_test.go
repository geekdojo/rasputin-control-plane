package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/dbutil"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// outsideRunner records registrations and refuses every submission.
type outsideRunner struct{ fakeRegistry }

func (*outsideRunner) SubmitFor(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
	return nil, errors.New("not here")
}

// countedSecrets answers every read with one value and counts the reads.
type countedSecrets struct{ reads atomic.Int32 }

func (c *countedSecrets) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	c.reads.Add(1)
	return secrets.Secret{Value: secret.New([]byte("s3cret-value-0123"))}, nil
}
func (*countedSecrets) Create(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 1, nil
}
func (*countedSecrets) Replace(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 1, nil
}
func (*countedSecrets) Delete(context.Context, secrets.Actor, secrets.Ref) error { return nil }

type memVault struct {
	mu sync.Mutex
	m  map[string]bool
}

func (v *memVault) PutClient(id string, _ secret.Value) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.m[id] = true
	return nil
}
func (v *memVault) RemoveClient(id string) error {
	v.mu.Lock()
	delete(v.m, id)
	v.mu.Unlock()
	return nil
}
func (v *memVault) MaterializedClient(id string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.m[id]
}

// outsideRig is buildOutside under mode over a fresh database, with a
// second handle on the outside table for the test's own rows.
type outsideRig struct {
	w       outsideWiring
	runner  *outsideRunner
	secrets *countedSecrets
	store   *outside.Store
	db      string
	rec     *logkittest.Recorder
	err     error
}

func newOutsideRig(t *testing.T, mode string) *outsideRig {
	t.Helper()
	db := filepath.Join(t.TempDir(), "rasputin.db")
	log, rec := logkittest.New()
	r := &outsideRig{runner: &outsideRunner{}, secrets: &countedSecrets{}, db: db, rec: rec}
	r.w, r.err = buildOutside(t.Context(), outsideDeps{mode: mode, dbPath: db, late: &ssoIdentityLate{}, vault: &memVault{m: map[string]bool{}},
		secrets: r.secrets, storeState: appStoreState{}, runner: r.runner, now: time.Now, log: log})
	if mode == identityModeKeycloak {
		st, err := outside.OpenStore(t.Context(), db)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		r.store = st
	}
	return r
}

func (r *outsideRig) row(t *testing.T, row outside.Row) outside.Row {
	t.Helper()
	got, err := r.store.Insert(t.Context(), row)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// breakTable makes every read of the outside table fail.
func (r *outsideRig) breakTable(t *testing.T) {
	t.Helper()
	db, err := dbutil.Open(t.Context(), r.db, "", "outside-test")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), "DROP TABLE outside_apps"); err != nil {
		t.Fatal(err)
	}
}

const (
	deviceID   = "https://fw.example/saml"
	deviceSpec = `{"name":"Firebox","entityId":"https://fw.example/saml","acs":["https://fw.example/acs"]}`
)

func readyDevice() outside.Row {
	return outside.Row{ClientID: deviceID, Name: "Firebox", Kind: outside.KindDevice, Protocol: outside.ProtocolSAML,
		Shape: outside.ShapeRole, State: outside.StateReady, Spec: deviceSpec}
}

func badRow() outside.Row {
	return outside.Row{ClientID: "https://bad.example/saml", Name: "bad", Kind: "proxy", Protocol: outside.ProtocolSAML,
		Shape: outside.ShapeRole, State: outside.StateReady, Spec: `{}`}
}

func server(name, shape, job string, secretSet bool) outside.Row {
	client := "public"
	if secretSet {
		client = "secret"
	}
	return outside.Row{Name: name, Kind: outside.KindServer, Protocol: outside.ProtocolOIDC, Shape: shape, State: outside.StateReady,
		SecretSet: secretSet, JobID: job, Spec: `{"name":"` + name + `","client":"` + client + `","redirectUris":["https://x.example/cb"]}`}
}

func catalogOf(m map[string]flows.Variant, err error) func(context.Context) (map[string]flows.Variant, error) {
	return func(context.Context) (map[string]flows.Variant, error) { return m, err }
}

// recordingOutsideServer records the four setters.
type recordingOutsideServer struct{ calls []string }

func (s *recordingOutsideServer) SetOutsideApps(apipkg.OutsideApps) {
	s.calls = append(s.calls, "outside")
}
func (s *recordingOutsideServer) SetReimport(apipkg.Reimports) { s.calls = append(s.calls, "reimport") }
func (s *recordingOutsideServer) SetSigningCert(apipkg.SigningCert) {
	s.calls = append(s.calls, "cert")
}
func (s *recordingOutsideServer) SetModeReader(apipkg.ModeReader) { s.calls = append(s.calls, "mode") }

func testKeeper(t *testing.T) *signingkey.Keeper {
	t.Helper()
	k, err := signingkey.New(signingkey.Deps{Admin: groupsAdmin{}, Settings: openSetupStore(t), Restores: noIdentityRestores{}, Realm: identityRealm, Lock: &sync.Mutex{},
		Rand: strings.NewReader(""), Now: time.Now, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TC-1032-41: under keycloak buildOutside registers exactly the three
// client kinds, none System; main.go builds it before wireAccounts, which
// precedes identityConv.register and runner.Recover.
func TestBuildOutside_TC1032_41(t *testing.T) {
	r := newOutsideRig(t, identityModeKeycloak)
	if r.err != nil {
		t.Fatal(r.err)
	}
	var kinds []string
	for _, wf := range r.runner.wfs {
		kinds = append(kinds, wf.Kind)
		if wf.System {
			t.Errorf("%s is System", wf.Kind)
		}
	}
	if !reflect.DeepEqual(kinds, []string{outside.KindAdd, outside.KindEdit, outside.KindRemove}) {
		t.Errorf("registered %v", kinds)
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	main := string(src)
	order := []string{"buildOutside(", "wireAccounts(", "identityConv.register(runner)", "runner.Recover(ctx)"}
	last := -1
	for _, s := range order {
		i := strings.Index(main, s)
		if i <= last {
			t.Fatalf("main.go: %q at %d is not after the one before it (%d)", s, i, last)
		}
		last = i
	}
}

// TC-1032-43: outside keycloak nothing is built, registered or installed;
// the zero wiring's sources are empty and the merge is the catalog's alone.
func TestBuildOutside_TC1032_43_ZeroOutsideKeycloak(t *testing.T) {
	for _, mode := range []string{"", identityModeOff, identityModeMock, "Keycloak"} {
		r := newOutsideRig(t, mode)
		if r.err != nil || r.w.svc != nil || len(r.runner.wfs) != 0 {
			t.Errorf("mode %q: %+v %v, registered %d", mode, r.w, r.err, len(r.runner.wfs))
		}
		srv := &recordingOutsideServer{}
		r.w.install(t.Context(), srv, testKeeper(t), openSetupStore(t), nil)
		if len(srv.calls) != 0 {
			t.Errorf("mode %q: install called %v", mode, srv.calls)
		}
		catalog := map[string]flows.Variant{"app-x": flows.AppClients}
		got, err := mergeBindings(catalogOf(catalog, nil), r.w.bindings)(t.Context())
		if err != nil || !reflect.DeepEqual(got, catalog) {
			t.Errorf("mode %q: merge %v %v", mode, got, err)
		}
		if r.w.appClients() != (policy.NoAppClients{}) {
			t.Errorf("mode %q: appClients %T", mode, r.w.appClients())
		}
		if apps, err := r.w.groupApps().GroupApps(t.Context()); len(apps) != 0 || err != nil {
			t.Errorf("mode %q: groupApps %v %v", mode, apps, err)
		}
		conv, err := identityConvergeWiring(identityConvergeDeps{mode: mode})
		reg := &fakeRegistry{}
		conv.register(reg)
		if err != nil || len(reg.wfs) != 0 {
			t.Errorf("mode %q: identityConvergeWiring registered %d, %v", mode, len(reg.wfs), err)
		}
	}
	// A non-zero wiring with a nil keeper installs nothing either.
	r := newOutsideRig(t, identityModeKeycloak)
	srv := &recordingOutsideServer{}
	r.w.install(t.Context(), srv, nil, openSetupStore(t), nil)
	if len(srv.calls) != 0 {
		t.Errorf("a nil keeper: install called %v", srv.calls)
	}
	// Under keycloak a missing collaborator is an error.
	if _, err := buildOutside(t.Context(), outsideDeps{mode: identityModeKeycloak}); err == nil {
		t.Error("buildOutside with no collaborators passed")
	}
}

// TC-1032-42: onStoreFirstReady with no store runs once, now, bounded; with
// a store it registers once and runs only when the store fires; install's
// MaterializeAll pass follows the same rule.
func TestOnStoreFirstReady_TC1032_42(t *testing.T) {
	ran := make(chan time.Time, 2)
	start := time.Now()
	onStoreFirstReady(t.Context(), nil, func(ctx context.Context) {
		d, ok := ctx.Deadline()
		if !ok {
			d = time.Time{}
		}
		ran <- d
	})
	select {
	case d := <-ran:
		if d.IsZero() || d.After(time.Now().Add(vaultMaterializeTimeout)) || d.Before(start) {
			t.Errorf("deadline %v, want within vaultMaterializeTimeout of the call", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("onStoreFirstReady with no store never ran the pass within 10s")
	}
	select {
	case <-ran:
		t.Error("the pass ran twice")
	case <-time.After(100 * time.Millisecond):
	}

	held := &countingFirstReady{}
	calls := 0
	var deadline bool
	onStoreFirstReady(t.Context(), held, func(ctx context.Context) { calls++; _, deadline = ctx.Deadline() })
	if held.registered != 1 || calls != 0 {
		t.Fatalf("registered %d, ran %d before the store fired", held.registered, calls)
	}
	held.fn(t.Context())
	if calls != 1 || !deadline {
		t.Errorf("ran %d, deadline %v after the store fired", calls, deadline)
	}

	// install: MaterializeAll once, at once with no store.
	r := newOutsideRig(t, identityModeKeycloak)
	r.row(t, server("P", outside.ShapeRole, "j1", true))
	srv := &recordingOutsideServer{}
	r.w.install(t.Context(), srv, testKeeper(t), openSetupStore(t), nil)
	if !reflect.DeepEqual(srv.calls, []string{"outside", "reimport", "cert", "mode"}) {
		t.Errorf("setters %v", srv.calls)
	}
	end := time.Now().Add(10 * time.Second)
	for r.secrets.reads.Load() == 0 && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := r.secrets.reads.Load(); n != 1 {
		t.Errorf("MaterializeAll read %d secrets, want 1 (one pass over one confidential client)", n)
	}
	// With a held store, only when it fires.
	r2 := newOutsideRig(t, identityModeKeycloak)
	r2.row(t, server("P", outside.ShapeRole, "j1", true))
	first := &heldFirstReady{}
	r2.w.install(t.Context(), &recordingOutsideServer{}, testKeeper(t), openSetupStore(t), first)
	time.Sleep(100 * time.Millisecond)
	if r2.secrets.reads.Load() != 0 {
		t.Error("MaterializeAll ran before the store fired")
	}
	first.fire(t.Context())
	if r2.secrets.reads.Load() != 1 {
		t.Errorf("after the store fired: %d reads", r2.secrets.reads.Load())
	}
}

type countingFirstReady struct {
	registered int
	fn         func(context.Context)
}

func (c *countingFirstReady) OnFirstReady(_ context.Context, fn func(context.Context)) {
	c.registered++
	c.fn = fn
}

// TC-1032-39 (the cmd leg): a shared client id keeps the catalog's variant,
// is logged at ERROR, and the merge succeeds; a read error fails it.
func TestMergeBindings_TC1032_39(t *testing.T) {
	log, rec := logkittest.New()
	out := outsideBindings{read: catalogOf(map[string]flows.Variant{"app-X": flows.NetworkDevices, deviceID: flows.NetworkDevices}, nil), log: log}
	got, err := mergeBindings(catalogOf(map[string]flows.Variant{"app-X": flows.AppClients}, nil), out)(t.Context())
	if err != nil || got["app-X"] != flows.AppClients || got[deviceID] != flows.NetworkDevices || len(got) != 2 {
		t.Errorf("merge %v %v", got, err)
	}
	if !strings.Contains(rec.Text(), "event=identity.outside.client_id_taken") || !strings.Contains(rec.Text(), "client_id=app-X") ||
		len(rec.Matching(slog.LevelError, "")) != 1 {
		t.Errorf("records:\n%s", rec.Text())
	}
	if _, err := mergeBindings(catalogOf(nil, errors.New("apps down")), out)(t.Context()); err == nil {
		t.Error("a catalog read error passed")
	}
	if _, err := mergeBindings(catalogOf(nil, nil), outsideBindings{read: catalogOf(nil, errors.New("outside down")), log: log})(t.Context()); err == nil {
		t.Error("an outside read error passed")
	}
}

// TC-1032-29 and TC-1032-38 (the wiring leg): seeding over the merge pauses
// a ready device while the rules are not intact and leaves a catalog app's
// binding; one unreadable row neither fails seeding nor converge's Inputs,
// and is logged; either store unreadable fails seeding.
func TestSeedOutsideBindings_TC1032_29_38(t *testing.T) {
	st, err := identityStateWiring(identityDeps(t, identityModeKeycloak, &identityCounts{}))
	if err != nil {
		t.Fatal(err)
	}
	r := newOutsideRig(t, identityModeKeycloak)
	r.row(t, readyDevice())
	catalog := catalogOf(map[string]flows.Variant{"app-X": flows.AppClients}, nil)
	seed := func(cat func(context.Context) (map[string]flows.Variant, error)) (identityConverge, identityConvergeDeps, error) {
		d := convergeDeps(t, identityModeKeycloak, &st)
		d.appBindings = mergeBindings(cat, r.w.bindings)
		w, err := identityConvergeWiring(d)
		if err != nil {
			t.Fatal(err)
		}
		return w, d, w.converger.SeedBindings(t.Context())
	}
	w, _, err := seed(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if !w.converger.ClientPaused(deviceID) || w.converger.ClientPaused("app-X") {
		t.Errorf("paused: device %v, catalog app %v", w.converger.ClientPaused(deviceID), w.converger.ClientPaused("app-X"))
	}
	r.row(t, badRow())
	w, d, err := seed(catalog)
	if err != nil || !w.converger.ClientPaused(deviceID) {
		t.Errorf("with a bad row: seed %v, device paused %v", err, w.converger.ClientPaused(deviceID))
	}
	if _, err := d.inputs(func(context.Context) bool { return true })(t.Context()); err != nil {
		t.Errorf("converge's Inputs with a bad row: %v", err)
	}
	if !strings.Contains(r.rec.Text(), "identity.outside.row_unreadable") || !strings.Contains(r.rec.Text(), "client_id=https://bad.example/saml") {
		t.Errorf("records:\n%s", r.rec.Text())
	}
	if _, _, err := seed(catalogOf(nil, errors.New("apps down"))); err == nil {
		t.Error("the catalog store unreadable: seeding passed")
	}
	r.breakTable(t)
	if _, _, err := seed(catalog); err == nil {
		t.Error("the outside store unreadable: seeding passed")
	}
}

// TC-1032-20: the group-app source lists the ready outside servers by
// shape and leaves out an unreadable row; a group can choose a groups-shaped
// one and is refused a role-shaped one by name; a store error fails the read.
func TestOutsideGroupApps_TC1032_20(t *testing.T) {
	r := newOutsideRig(t, identityModeKeycloak)
	r.row(t, server("Grafana", outside.ShapeGroups, "j1", false))
	r.row(t, server("Proxmox", outside.ShapeRole, "j2", false))
	r.row(t, badRow())
	apps, err := groupAppSource(fakeShapedApps{}, r.w.groupApps()).GroupApps(t.Context())
	want := []accounts.GroupApp{{ClientID: flows.ConsoleClient, Name: "Rasputin", Shape: accounts.ShapeRole},
		{ClientID: "ext-1", Name: "Grafana", Shape: accounts.ShapeGroups}, {ClientID: "ext-2", Name: "Proxmox", Shape: accounts.ShapeRole}}
	if err != nil || !reflect.DeepEqual(apps, want) {
		t.Fatalf("listed %+v, %v", apps, err)
	}
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "accounts.db"))
	d.admin = noRoleGroupsAdmin{}
	d.outside = r.w.groupApps()
	acct, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	admin := auth.Principal{Sub: "sub-a", Roles: []string{"admin"}}.Submitter()
	ask := func(clients string) error {
		_, err := acct.requests.Request(t.Context(), admin, "sid", accounts.RequestInput{Kind: accounts.KindSetGroupApps,
			Spec: []byte(`{"groupId":"g1","clients":` + clients + `}`)})
		return err
	}
	if err := ask(`["ext-1"]`); err == nil || err.Error() != "not here" {
		t.Errorf("the groups-shaped app: %v, want the runner's refusal", err)
	}
	var dr *accounts.DefinitionRefused
	if err := ask(`["ext-2"]`); !errors.As(err, &dr) || dr.Code != "group_app_takes_role" ||
		dr.Sentence != "Proxmox gets access from a role, not from group names, so it can't be chosen for a group. Nothing was changed." {
		t.Errorf("the role-shaped app: %v", err)
	}
	r.breakTable(t)
	if _, err := groupAppSource(fakeShapedApps{}, r.w.groupApps()).GroupApps(t.Context()); err == nil {
		t.Error("a store read error listed apps")
	}
}
