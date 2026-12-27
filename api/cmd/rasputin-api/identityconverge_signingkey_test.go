package main

import (
	"context"
	cryptorand "crypto/rand"
	"log/slog"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// rotationServer records SetSigningKeyRotation.
type rotationServer struct {
	calls int
	got   apipkg.SigningKeyRotation
}

func (s *rotationServer) SetSigningKeyRotation(k apipkg.SigningKeyRotation) { s.calls++; s.got = k }

type sentinelReader struct{ tag int }

func (*sentinelReader) Read(p []byte) (int, error) { return cryptorand.Read(p) }

// noIdentityRestores is a ledger that holds no identity restore.
type noIdentityRestores struct{}

func (noIdentityRestores) LatestRestore(context.Context) (string, error) { return "", nil }

// emptyAdmin answers every Admin API call with nothing.
type emptyAdmin struct{}

func (emptyAdmin) Admin(context.Context, string, string, any, any) (idclient.Response, error) {
	return idclient.Response{Status: 200}, nil
}

// field reads an unexported field of the struct p points to, by path.
func field(p any, path ...string) reflect.Value {
	v := reflect.ValueOf(p).Elem()
	for _, f := range path {
		v = v.FieldByName(f)
	}
	return v
}

// TC-1033-26: under keycloak the Keeper is built with main's d.rand (crypto/rand.Reader),
// main's clock and logger and the converger's realm lock; it is the
// converger's SigningKey, an admin sink on the drain, the rotate workflow's
// and the server's rotation; its alert joins the identity alerts. Outside
// keycloak there is no Keeper and the server's field is never set, so it
// stays a true nil (F-1033-08) and the route answers 503
// (TestRotateSigningKey_TC1033_25_TheRoute, unwired).
func TestIdentityConvergeWiring_TC1033_26_SigningKey(t *testing.T) {
	st, err := identityStateWiring(identityDeps(t, identityModeKeycloak, &identityCounts{}))
	if err != nil {
		t.Fatal(err)
	}
	d := convergeDeps(t, identityModeKeycloak, &st)
	// main passes crypto/rand.Reader as d.rand; a reader of the test's own
	// shows that d.rand is what reaches the Keeper.
	sentinel := &sentinelReader{tag: 1033}
	d.rand = sentinel
	w, err := identityConvergeWiring(d)
	if err != nil {
		t.Fatal(err)
	}
	k := w.keeper
	if k == nil {
		t.Fatal("no Keeper under keycloak")
	}
	if r := field(k, "d", "Rand").Elem(); r.Kind() != reflect.Pointer || r.Pointer() != reflect.ValueOf(sentinel).Pointer() {
		t.Error("the Keeper's Rand is not the wiring's d.rand")
	}
	if field(k, "d", "Now").Pointer() != reflect.ValueOf(d.now).Pointer() || field(k, "d", "Log").Pointer() != reflect.ValueOf(d.log).Pointer() {
		t.Error("the Keeper's clock or logger is not main's")
	}
	if field(k, "d", "Lock").Pointer() != field(w.converger, "d", "Lock").Pointer() {
		t.Error("the Keeper and the converger hold different realm locks")
	}
	if sk := field(w.converger, "d", "SigningKey").Elem(); sk.Kind() != reflect.Pointer || sk.Pointer() != reflect.ValueOf(k).Pointer() {
		t.Error("the converger's SigningKey is not the Keeper")
	}
	if !slices.ContainsFunc(w.eventSinks().admin, func(s events.AdminSink) bool { return s == events.AdminSink(k) }) {
		t.Error("the Keeper is not an admin sink on the drain")
	}
	if !slices.ContainsFunc(w.workflows, func(wf jobs.Workflow) bool { return wf.Kind == signingkey.RotateKind && !wf.System }) {
		t.Error("the rotate workflow is not registered")
	}
	srv := &rotationServer{}
	w.installSigningKey(srv)
	if srv.calls != 1 || srv.got != apipkg.SigningKeyRotation(k) {
		t.Errorf("installSigningKey set %v (%d calls), want the Keeper", srv.got, srv.calls)
	}

	// The alerts composition carries the Keeper's alert: a Keeper whose
	// Check found no signing key at all raises it.
	raised, err := signingkey.New(signingkey.Deps{Admin: emptyAdmin{}, Settings: openSetupStore(t), Restores: noIdentityRestores{}, Realm: identityRealm,
		Lock: &sync.Mutex{}, Rand: cryptorand.Reader, Now: time.Now, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := raised.Check(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	w.keeper = raised
	var ids []string
	for _, a := range w.alerts(t.Context(), time.Now()) {
		ids = append(ids, a.ID)
	}
	if !slices.Equal(ids, []string{signingkey.AlertID}) {
		t.Errorf("identity alerts %v, want the signing-key alert", ids)
	}

	for _, mode := range []string{identityModeOff, identityModeMock} {
		off, err := identityConvergeWiring(identityConvergeDeps{mode: mode})
		srv := &rotationServer{}
		off.installSigningKey(srv)
		if err != nil || off.keeper != nil || srv.calls != 0 {
			t.Errorf("%s: keeper %v, %d install calls; want none", mode, off.keeper, srv.calls)
		}
	}
}

// TC-1033-57: under keycloak the Keeper reads restores from the wiring's
// job ledger, and the runner's m0001 is wrapped (by keeper.Reinstalled, which
// TC-1033-59 proves end to end) while m0002 and m0003 are the originals.
// Outside keycloak nothing is built (TC-1033-26 above). signingkey.New's
// refusal of a nil Restores is TestNew_RefusesIncompleteDeps.
func TestIdentityConvergeWiring_TC1033_57_Restores(t *testing.T) {
	st, err := identityStateWiring(identityDeps(t, identityModeKeycloak, &identityCounts{}))
	if err != nil {
		t.Fatal(err)
	}
	d := convergeDeps(t, identityModeKeycloak, &st)
	w, err := identityConvergeWiring(d)
	if err != nil {
		t.Fatal(err)
	}
	restores := field(w.keeper, "d", "Restores").Elem()
	if restores.Type() != reflect.TypeFor[identitystate.Restores]() {
		t.Fatalf("the Keeper's Restores is %v, want identitystate.Restores", restores.Type())
	}
	if l := restores.FieldByName("Ledger").Elem(); l.Type() != reflect.TypeFor[*jobs.Store]() || l.Pointer() != reflect.ValueOf(d.ledger).Pointer() {
		t.Error("the Keeper's Restores does not read the wiring's job ledger")
	}
	all := field(w.migrations, "d", "All")
	if all.Len() != len(migrations.All) || all.Len() != 3 {
		t.Fatalf("the runner has %d migrations, want 3", all.Len())
	}
	for i, orig := range migrations.All {
		got := all.Index(i).FieldByName("Apply").Pointer()
		if wrapped := i == migrations.SigningKeyID-1; (got == reflect.ValueOf(orig.Apply).Pointer()) == wrapped {
			t.Errorf("migration %d: wrapped %v", orig.ID, !wrapped)
		}
	}
}
