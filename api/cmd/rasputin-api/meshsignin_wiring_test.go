package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The private network's sign-in at the home door, wiring half
// (geekdojo/geekdojo-brain#1035).

const fixtureMeshSecret = "fixture-mesh-wiring-secret-0123456789"

// TC-1035-15: the join rule is one function, the two app roles from the
// accounts constants, and the root's AllowedGroups is it.
func TestMeshJoinGroups_TC1035_15(t *testing.T) {
	want := []string{string(accounts.AppUser), string(accounts.AppAdmin)}
	if got := meshJoinGroups(); !slices.Equal(got, want) || !slices.Equal(want, []string{"user", "admin"}) {
		t.Errorf("meshJoinGroups() = %v, want %v ([user admin])", got, want)
	}
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	if c := meshSignInConfig(identityModeKeycloak, table, nil, "ci.local"); c == nil || !slices.Equal(c.AllowedGroups, meshJoinGroups()) {
		t.Errorf("the root's sign-in %+v, want AllowedGroups = meshJoinGroups()", c)
	}
}

// TC-1035-16 (the config table) and TC-1035-03 (the root's half): sign-in
// is off outside keycloak and for a cluster id the door table refuses; for
// keycloak and ci it names the home door, both hosts and rasputin-mesh, and
// never sets the test-only override.
func TestMeshSignInConfig_TC1035_16_03(t *testing.T) {
	for _, tc := range []struct {
		name, mode, cid string
	}{
		{"off", "", "ci"},
		{"mock", identityModeMock, "ci"},
		{"empty cid", identityModeKeycloak, ""},
		{"sso- cid", identityModeKeycloak, "sso-ci"},
	} {
		table, err := doors.New(tc.cid)
		host := ""
		if tc.cid != "" {
			host = tc.cid + ".local"
		}
		if c := meshSignInConfig(tc.mode, table, err, host); c != nil {
			t.Errorf("%s: %+v, want nil", tc.name, c)
		}
	}
	table, err := doors.New("ci")
	c := meshSignInConfig(identityModeKeycloak, table, err, "ci.local")
	if c == nil {
		t.Fatal("keycloak and ci: nil")
	}
	if c.Issuer != "https://sso-ci.local/realms/rasputin" || c.ClientID != "rasputin-mesh" ||
		!slices.Equal(c.Hosts, []string{"ci.local", "sso-ci.local"}) {
		t.Errorf("keycloak and ci: %+v", c)
	}
	if c.RequireIssuerAtStart {
		t.Error("the root's sign-in sets RequireIssuerAtStart (TC-1035-03)")
	}
}

// testSignInSupervisor is a docker supervisor with sign-in, never started.
func testSignInSupervisor(t *testing.T) (*mesh.DockerSupervisor, *mesh.SignInConfig) {
	t.Helper()
	sup, si, _ := testSignInSupervisorCA(t)
	return sup, si
}

// testSignInSupervisorCA is testSignInSupervisor and its controlplane CA.
func testSignInSupervisorCA(t *testing.T) (*mesh.DockerSupervisor, *mesh.SignInConfig, *tlsca.CA) {
	t.Helper()
	cp, err := tlsca.Ensure(tlsca.ControlplaneConfig(), t.TempDir(), "test", tlscatest.Deps())
	if err != nil {
		t.Fatal(err)
	}
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	si := meshSignInConfig(identityModeKeycloak, table, nil, "ci.local")
	md := testMeshDocker(t)
	md.signIn = si
	t.Setenv("RASPUTIN_HEADSCALE_URL", "https://ci.local")
	sup, err := newDockerSupervisor(t.TempDir(), cp, md)
	if err != nil {
		t.Fatal(err)
	}
	return sup, si, cp
}

type readyMonitor struct{}

func (readyMonitor) Ready(context.Context) error { return nil }

// TC-1035-16 (the wiring's half): the watch, its trigger and entry are built
// only for a self-hosted supervisor with sign-in set, and a missing
// collaborator, an empty issuer or a CA PEM with no certificate is refused.
func TestMeshSignInWiring_TC1035_16(t *testing.T) {
	sup, si, cp := testSignInSupervisorCA(t)
	log, _ := logkittest.New()
	full := meshSignInDeps{sup: sup, signIn: si, session: &secretAdmin{}, monitor: readyMonitor{}, ledger: openJobStore(t), now: time.Now, log: log,
		caPEM: cp.CertPEM, doorAddr: "127.0.0.1:443"}
	for name, d := range map[string]meshSignInDeps{
		"no supervisor": {signIn: si, session: full.session, monitor: full.monitor, ledger: full.ledger, now: time.Now, log: log},
		"no sign-in":    {sup: sup, session: full.session, monitor: full.monitor, ledger: full.ledger, now: time.Now, log: log},
	} {
		w, err := meshSignInWiring(d)
		if err != nil || w.watch != nil || w.workflow != nil || w.entry != nil || w.alerts() != nil {
			t.Errorf("%s: %+v, %v; want nothing built", name, w, err)
		}
	}
	w, err := meshSignInWiring(full)
	if err != nil || w.watch == nil || w.workflow == nil || w.entry == nil || w.alerts() == nil {
		t.Fatalf("self-hosted with sign-in: %+v, %v", w, err)
	}
	if w.workflow.Kind != mesh.SignInKind || !w.workflow.System || w.entry.Kind != mesh.SignInKind || w.entry.Interval != storeAuditCheckEvery {
		t.Errorf("workflow %s system %t entry %s every %v", w.workflow.Kind, w.workflow.System, w.entry.Kind, w.entry.Interval)
	}
	noSession := full
	noSession.session = nil
	if _, err := meshSignInWiring(noSession); err == nil {
		t.Error("a nil session is accepted")
	}
	noIssuer := full
	si2 := *si
	si2.Issuer = ""
	noIssuer.signIn = &si2
	if w, err := meshSignInWiring(noIssuer); err == nil || w.watch != nil {
		t.Errorf("an empty issuer: %+v, %v; want an error and no watch", w, err)
	}
	noCA := full
	noCA.caPEM = []byte("not a certificate")
	if w, err := meshSignInWiring(noCA); err == nil || w.watch != nil {
		t.Errorf("a CA PEM with no certificate: %+v, %v; want an error and no watch", w, err)
	}
}

// TC-1035-16 (doorDialAddr): a wildcard or empty host dials the loopback,
// an explicit host is kept, and no https address stays empty.
func TestDoorDialAddr_TC1035_16(t *testing.T) {
	for in, want := range map[string]string{
		":443":           "127.0.0.1:443",
		"0.0.0.0:443":    "127.0.0.1:443",
		"[::]:443":       "127.0.0.1:443",
		"127.0.0.1:8443": "127.0.0.1:8443",
		"192.0.2.10:443": "192.0.2.10:443",
		"":               "",
	} {
		if got := doorDialAddr(in); got != want {
			t.Errorf("doorDialAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

// countDoor counts the probes it was asked to make.
type countDoor struct{ calls int }

func (d *countDoor) Answers(context.Context) error { d.calls++; return nil }

// flipMonitor is an identity service whose readiness the test sets.
type flipMonitor struct{ err error }

func (m *flipMonitor) Ready(context.Context) error { return m.err }

// F-1035-20: while the identity service is not ready, the door reads as not
// answering and is not dialed; once ready, the probe is asked.
func TestReadyDoor_F1035_20(t *testing.T) {
	ctx := context.Background()
	inner, mon := &countDoor{}, &flipMonitor{err: errors.New("keycloak.service is not answering")}
	d := readyDoor{ready: mon, door: inner}
	if err := d.Answers(ctx); err == nil || !strings.Contains(err.Error(), "not ready") || inner.calls != 0 {
		t.Errorf("not ready: %v, %d probes; want an error naming readiness and no probe", err, inner.calls)
	}
	mon.err = nil
	if err := d.Answers(ctx); err != nil || inner.calls != 1 {
		t.Errorf("ready: %v, %d probes; want nil and one probe", err, inner.calls)
	}
}

// TC-1035-17: the mesh client's redirect URI is Headscale's callback under
// its server_url while the doors are on and a self-hosted supervisor signs
// people in, and absent otherwise.
func TestConsoleConvergeInputs_TC1035_17_MeshRedirect(t *testing.T) {
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	sup, si := testSignInSupervisor(t)
	if sup.ServerURL() != "https://ci.local" {
		t.Fatalf("ServerURL %q", sup.ServerURL())
	}
	on := consoleConvergeInputs(true, "ci.local", table, meshCallbackURL(sup, si))
	if !slices.Equal(on.redirectURIs["rasputin-mesh"], []string{"https://ci.local/oidc/callback"}) {
		t.Errorf("doors on, self-hosted: rasputin-mesh %v", on.redirectURIs["rasputin-mesh"])
	}
	for name, in := range map[string]consoleInputs{
		"no supervisor": consoleConvergeInputs(true, "ci.local", table, meshCallbackURL(nil, si)),
		"no sign-in":    consoleConvergeInputs(true, "ci.local", table, meshCallbackURL(sup, nil)),
		"doors off":     consoleConvergeInputs(false, "ci.local", table, meshCallbackURL(sup, si)),
	} {
		if uris, ok := in.redirectURIs["rasputin-mesh"]; ok {
			t.Errorf("%s: rasputin-mesh has %v, want none", name, uris)
		}
	}
}

// secretAdmin is the Admin API as meshClientSecret reads it: the client
// lookup answers clients, the secret read answers secret, and either can
// fail.
type secretAdmin struct {
	calls     []string
	clients   string
	secret    string
	lookupErr error
	secretErr error
}

func (a *secretAdmin) Admin(_ context.Context, method, path string, _, out any) (idclient.Response, error) {
	a.calls = append(a.calls, method+" "+path)
	body, err := a.clients, a.lookupErr
	if strings.HasSuffix(path, "/client-secret") {
		body, err = a.secret, a.secretErr
	}
	if err != nil {
		return idclient.Response{}, err
	}
	if out != nil && body != "" {
		if err := json.Unmarshal([]byte(body), out); err != nil {
			return idclient.Response{}, err
		}
	}
	return idclient.Response{Status: http.StatusOK}, nil
}

// TC-1035-18: meshClientSecret looks the client up by clientId, reads its
// secret by id, and returns it as a secret.Value. A missing client, a
// non-2xx answer and an empty value are errors that do not carry the value.
func TestMeshClientSecret_TC1035_18(t *testing.T) {
	ctx := context.Background()
	a := &secretAdmin{clients: `[{"id":"c-7/x"}]`, secret: `{"type":"secret","value":"` + fixtureMeshSecret + `"}`}
	v, err := meshClientSecret{session: a}.MeshClientSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(v.Reveal()) != fixtureMeshSecret {
		t.Errorf("the value is %d bytes, not the fixture's", v.Len())
	}
	want := []string{"GET /admin/realms/rasputin/clients?clientId=rasputin-mesh", "GET /admin/realms/rasputin/clients/c-7%2Fx/client-secret"}
	if !slices.Equal(a.calls, want) {
		t.Errorf("calls %q, want %q", a.calls, want)
	}
	for name, tc := range map[string]struct {
		a    *secretAdmin
		want error
	}{
		"no client":    {&secretAdmin{clients: `[]`, secret: `{"value":"` + fixtureMeshSecret + `"}`}, mesh.ErrSignInClientMissing},
		"lookup 5xx":   {&secretAdmin{lookupErr: idclient.ErrUnreachable, secret: `{"value":"` + fixtureMeshSecret + `"}`}, idclient.ErrUnreachable},
		"secret 403":   {&secretAdmin{clients: `[{"id":"c"}]`, secretErr: idclient.ErrForbidden}, idclient.ErrForbidden},
		"empty value":  {&secretAdmin{clients: `[{"id":"c"}]`, secret: `{"type":"secret","value":""}`}, mesh.ErrSignInSecretEmpty},
		"no value":     {&secretAdmin{clients: `[{"id":"c"}]`, secret: `{"type":"secret"}`}, mesh.ErrSignInSecretEmpty},
		"escaped text": {&secretAdmin{clients: `[{"id":"c"}]`, secret: `{"value":"` + fixtureMeshSecret + `\u0041"}`}, nil},
	} {
		v, err := meshClientSecret{session: tc.a}.MeshClientSecret(ctx)
		if err == nil || v.Len() != 0 {
			t.Errorf("%s: %d bytes, %v; want an error and no value", name, v.Len(), err)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if strings.Contains(err.Error(), fixtureMeshSecret) {
			t.Errorf("%s: the error carries the value: %v", name, err)
		}
	}
}
