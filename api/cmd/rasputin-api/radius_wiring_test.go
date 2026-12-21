package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/secret"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// radiusFakeRunner records registrations and submissions.
type radiusFakeRunner struct {
	workflows []jobs.Workflow
	submitted []string
}

func (r *radiusFakeRunner) Register(w jobs.Workflow) { r.workflows = append(r.workflows, w) }

func (r *radiusFakeRunner) Submit(_ context.Context, kind string, _ any, _ string) (*jobs.Job, error) {
	r.submitted = append(r.submitted, kind)
	return &jobs.Job{}, nil
}

func (r *radiusFakeRunner) SubmitChild(_ context.Context, kind string, _ any, _, _ string) (*jobs.Job, error) {
	r.submitted = append(r.submitted, kind)
	return &jobs.Job{}, nil
}

// radiusFakeLAN delivers snapshots to its subscriber by hand.
type radiusFakeLAN struct {
	cur lanaddr.Snapshot
	fn  func(prev, next lanaddr.Snapshot)
}

func (l *radiusFakeLAN) Snapshot() lanaddr.Snapshot { return l.cur }

func (l *radiusFakeLAN) Subscribe(fn func(prev, next lanaddr.Snapshot)) {
	l.fn = fn
	fn(lanaddr.Snapshot{}, l.cur)
}

func (l *radiusFakeLAN) change(next lanaddr.Snapshot) {
	prev := l.cur
	l.cur = next
	l.fn(prev, next)
}

type radiusFakeAlerts struct {
	fn func(ctx context.Context, now time.Time) []proto.Alert
}

func (a *radiusFakeAlerts) SetRadiusAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert) {
	a.fn = fn
}

func radiusSnap(ips ...string) lanaddr.Snapshot {
	var addrs []lanaddr.Addr
	for _, ip := range ips {
		addrs = append(addrs, lanaddr.Addr{IP: net.ParseIP(ip), Link: "eth0", Index: 2, Bits: 24})
	}
	return lanaddr.Select(addrs)
}

// TC-1042-19: the five workflows (converge alone System), the radius leaf
// consumer, the alert source, and a converge at subscribe and on each
// LinkIPs change only.
func TestWireRadius(t *testing.T) {
	dir := t.TempDir()
	cp := tlscatest.Controlplane(t, filepath.Join(dir, "cp"))
	sweeper := tlsca.NewLeafSweeper(cp)
	runner := &radiusFakeRunner{}
	lan := &radiusFakeLAN{cur: radiusSnap("192.168.1.10")}
	al := &radiusFakeAlerts{}
	w := radiusWiringDefaults(radiusWiring{
		dbPath: filepath.Join(dir, "rasputin.db"), dataDir: dir, trustDir: filepath.Join(dir, "trust"), clusterID: "home1",
		runner: runner, lan: lan, cpCA: cp, sweeper: sweeper, alerts: al, caDeps: tlscatest.Deps(),
		run: func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("no docker in this test")
		},
		stream: radius.ExecStream, rand: rand.Reader, log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
	})
	if w.runDir != "/run/rasputin/radius" || w.owner.UID != radius.ApplianceUID || w.chown == nil {
		t.Errorf("appliance defaults %+v", w)
	}
	if err := wireRadius(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, wf := range runner.workflows {
		kinds[wf.Kind] = wf.System
	}
	want := map[string]bool{radius.KindEnable: false, radius.KindDisable: false, radius.KindSetPasswordWiFi: false,
		radius.KindSetWiFiNames: false, radius.KindConverge: true}
	if len(kinds) != len(want) {
		t.Errorf("workflows %v", kinds)
	}
	for k, sys := range want {
		if got, ok := kinds[k]; !ok || got != sys {
			t.Errorf("%s registered %v System %v, want System %v", k, ok, got, sys)
		}
	}
	if err := verifyLeafConsumers(sweeper.RegisteredNames(), []string{radius.LeafConsumerName}); err != nil {
		t.Errorf("startup check: %v", err)
	}
	if al.fn == nil {
		t.Error("no radius alert source")
	} else if a := al.fn(t.Context(), time.Now()); len(a) != 0 {
		t.Errorf("disabled RADIUS raised %v", a)
	}
	count := func() int { return strings.Count(strings.Join(runner.submitted, " "), radius.KindConverge) }
	if count() != 1 {
		t.Fatalf("converges after subscribe = %d, want 1", count())
	}
	lan.change(radiusSnap("192.168.1.10")) // equal LinkIPs
	if count() != 1 {
		t.Errorf("an unchanged LinkIPs submitted a converge (%d)", count())
	}
	lan.change(radiusSnap("192.168.1.11"))
	if count() != 2 {
		t.Errorf("a LinkIPs change: %d converges, want 2", count())
	}
}

// radiusFakeSrv records the bridge the wiring sets.
type radiusFakeSrv struct{ bridge apipkg.RadiusBridge }

func (s *radiusFakeSrv) SetRadiusBridge(b apipkg.RadiusBridge) { s.bridge = b }

// radiusFakeNodeKeys records SetNodeKeys.
type radiusFakeNodeKeys struct {
	node string
	keys proto.NodeKeys
}

func (n *radiusFakeNodeKeys) SetNodeKeys(_ context.Context, node string, keys proto.NodeKeys) (inventory.NodeKeyChange, error) {
	n.node, n.keys = node, keys
	return inventory.NodeKeyChange{}, nil
}

// radiusFakeAdmin is the identity service holding alice with verifier.
type radiusFakeAdmin struct{ verifier string }

func (a radiusFakeAdmin) Admin(_ context.Context, _, path string, _, out any) (idclient.Response, error) {
	const id = "11111111-1111-4111-8111-111111111111"
	switch {
	case strings.Contains(path, "/users?"):
		return idclient.Response{Status: 200}, json.Unmarshal([]byte(`[{"id":"`+id+`","username":"alice"}]`), out)
	case strings.HasSuffix(path, "/users/"+id):
		return idclient.Response{Status: 200}, json.Unmarshal([]byte(`{"id":"`+id+`","enabled":true,"attributes":{"rasputin_network":["gear-read"],"rasputin_network_verifier":["`+a.verifier+`"]}}`), out)
	}
	return idclient.Response{}, &idclient.Error{Op: "admin", Status: 404, Kind: idclient.ErrNotFound}
}

type radiusFakeClearer struct{}

func (radiusFakeClearer) ClearNetworkVerifier(context.Context, string) error { return nil }

func radiusTestWiring(t *testing.T, mode string, srv *radiusFakeSrv, admin radius.Admin) (radiusWiring, *radiusFakeAlerts) {
	t.Helper()
	dir := t.TempDir()
	cp := tlscatest.Controlplane(t, filepath.Join(dir, "cp"))
	al := &radiusFakeAlerts{}
	return radiusWiringDefaults(radiusWiring{
		dbPath: filepath.Join(dir, "rasputin.db"), dataDir: dir, trustDir: filepath.Join(dir, "trust"), clusterID: "home1",
		runner: &radiusFakeRunner{}, lan: &radiusFakeLAN{cur: radiusSnap("192.168.1.10")}, cpCA: cp, sweeper: tlsca.NewLeafSweeper(cp),
		alerts: al, caDeps: tlscatest.Deps(),
		run:    func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no docker") },
		stream: radius.ExecStream, rand: rand.Reader, log: slog.New(slog.DiscardHandler),
		nodeKeys: &radiusFakeNodeKeys{}, selfNodeID: "cp1", bridgeURL: "https://home1.local:8443", bridgeHost: "home1.local",
		identityMode: mode, admin: admin, clearer: radiusFakeClearer{}, srv: srv,
	}), al
}

// TC-1043-38: identity off sets no bridge; on, the decider is the
// production one: Argon2Checker decides a real verifier, and the waits are
// read against the wall clock.
func TestWireRadius_Decider_TC1043_38(t *testing.T) {
	for _, mode := range []string{identityModeOff, identityModeMock} {
		srv := &radiusFakeSrv{}
		w, al := radiusTestWiring(t, mode, srv, nil)
		if err := wireRadius(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		if srv.bridge != nil || al.fn == nil {
			t.Errorf("identity %q: bridge %v, alerts %v; want no bridge and the alert source", mode, srv.bridge, al.fn != nil)
		}
	}
	v, err := radius.NewVerifier(secret.New([]byte("right-password")), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := &radiusFakeSrv{}
	w, al := radiusTestWiring(t, identityModeKeycloak, srv, radiusFakeAdmin{verifier: string(v.Reveal())})
	if err := wireRadius(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if srv.bridge == nil || al.fn == nil {
		t.Fatal("identity on: no bridge or no alert source")
	}
	store, err := radius.OpenStore(t.Context(), w.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	deps, err := radiusDeciderDeps(w, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := deps.Checker.(radius.Argon2Checker); !ok {
		t.Errorf("the checker is %T, want radius.Argon2Checker", deps.Checker)
	}
	if reflect.ValueOf(deps.Now).Pointer() != reflect.ValueOf(time.Now).Pointer() {
		t.Error("Now is not time.Now")
	}
	if _, ok := deps.Devices.(radius.NoDevices); !ok || deps.Cap != radius.CheckCap || deps.SelfNodeID != "cp1" ||
		deps.Accounts == nil || deps.Clearer == nil || deps.Failures == nil || deps.State == nil || deps.Rand == nil || deps.Log == nil {
		t.Errorf("deps %+v", deps)
	}
	if _, err := radiusDeciderDeps(radiusWiring{}, store); err == nil {
		t.Error("no identity Admin was accepted")
	}
	self := radius.Caller{NodeID: "cp1"}
	ask := func(pw string) radius.Decision {
		name, _ := radius.ParseUsername("alice")
		return srv.bridge.DecidePassword(t.Context(), self, radius.PasswordRequest{Device: "gear-1", Username: name, Password: secret.New([]byte(pw))})
	}
	// NoDevices: no device is registered yet, so every request is refused
	// after one dummy check, whatever the password.
	if d := ask("right-password"); d.Outcome != radius.OutcomeRefuse {
		t.Errorf("with no devices registered: %+v, want a refusal", d.Answer)
	}
	if a := al.fn(t.Context(), time.Now()); len(a) != 0 {
		t.Errorf("alerts %v", a)
	}
}

// registerBridgeKey records the key as the self node's radius key, and
// refuses with no self node id.
func TestRegisterBridgeKey(t *testing.T) {
	nk := &radiusFakeNodeKeys{}
	if err := registerBridgeKey(radiusWiring{nodeKeys: nk, selfNodeID: "cp1"})(t.Context(), "spki"); err != nil {
		t.Fatal(err)
	}
	if nk.node != "cp1" || len(nk.keys) != 1 || nk.keys[proto.NodeKeyRadius] != "spki" {
		t.Errorf("registered %s %v", nk.node, nk.keys)
	}
	if err := registerBridgeKey(radiusWiring{nodeKeys: nk})(t.Context(), "spki"); err == nil {
		t.Error("no self node id was accepted")
	}
}
