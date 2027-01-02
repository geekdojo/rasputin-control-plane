package bmc

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac/credmactest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/nats-io/nats.go"
)

func newSetupStore(t *testing.T) *setup.Store {
	t.Helper()
	st, err := setup.OpenStore(context.Background(), filepath.Join(t.TempDir(), "settings.db"))
	if err != nil {
		t.Fatalf("setup store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func insertNode(t *testing.T, f *fixture, inv *inventory.Store, id string) {
	t.Helper()
	if err := inv.Insert(f.ctx, &proto.Node{
		ID: id, Role: proto.RoleCompute, Hostname: id + ".local",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestConfigHash_Deterministic(t *testing.T) {
	mac := credmactest.Key(t)
	a := ConfigHash(mac, "mock", json.RawMessage(`{"targets":["a"]}`), secret.Value{})
	b := ConfigHash(mac, "mock", json.RawMessage(`{"targets":["a"]}`), secret.Value{})
	c := ConfigHash(mac, "mock", json.RawMessage(`{"targets":["b"]}`), secret.Value{})
	d := ConfigHash(mac, "bitscope", json.RawMessage(`{"targets":["a"]}`), secret.Value{})
	if a != b {
		t.Error("same input must hash equal")
	}
	if a == c || a == d {
		t.Error("different config or kind must hash different")
	}
}

func TestValidateSelection(t *testing.T) {
	f := newFixture(t)
	inv := newInvStore(t)
	insertNode(t, f, inv, "node-1")

	if err := ValidateSelection(f.ctx, inv, "none", nil); err != nil {
		t.Errorf("none: %v", err)
	}
	if err := ValidateSelection(f.ctx, inv, "mock", json.RawMessage(`{"targets":["node-1"]}`)); err != nil {
		t.Errorf("valid mock: %v", err)
	}
	if err := ValidateSelection(f.ctx, inv, "turingpi", json.RawMessage(`{}`)); err == nil {
		t.Error("planned kind must be rejected")
	}
	if err := ValidateSelection(f.ctx, inv, "mock", json.RawMessage(`{"targets":["ghost"]}`)); err == nil {
		t.Error("unregistered target must be rejected")
	}
	if err := ValidateSelection(f.ctx, inv, "mock", json.RawMessage(`{"targets":[]}`)); err == nil {
		t.Error("empty targets must be rejected")
	}
	if err := ValidateSelection(f.ctx, inv, "mock", json.RawMessage(`{"targets":["node-1","node-1"]}`)); err == nil {
		t.Error("duplicate targets must be rejected")
	}
	if err := ValidateSelection(f.ctx, inv, "bitscope", json.RawMessage(`{"targets":[{"pos":"A-0","node_id":"node-1"}]}`)); err != nil {
		t.Errorf("valid bitscope: %v", err)
	}
}

func TestConfigureValidate_RefusesBusyBus(t *testing.T) {
	f := newFixture(t)
	inv := newInvStore(t)
	insertNode(t, f, inv, "host-1")
	insertNode(t, f, inv, "node-1")
	spec := ConfigureSpec{Kind: "mock", HostNodeID: "host-1",
		Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}

	sessions := NewSessionManager(f.svc)
	busy := func(context.Context) (bool, error) { return true, nil }
	step := configureValidate(inv, newSetupStore(t), sessions, busy, nil, nil)
	if _, err := step(stepCtx(f.ctx, f.nc, spec)); err == nil || !strings.Contains(err.Error(), "bmc.power") {
		t.Errorf("running power job must refuse: %v", err)
	}

	idle := func(context.Context) (bool, error) { return false, nil }
	step = configureValidate(inv, newSetupStore(t), sessions, idle, nil, nil)
	if _, err := step(stepCtx(f.ctx, f.nc, spec)); err != nil {
		t.Errorf("idle bus must validate: %v", err)
	}
}

func TestConfigurePushAndRecord(t *testing.T) {
	f := newFixture(t)
	st := newSetupStore(t)

	// Fake host agent: ack the configure push, echoing the hash.
	var got proto.BMCConfigureCmd
	sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
		_ = json.Unmarshal(m.Data, &got)
		ack, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: got.ConfigHash})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()

	spec := ConfigureSpec{Kind: "mock", HostNodeID: "host-1",
		Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h42"}

	if _, err := configurePush(st, nil, nil)(stepCtx(f.ctx, f.nc, spec)); err != nil {
		t.Fatalf("push: %v", err)
	}
	if got.Kind != "mock" || got.ConfigHash != "h42" {
		t.Errorf("agent received %+v", got)
	}

	if _, err := configureRecord(st)(stepCtx(f.ctx, f.nc, spec)); err != nil {
		t.Fatalf("record: %v", err)
	}
	if v, _ := st.Get(f.ctx, setup.KeyBMCBackend); v != "mock" {
		t.Errorf("bmc.backend: %q", v)
	}
	if v, _ := st.Get(f.ctx, setup.KeyBMCHostNode); v != "host-1" {
		t.Errorf("bmc.host_node_id: %q", v)
	}
	if v, _ := st.Get(f.ctx, setup.KeyBMCConfig); v != `{"targets":["node-1"]}` {
		t.Errorf("bmc.config: %q", v)
	}

	// Deconfigure clears backend + config but keeps the host choice.
	none := ConfigureSpec{Kind: "none", HostNodeID: "host-1"}
	if _, err := configureRecord(st)(stepCtx(f.ctx, f.nc, none)); err != nil {
		t.Fatalf("record none: %v", err)
	}
	if v, _ := st.Get(f.ctx, setup.KeyBMCBackend); v != "" {
		t.Errorf("bmc.backend after none: %q", v)
	}
}

func TestConfigurePush_HostRefusalIsTyped(t *testing.T) {
	f := newFixture(t)
	sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
		ack, _ := json.Marshal(proto.BMCConfigureAck{OK: false, Detail: "pinned by RASPUTIN_BMC_BACKEND"})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()

	spec := ConfigureSpec{Kind: "mock", HostNodeID: "host-1", Config: json.RawMessage(`{}`), ConfigHash: "h"}
	_, err = configurePush(newSetupStore(t), nil, nil)(stepCtx(f.ctx, f.nc, spec))
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("pin nack must surface as a typed failure: %v", err)
	}
}

func TestConfigureWorkflow_StepTimeouts(t *testing.T) {
	// The push budget must absorb a real backend swap (serial open +
	// unlock + re-register); validate/record are local. Pin the numbers.
	f := newFixture(t)
	wf := ConfigureWorkflow(f.svc, newInvStore(t), newSetupStore(t), NewSessionManager(f.svc), nil, nil, nil)
	if wf.Kind != "bmc.configure" || len(wf.Steps) != 5 {
		t.Fatalf("workflow shape: %s / %d steps", wf.Kind, len(wf.Steps))
	}
	// TC-1229-39: validate, stop_ci_job (10 min), push, record, in order;
	// then switch_off_old_host (geekdojo/geekdojo-brain#1233, F-1233-73),
	// which sends the old host its off after the new host is recorded.
	names := []string{"validate", "stop_ci_job", "push", "record", "switch_off_old_host"}
	want := []time.Duration{3 * time.Second, 10 * time.Minute, 15 * time.Second, 3 * time.Second, 10 * time.Second}
	for i, step := range wf.Steps {
		if step.Name != names[i] {
			t.Errorf("TC-1229-39 step %d is %s, want %s", i, step.Name, names[i])
		}
		if step.Timeout != want[i] {
			t.Errorf("step %s timeout %v, want %v", step.Name, step.Timeout, want[i])
		}
	}
}

func TestConfigurePush_InjectsUnlockBusSideOnly(t *testing.T) {
	// Security contract (review on CP #34): the job spec never carries
	// the bitscope unlock; the push step injects the stored secret into
	// the bus command at dispatch time only.
	f := newFixture(t)
	st := newSetupStore(t)
	if err := st.Set(f.ctx, setup.KeyBMCBitscopeUnlock, "s3kr1t"); err != nil {
		t.Fatal(err)
	}

	var got proto.BMCConfigureCmd
	sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
		_ = json.Unmarshal(m.Data, &got)
		ack, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: got.ConfigHash})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()

	spec := ConfigureSpec{Kind: "bitscope", HostNodeID: "host-1",
		Config: json.RawMessage(`{"targets":[{"pos":"A-0","node_id":"n0"}]}`), ConfigHash: "h1"}
	if strings.Contains(string(spec.Config), "s3kr1t") {
		t.Fatal("test setup: spec must not contain the secret")
	}
	if _, err := configurePush(st, nil, nil)(stepCtx(f.ctx, f.nc, spec)); err != nil {
		t.Fatalf("push: %v", err)
	}
	var pushed map[string]any
	if err := json.Unmarshal(got.Config, &pushed); err != nil {
		t.Fatal(err)
	}
	if pushed["unlock"] != "s3kr1t" {
		t.Errorf("bus command must carry the unlock, got %v", pushed)
	}
}

func TestInjectJSONField(t *testing.T) {
	out, err := injectJSONField(json.RawMessage(`{"a":1}`), "unlock", secret.New([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if m["unlock"] != "x" || m["a"] != float64(1) {
		t.Errorf("inject: %v", m)
	}
	if _, err := injectJSONField(json.RawMessage(`not-json`), "unlock", secret.New([]byte("x"))); err == nil {
		t.Error("bad json must error")
	}
}

func TestStartReconcile_SubscribesAndSubmits(t *testing.T) {
	// End-to-end through the real subscription: a stale host
	// registration event reaches the reconciler and submits a job.
	f := newFixture(t)
	st := newSetupStore(t)
	desiredMock(t, st)
	submitted := make(chan string, 1)
	stop, err := StartReconcile(f.nc, st,
		func(context.Context) (bool, error) { return false, nil },
		func(_ context.Context, kind string, _ any, _ string) error {
			submitted <- kind
			return nil
		}, slog.New(slog.DiscardHandler), credmactest.Key(t))
	if err != nil || stop == nil {
		t.Fatalf("StartReconcile: stop-nil=%t err=%v", stop == nil, err)
	}
	defer stop()

	if err := f.nc.Publish(proto.NodeRegisteredSubject("host-1"), regEvt(t, "host-1", nil)); err != nil {
		t.Fatal(err)
	}
	select {
	case kind := <-submitted:
		if kind != "bmc.configure" {
			t.Errorf("submitted %q", kind)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no reconcile submit after stale registration")
	}
}

// The Settings picker lists turingpi as an available backend, so
// ValidateSelection has to accept a well-formed turingpi config. It did
// not until 2026-07-28 — the picker offered a kind that selectionTargets
// had no case for, so choosing it returned `no config schema for backend
// "turingpi"` and the only way to enable this BMC was editing node.env
// over SSH. The whole hardware bench ran on the env pin, which by S-4
// freezes the selection and makes Settings decline to manage it, so the
// gap could not surface there.
func TestTuringPiSelectionAccepted(t *testing.T) {
	good := `{"endpoint":"turingpi.local","user":"root","pin":"` + testDevicePin + `","targets":[{"node_id":"cp-1","slot":1},{"node_id":"n-1","slot":2}]}`
	ids, err := selectionTargets("turingpi", json.RawMessage(good))
	if err != nil {
		t.Fatalf("a well-formed turingpi config must validate: %v", err)
	}
	if len(ids) != 2 || ids[0] != "cp-1" || ids[1] != "n-1" {
		t.Errorf("targets = %v, want [cp-1 n-1]", ids)
	}
	// An explicit https endpoint is the same selection.
	withScheme := `{"endpoint":"https://turingpi.local","user":"root","pin":"` + testDevicePin + `","targets":[{"node_id":"cp-1","slot":1}]}`
	if _, err := selectionTargets("turingpi", json.RawMessage(withScheme)); err != nil {
		t.Errorf("an https endpoint must validate: %v", err)
	}
}

// Each rejection names what an operator has to fix. The three trust ones each
// mean the same thing — detect the board again — because that is the only
// moment trust is established (geekdojo/geekdojo-brain#548).
func TestTuringPiSelectionRejections(t *testing.T) {
	pinned := func(extra string) string {
		return `{"endpoint":"e","user":"root","pin":"` + testDevicePin + `"` + extra + `}`
	}
	for _, tc := range []struct{ name, cfg, want string }{
		{"no endpoint", `{"user":"root","pin":"` + testDevicePin + `","targets":[{"node_id":"a","slot":1}]}`, "endpoint is required"},
		{"no user", `{"endpoint":"e","pin":"` + testDevicePin + `","targets":[{"node_id":"a","slot":1}]}`, "username is required"},
		{"no pin at all", `{"endpoint":"e","user":"root","targets":[{"node_id":"a","slot":1}]}`, "has no pin"},
		{"retired cert fingerprint", `{"endpoint":"e","user":"root","fingerprint":"41:7C:1E:EA","targets":[{"node_id":"a","slot":1}]}`, "detect the board again"},
		{"insecure_skip_verify", `{"endpoint":"e","user":"root","insecure_skip_verify":true,"targets":[{"node_id":"a","slot":1}]}`, "accept any certificate"},
		{"http endpoint", `{"endpoint":"http://turingpi.local","user":"root","pin":"` + testDevicePin + `","targets":[{"node_id":"a","slot":1}]}`, "in clear"},
		{"unreadable pin", `{"endpoint":"e","user":"root","pin":"41:7C:1E:EA","targets":[{"node_id":"a","slot":1}]}`, "not readable"},
		{"slot out of range", pinned(`,"targets":[{"node_id":"a","slot":9}]`), "want 1..4"},
		{"duplicate slot", pinned(`,"targets":[{"node_id":"a","slot":1},{"node_id":"b","slot":1}]`), "both claim slot 1"},
	} {
		_, err := selectionTargets("turingpi", json.RawMessage(tc.cfg))
		if err == nil {
			t.Errorf("%s: should have been rejected", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q should mention %q", tc.name, err, tc.want)
		}
	}
}

// RedetectNeeded is the read side of the same rule: a selection stored before
// the pinned-TLS change is already on disk, and must never be pushed to the
// host — the push carries the operator's device password with it.
func TestRedetectNeeded(t *testing.T) {
	for _, tc := range []struct {
		name, cfg string
		want      bool
	}{
		{"pinned", `{"endpoint":"turingpi.local","user":"root","pin":"` + testDevicePin + `"}`, false},
		{"https pinned", `{"endpoint":"https://turingpi.local","user":"root","pin":"` + testDevicePin + `"}`, false},
		{"insecure", `{"endpoint":"turingpi.local","user":"root","insecure_skip_verify":true}`, true},
		{"http", `{"endpoint":"http://turingpi.local","user":"root","pin":"` + testDevicePin + `"}`, true},
		{"cert fingerprint", `{"endpoint":"turingpi.local","user":"root","fingerprint":"41:7C"}`, true},
		{"no pin", `{"endpoint":"turingpi.local","user":"root"}`, true},
		{"unreadable", `not json`, true},
	} {
		got := RedetectNeeded("turingpi", json.RawMessage(tc.cfg))
		if (got != "") != tc.want {
			t.Errorf("%s: RedetectNeeded = %q, want needed=%v", tc.name, got, tc.want)
		}
		if tc.want && !strings.Contains(got, "detect the board again") {
			t.Errorf("%s: the reason must tell the operator what to do; got %q", tc.name, got)
		}
	}
	// Other kinds are not affected, and neither is an unconfigured BMC.
	if got := RedetectNeeded("bitscope", json.RawMessage(`{"targets":[]}`)); got != "" {
		t.Errorf("bitscope selections are not affected; got %q", got)
	}
	if got := RedetectNeeded("turingpi", nil); got != "" {
		t.Errorf("an empty selection needs nothing; got %q", got)
	}
}

// A valid device pin: "sha256/" + standard base64 of a 32-byte SHA-256, the
// same encoding as the bus pin.
const testDevicePin = "sha256/epr81hmPYzpdyR6LUQ2gb+spADtZSHpXfIQ5fF+AHqs="

// No backend's credential may sit in the config blob — job specs and step
// results are served unredacted by the jobs API. The kind->credential
// table replaced four hardcoded `kind == "bitscope"` checks; this pins
// that bitscope kept its exact behaviour and that turingpi joined it.
func TestBackendCredentialsTable(t *testing.T) {
	bs, ok := CredentialFor("bitscope")
	if !ok || bs.Field != "unlock" || bs.SettingsKey != setup.KeyBMCBitscopeUnlock {
		t.Errorf("bitscope credential = %+v, ok=%v — must stay unlock/%s", bs, ok, setup.KeyBMCBitscopeUnlock)
	}
	tp, ok := CredentialFor("turingpi")
	if !ok || tp.Field != "pass" || tp.SettingsKey != setup.KeyBMCTuringPiPass {
		t.Errorf("turingpi credential = %+v, ok=%v", tp, ok)
	}
	if _, ok := CredentialFor("mock"); ok {
		t.Error("mock has no credential and must not claim one")
	}
	if bs.SettingsKey == tp.SettingsKey {
		t.Error("each backend's credential needs its own settings key")
	}
}

// The write-only credential never rides in a bmc.configure spec: the handler
// strips it, and the validate step refuses a spec built some other way that
// still carries it (geekdojo/geekdojo-brain#493, gate 6).
func TestConfigureValidate_RefusesAnInlineCredential(t *testing.T) {
	f := newFixture(t)
	inv := newInvStore(t)
	insertNode(t, f, inv, "host-1")
	insertNode(t, f, inv, "node-1")
	idle := func(context.Context) (bool, error) { return false, nil }
	step := configureValidate(inv, newSetupStore(t), NewSessionManager(f.svc), idle, nil, nil)
	for kind, cfg := range map[string]string{
		"bitscope": `{"targets":[{"pos":"A-0","node_id":"node-1"}],"unlock":"SENTINEL"}`,
		"turingpi": `{"endpoint":"https://bmc","user":"root","pass":"SENTINEL","insecure_skip_verify":true,"targets":[{"node_id":"node-1","slot":1}]}`,
	} {
		spec := ConfigureSpec{Kind: kind, HostNodeID: "host-1", Config: json.RawMessage(cfg), ConfigHash: "h"}
		_, err := step(stepCtx(f.ctx, f.nc, spec))
		if err == nil || !strings.Contains(err.Error(), "must not be in a bmc.configure job's spec") {
			t.Errorf("%s: err = %v, want the inline-credential refusal", kind, err)
		}
		if err != nil && strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("%s: the refusal echoes the credential: %v", kind, err)
		}
	}
	ok := ConfigureSpec{Kind: "bitscope", HostNodeID: "host-1",
		Config: json.RawMessage(`{"targets":[{"pos":"A-0","node_id":"node-1"}]}`), ConfigHash: "h"}
	if _, err := step(stepCtx(f.ctx, f.nc, ok)); err != nil && strings.Contains(err.Error(), "must not be in") {
		t.Errorf("a stripped spec was refused: %v", err)
	}
}
