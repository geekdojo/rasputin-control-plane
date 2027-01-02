package bmc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// attachHost wires h to a fresh in-process bus and returns the client
// connection plus a re-registration counter.
func attachHost(t *testing.T, h *Host) (*nats.Conn, *int) {
	t.Helper()
	nc := startNATS(t)
	count := 0
	if err := h.Attach(nc, func() { count++ }); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	t.Cleanup(h.Shutdown)
	return nc, &count
}

func TestHost_BootOffByDefault(t *testing.T) {
	h, err := NewHost("n1", t.TempDir(), "", Config{}, discardLog)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	if h.Active() || h.Advertisement() != nil {
		t.Error("fresh host must be off with no advertisement")
	}
}

func TestHost_ConfigureTurnsOnAndPersists(t *testing.T) {
	dir := t.TempDir()
	h, err := NewHost("n1", dir, "", Config{}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	nc, rereg := attachHost(t, h)

	var ack proto.BMCConfigureAck
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{
		Kind: "mock", Config: json.RawMessage(`{"targets":["node-x"]}`), ConfigHash: "h1",
	}, &ack)
	if !ack.OK || ack.ConfigHash != "h1" {
		t.Fatalf("configure ack: %+v", ack)
	}
	adv := h.Advertisement()
	if adv == nil || adv.ConfigHash != "h1" || len(adv.Targets) != 1 || adv.Targets[0] != "node-x" {
		t.Fatalf("advertisement: %+v", adv)
	}
	if *rereg == 0 {
		t.Error("configure must trigger re-registration")
	}
	// Persisted for boot re-apply
	if _, err := os.Stat(filepath.Join(dir, hostConfigFile)); err != nil {
		t.Errorf("persisted selection missing: %v", err)
	}
	// Power handlers now live: a power status RPC answers.
	var pack proto.BMCPowerAck
	request(t, nc, proto.BMCPowerSubject("n1", proto.BMCPowerQuery),
		proto.BMCPowerCmd{TargetNodeID: "node-x"}, &pack)
	if !pack.OK {
		t.Errorf("power status after configure: %+v", pack)
	}
}

func TestHost_DeconfigureGoesHardOff(t *testing.T) {
	dir := t.TempDir()
	h, err := NewHost("n1", dir, "", Config{}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	nc, _ := attachHost(t, h)

	var ack proto.BMCConfigureAck
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{
		Kind: "mock", Config: json.RawMessage(`{"targets":["node-x"]}`), ConfigHash: "h1",
	}, &ack)
	if !ack.OK {
		t.Fatal(ack.Detail)
	}
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{Kind: BackendNone}, &ack)
	if !ack.OK {
		t.Fatalf("deconfigure: %+v", ack)
	}
	if h.Active() || h.Advertisement() != nil {
		t.Error("deconfigure must go hard off")
	}
	if _, err := os.Stat(filepath.Join(dir, hostConfigFile)); !os.IsNotExist(err) {
		t.Error("persisted selection must be cleared")
	}
}

func TestHost_BootReappliesPersistedSelection(t *testing.T) {
	dir := t.TempDir()
	sel := proto.BMCConfigureCmd{
		Kind: "mock", Config: json.RawMessage(`{"targets":["node-y"]}`), ConfigHash: "h9",
	}
	if err := persistSelection(dir, sel); err != nil {
		t.Fatal(err)
	}
	h, err := NewHost("n1", dir, "", Config{}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	adv := h.Advertisement()
	if adv == nil || adv.ConfigHash != "h9" || len(adv.Targets) != 1 || adv.Targets[0] != "node-y" {
		t.Fatalf("boot re-apply advertisement: %+v", adv)
	}
}

func TestHost_EnvPinNacksConfigure(t *testing.T) {
	h, err := NewHost("n1", t.TempDir(), "mock", Config{StateDir: t.TempDir(), MockTargets: []string{"pin-t"}}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	nc, _ := attachHost(t, h)

	adv := h.Advertisement()
	if adv == nil || !adv.Pinned || adv.ConfigHash != "" {
		t.Fatalf("pinned advertisement: %+v", adv)
	}
	var ack proto.BMCConfigureAck
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{
		Kind: "mock", Config: json.RawMessage(`{"targets":["other"]}`), ConfigHash: "h1",
	}, &ack)
	if ack.OK || !strings.Contains(ack.Detail, "pinned") {
		t.Fatalf("pinned host must nack with the pin detail: %+v", ack)
	}
}

func TestHost_BadSelectionRollsBack(t *testing.T) {
	dir := t.TempDir()
	h, err := NewHost("n1", dir, "", Config{}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	nc, _ := attachHost(t, h)

	var ack proto.BMCConfigureAck
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{
		Kind: "mock", Config: json.RawMessage(`{"targets":["good"]}`), ConfigHash: "h1",
	}, &ack)
	if !ack.OK {
		t.Fatal(ack.Detail)
	}
	// bitscope with an empty target list is invalid — construction fails
	// before any hardware is touched, and the previous selection returns.
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{
		Kind: "bitscope", Config: json.RawMessage(`{"targets":[]}`), ConfigHash: "h2",
	}, &ack)
	if ack.OK {
		t.Fatal("invalid selection must nack")
	}
	if !strings.Contains(ack.Detail, "restored") {
		t.Errorf("detail should mention rollback: %q", ack.Detail)
	}
	adv := h.Advertisement()
	if adv == nil || adv.ConfigHash != "h1" || len(adv.Targets) != 1 || adv.Targets[0] != "good" {
		t.Fatalf("rollback advertisement: %+v", adv)
	}
}

func TestHost_CorruptPersistedSelectionComesUpOff(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, hostConfigFile), []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := NewHost("n1", dir, "", Config{}, discardLog)
	if err != nil {
		t.Fatalf("corrupt selection must not fail NewHost: %v", err)
	}
	if h.Active() {
		t.Error("corrupt selection must come up off")
	}
}

// handleProbe must honor the endpoint carried in the command's payload rather
// than falling back to mDNS discovery. Guards host.go:205 `if len(m.Data) > 0`
// CONDITIONALS_NEGATION (`>` → `<=`): under that mutation a non-empty payload
// is dropped on the floor, the probe runs with a zero command (empty endpoint),
// and it discovers over mDNS instead of hitting the endpoint we asked for —
// so it never reaches, let alone identifies, the board we pointed it at.
func TestHost_ProbeUsesEndpointFromCommand(t *testing.T) {
	board := unauthedBoard(t) // a fake BMC: 401 + the vendor marker
	h, err := NewHost("n1", t.TempDir(), "", Config{}, discardLog)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	nc, _ := attachHost(t, h)

	var res proto.BMCProbeResult
	request(t, nc, proto.BMCProbeSubject("n1"),
		proto.BMCProbeCmd{Kind: "turingpi", Endpoint: board.URL}, &res)

	if !res.Identified {
		t.Fatalf("probe did not identify the board at the endpoint we passed — the payload endpoint was ignored: %+v", res)
	}
	if res.Endpoint != board.URL {
		t.Errorf("result endpoint = %q, want the one from the command (%q)", res.Endpoint, board.URL)
	}
}

// TestF1233_BMCCoord_FormerHostFailedDeleteNotOK (F-1233-75): an off whose saved
// configuration (it carries the BMC credentials) cannot be removed answers
// not-OK with the cause, so the off is not reported done while the file
// would bring the BMC back on a reboot. The backend is still torn down. A later off that can remove it answers OK.
func TestF1233_BMCCoord_FormerHostFailedDeleteNotOK(t *testing.T) {
	dir := t.TempDir()
	h, err := NewHost("n1", dir, "", Config{}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	nc, _ := attachHost(t, h)

	var ack proto.BMCConfigureAck
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{
		Kind: "mock", Config: json.RawMessage(`{"targets":["node-x"]}`), ConfigHash: "h1",
	}, &ack)
	if !ack.OK {
		t.Fatal(ack.Detail)
	}
	// A non-empty directory in the file's place makes the remove fail for
	// any user, root included.
	path := filepath.Join(dir, hostConfigFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "held"), 0o700); err != nil {
		t.Fatal(err)
	}
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{Kind: BackendNone}, &ack)
	if ack.OK {
		t.Fatalf("off with an unremovable saved configuration answered OK: %+v", ack)
	}
	if !strings.Contains(ack.Detail, "its saved configuration could not be removed") || !strings.Contains(ack.Detail, hostConfigFile) {
		t.Errorf("detail does not name the failed delete and its cause: %q", ack.Detail)
	}
	if h.Active() || h.Advertisement() != nil {
		t.Error("the backend must still be torn down")
	}

	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	request(t, nc, proto.BMCConfigureSubject("n1"), proto.BMCConfigureCmd{Kind: BackendNone}, &ack)
	if !ack.OK {
		t.Fatalf("a later off that can remove the file: %+v", ack)
	}
}
