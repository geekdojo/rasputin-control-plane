package roster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Synthetic fixtures only: private and documentation addresses.

// bmcCluster is a controlplane, a compute c1, and the configured BMC host
// tp-host (a compute) that advertises bmc-targets and reports meta.
func bmcCluster(meta map[string]any, caps ...string) *fakeNodes {
	host := node("tp-host", proto.RoleCompute, "10.1.0.20", newAgent, proto.StatusOnline, meta)
	host.Capabilities = caps
	return newFakeNodes(
		node("cp", proto.RoleControlPlane, "10.1.0.2", newAgent, proto.StatusOnline, nil),
		node("c1", proto.RoleCompute, "10.1.0.21", newAgent, proto.StatusOnline, nil),
		host,
	)
}

func bmcService(t *testing.T, nodes *fakeNodes, host *fakeBMCHost) (*Service, *syncBuf) {
	t.Helper()
	log, logs := newLog()
	s, err := New(Options{Nodes: nodes, Mesh: &fakeMesh{}, Devices: &fakeDevices{}, BMC: host, Jobs: &fakeSubmitter{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return s, logs
}

func bmcLines(file []byte) []string {
	var out []string
	for _, l := range strings.Split(string(file), "\n") {
		if strings.Contains(l, " bmc ") {
			out = append(out, l)
		}
	}
	return out
}

func endpointMeta(addrs ...any) map[string]any {
	return map[string]any{proto.MetadataBMCEndpointAddrs: addrs}
}

// TC-1300-13: the configured BMC host, which advertises bmc-targets and
// reports bmcEndpointAddrs, gets its own bmc line; its node entry is
// unchanged.
func TestBuild_BMCLine_TC1300_13(t *testing.T) {
	ctx := context.Background()
	s, _ := bmcService(t, bmcCluster(endpointMeta("10.1.0.9"), proto.CapabilityBMCTargets), &fakeBMCHost{id: "tp-host"})
	b, err := s.b.build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := bmcLines(b.File); !slices.Equal(got, []string{"tp-host bmc 10.1.0.9"}) {
		t.Errorf("bmc lines = %q\n%s", got, b.File)
	}
	if !bytes.Contains(b.File, []byte("tp-host compute 10.1.0.20\n")) {
		t.Errorf("the host's own entry changed:\n%s", b.File)
	}
	if _, err := proto.ParseRosterFileBMC(b.File); err != nil {
		t.Errorf("the marked roster does not parse: %v", err)
	}
}

// TC-1300-14: a node that is not the configured BMC host gets no line even
// with the capability and the key; the configured host without the
// capability gets none; with no host configured nobody does and the build
// succeeds.
func TestBuild_BMCTrustAnchor_TC1300_14(t *testing.T) {
	ctx := context.Background()

	// (1) Another node claims the BMC.
	nodes := bmcCluster(nil, proto.CapabilityBMCTargets)
	impostor := node("c9", proto.RoleCompute, "10.1.0.29", newAgent, proto.StatusOnline, endpointMeta("10.1.0.9"))
	impostor.Capabilities = []string{proto.CapabilityBMCTargets}
	nodes.put(impostor)
	s, logs := bmcService(t, nodes, &fakeBMCHost{id: "tp-host"})
	b, err := s.b.build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := bmcLines(b.File); len(got) != 0 {
		t.Errorf("(1) bmc lines %q", got)
	}
	if l := logs.String(); !strings.Contains(l, "the node is not the configured BMC host") || !strings.Contains(l, "node=c9") || !strings.Contains(l, "field=bmcEndpointAddrs") {
		t.Errorf("(1) log:\n%s", l)
	}

	// (2) The configured host without the capability.
	s, logs = bmcService(t, bmcCluster(endpointMeta("10.1.0.9")), &fakeBMCHost{id: "tp-host"})
	if b, err = s.b.build(ctx); err != nil {
		t.Fatal(err)
	}
	if got := bmcLines(b.File); len(got) != 0 {
		t.Errorf("(2) bmc lines %q", got)
	}
	if l := logs.String(); !strings.Contains(l, "does not advertise bmc-targets") || !strings.Contains(l, "node=tp-host") || !strings.Contains(l, "field=bmcEndpointAddrs") {
		t.Errorf("(2) log:\n%s", l)
	}

	// (3) No BMC host configured.
	s, _ = bmcService(t, bmcCluster(endpointMeta("10.1.0.9"), proto.CapabilityBMCTargets), &fakeBMCHost{})
	if b, err = s.b.build(ctx); err != nil {
		t.Fatalf("(3) %v", err)
	}
	if got := bmcLines(b.File); len(got) != 0 {
		t.Errorf("(3) bmc lines %q", got)
	}
}

// TC-1300-15: a key that is not a list, non-string items, invalid addresses
// and more than eight addresses each still give a valid roster, with the
// matching warn line; one node's metadata never fails the build.
func TestBuild_BMCFailurePaths_TC1300_15(t *testing.T) {
	ctx := context.Background()
	var twelve []any
	for i := 1; i <= 12; i++ {
		twelve = append(twelve, fmt.Sprintf("10.1.0.%d", 100+i))
	}
	cases := []struct {
		name   string
		value  any
		lines  []string
		inLogs []string
	}{
		{"not a list", "10.1.0.9", nil, []string{"bmcEndpointAddrs is not a list"}},
		{"non-string items", []any{7, "10.1.0.9"}, []string{"tp-host bmc 10.1.0.9"}, []string{"not a string"}},
		{"invalid addresses", []any{"127.0.0.1", "nope", "10.1.0.9"}, []string{"tp-host bmc 10.1.0.9"}, []string{"address dropped from a node's entry", "field=bmcEndpointAddrs"}},
		{"over the cap", twelve, nil, []string{"reported=12", "kept=8"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, logs := bmcService(t, bmcCluster(map[string]any{proto.MetadataBMCEndpointAddrs: c.value}, proto.CapabilityBMCTargets), &fakeBMCHost{id: "tp-host"})
			b, err := s.b.build(ctx)
			if err != nil {
				t.Fatalf("build failed: %v", err)
			}
			if _, err := proto.ParseRosterFileBMC(b.File); err != nil {
				t.Fatalf("invalid roster: %v", err)
			}
			got := bmcLines(b.File)
			if c.name == "over the cap" {
				if len(got) != maxBMCAddrs {
					t.Errorf("%d bmc lines, want %d", len(got), maxBMCAddrs)
				}
			} else if !slices.Equal(got, c.lines) {
				t.Errorf("bmc lines %q, want %q", got, c.lines)
			}
			for _, w := range c.inLogs {
				if !strings.Contains(logs.String(), w) {
					t.Errorf("log lacks %q:\n%s", w, logs.String())
				}
			}
		})
	}
}

// TC-1300-15, at the cap (F-1300-21): a host that reports exactly eight
// addresses keeps all eight and logs no warn line.
func TestBuild_BMCAtTheCap_TC1300_15(t *testing.T) {
	var eight []any
	var want []string
	for i := 1; i <= maxBMCAddrs; i++ {
		eight = append(eight, fmt.Sprintf("10.1.0.%d", 100+i))
	}
	s, logs := bmcService(t, bmcCluster(endpointMeta(eight...), proto.CapabilityBMCTargets), &fakeBMCHost{id: "tp-host"})
	b, err := s.b.build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := bmcLines(b.File)
	for _, a := range eight {
		want = append(want, fmt.Sprint("tp-host bmc ", a))
	}
	if len(got) != len(want) {
		t.Fatalf("%d bmc lines, want %d: %q", len(got), len(want), got)
	}
	for i, l := range got {
		if l != want[i] {
			t.Errorf("bmc line %d = %q, want %q", i, l, want[i])
		}
	}
	if l := logs.String(); strings.Contains(l, "level=WARN") {
		t.Errorf("a warn line at the cap:\n%s", l)
	}
}

// TC-1300-16: a configured host on an older agent, with no key, gives the
// roster byte for byte as a cluster with no BMC host; a configured host that
// is offline still has its last-registered addresses listed.
func TestBuild_BMCUpgradeAndOffline_TC1300_16(t *testing.T) {
	ctx := context.Background()
	noBMC, _ := bmcService(t, bmcCluster(nil, proto.CapabilityBMCTargets), &fakeBMCHost{})
	want, err := noBMC.b.build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	older, _ := bmcService(t, bmcCluster(nil, proto.CapabilityBMCTargets), &fakeBMCHost{id: "tp-host"})
	got, err := older.b.build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.File, want.File) || got.Fingerprint != want.Fingerprint {
		t.Errorf("older host's roster differs:\n%s\nwant\n%s", got.File, want.File)
	}

	nodes := bmcCluster(endpointMeta("10.1.0.9"), proto.CapabilityBMCTargets)
	nodes.nodes["tp-host"].Status = proto.StatusOffline
	off, _ := bmcService(t, nodes, &fakeBMCHost{id: "tp-host"})
	b, err := off.b.build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if lines := bmcLines(b.File); !slices.Equal(lines, []string{"tp-host bmc 10.1.0.9"}) {
		t.Errorf("offline host: bmc lines %q", lines)
	}
}

// TC-1300-29: with a marked roster delivered, a failed BMC-host read fails
// the build on an event pass and on a refresh, wrapping "read the configured
// BMC host"; nothing is sent, the event trigger logs its warn and submits no
// pass, and the converge returns the error. A later successful read builds
// the marked roster with the same fingerprint.
func TestBuild_BMCHostReadFails_TC1300_29(t *testing.T) {
	ctx := context.Background()
	host := &fakeBMCHost{id: "tp-host"}
	nodes := bmcCluster(endpointMeta("10.1.0.9"), proto.CapabilityBMCTargets)
	log, logs := newLog()
	sub := &fakeSubmitter{}
	s, err := New(Options{Nodes: nodes, Mesh: &fakeMesh{}, Devices: &fakeDevices{}, BMC: host, Jobs: sub, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.b.build(ctx)
	if err != nil || len(bmcLines(first.File)) != 1 {
		t.Fatalf("first build: %v\n%s", err, first.File)
	}
	// Every compute holds the marked roster.
	for _, id := range []string{"c1", "tp-host"} {
		nodes.setMeta(id, proto.MetadataClusterRoster, first.Fingerprint)
	}

	host.set("", errors.New("database is locked"))
	for _, mode := range []Mode{ModeEvent, ModeRefresh} {
		req := &fakeRequester{answer: okAck}
		_, err := s.Converge(ctx, req, mode)
		if err == nil || !strings.Contains(err.Error(), "read the configured BMC host") || !strings.Contains(err.Error(), "database is locked") {
			t.Errorf("%s: err = %v", mode, err)
		}
		if n := len(req.sends()); n != 0 {
			t.Errorf("%s: %d roster.install sent on a failed read", mode, n)
		}
	}
	s.Trigger(ctx)
	if sub.count() != 0 {
		t.Error("the event trigger submitted a pass on a failed read")
	}
	if l := logs.String(); !strings.Contains(l, "level=WARN") || !strings.Contains(l, "could not be built for an inventory event") || !strings.Contains(l, "read the configured BMC host") {
		t.Errorf("event trigger log:\n%s", l)
	}

	host.set("tp-host", nil)
	again, err := s.b.build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint != first.Fingerprint {
		t.Errorf("fingerprint changed across the failed read: %s -> %s", first.Fingerprint, again.Fingerprint)
	}
}
