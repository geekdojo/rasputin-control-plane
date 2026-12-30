package roster

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

func addrStrings(as []netip.Addr) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

func entryOf(t *testing.T, b Built, id string) []string {
	t.Helper()
	for _, e := range b.Entries {
		if e.NodeID == id {
			return addrStrings(e.Addrs)
		}
	}
	t.Fatalf("no entry for %s", id)
	return nil
}

// tc38 is TC-1299-38's inventory and Headscale listing.
func tc38() (*fakeNodes, *fakeMesh, *fakeDevices) {
	var forty []any
	for i := 1; i <= 40; i++ {
		forty = append(forty, fmt.Sprintf("10.1.0.%d", i))
	}
	nodes := newFakeNodes(
		node("cp", proto.RoleControlPlane, "192.168.1.2", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataHostAddrs: []any{"192.168.1.2", "10.0.5.2"}}),
		node("fw", proto.RoleFirewall, "192.168.1.1", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataHostAddrs: []any{"203.0.113.7", "100.80.1.2", "100.64.0.40", "169.254.3.4",
				"fe80::1", "::ffff:10.0.0.9", "fe80::1%eth0", "127.0.0.1", "224.0.0.1", "0.0.0.0"}}),
		node("fw2", proto.RoleFirewall, "192.168.1.3", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataHostAddrs: forty}),
		node("fw3", proto.RoleFirewall, "192.168.1.4", oldAgent, proto.StatusOnline, nil),
		node("c1", proto.RoleCompute, "192.168.1.21", newAgent, proto.StatusOnline, nil),
		node("c2", proto.RoleCompute, "192.168.1.22", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataHostAddrs: []any{"192.168.1.50", "192.168.1.1", "140.82.112.3"}}),
		node("c3", proto.RoleCompute, "192.168.1.23", oldAgent, proto.StatusOnline, nil),
		node("c4", proto.RoleCompute, "1.2.3.4 -j ACCEPT", newAgent, proto.StatusOnline, nil),
		node("c5", proto.RoleCompute, "192.168.1.2", newAgent, proto.StatusOnline, nil),
	)
	m := &fakeMesh{nodes: []mesh.HSNode{
		{ID: "1", IPv4: "100.64.0.1", IPv6: "fd7a:115c:a1e0::1"},
		{ID: "2", IPv4: "100.64.0.2", IPv6: "fd7a:115c:a1e0::2"},
		{ID: "3", IPv4: "100.64.0.3", IPv6: "fd7a:115c:a1e0::3"},
		{ID: "4", IPv4: "100.64.0.4"},
		{ID: "11", IPv4: "100.64.0.11", IPv6: "fd7a:115c:a1e0::b"},
		{ID: "12", IPv4: "100.64.0.12", IPv6: "fd7a:115c:a1e0::c"},
		{ID: "40", IPv4: "100.64.0.40", IPv6: "fd7a:115c:a1e0::28"}, // the Mac, a user device
	}}
	d := &fakeDevices{devs: []*mesh.Device{
		{HSID: "1", RasputinNodeID: "cp"}, {HSID: "2", RasputinNodeID: "fw"}, {HSID: "3", RasputinNodeID: "fw2"},
		{HSID: "4", RasputinNodeID: "fw3"}, {HSID: "11", RasputinNodeID: "c1"}, {HSID: "12", RasputinNodeID: "c2"},
		{HSID: "40", Kind: "user"},
	}}
	return nodes, m, d
}

// TC-1299-38: each role draws from its own sources, invalid addresses are
// dropped per node, Headscale-assigned addresses are dropped from hostAddrs
// while a CGNAT WAN is kept, hostAddrs is cut at 32, computes' hostAddrs are
// ignored, and control-plane and firewall addresses take precedence.
func TestBuild_TC1299_38(t *testing.T) {
	nodes, m, d := tc38()
	log, logs := newLog()
	s := mustService(t, nodes, m, d, &fakeSubmitter{}, log)
	b, err := s.b.build(context.Background())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	check := func(id string, want ...string) {
		t.Helper()
		got := entryOf(t, b, id)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", id, got, want)
		}
	}
	check("cp", "192.168.1.2", "10.0.5.2", "100.64.0.1", "fd7a:115c:a1e0::1")
	check("fw", "192.168.1.1", "100.64.0.2", "fd7a:115c:a1e0::2", "203.0.113.7", "100.80.1.2", "169.254.3.4")
	check("fw3", "192.168.1.4", "100.64.0.4")
	check("c1", "192.168.1.21", "100.64.0.11", "fd7a:115c:a1e0::b")
	check("c2", "192.168.1.22", "100.64.0.12", "fd7a:115c:a1e0::c")
	check("c3", "192.168.1.23")
	check("c4")
	check("c5")

	fw2 := entryOf(t, b, "fw2")
	var host []string
	for _, a := range fw2 {
		if strings.HasPrefix(a, "10.1.0.") {
			host = append(host, a)
		}
	}
	var want32 []string
	for i := 1; i <= 32; i++ {
		want32 = append(want32, fmt.Sprintf("10.1.0.%d", i))
	}
	if !slices.Equal(host, want32) {
		t.Errorf("fw2 host addresses = %v, want the first 32 in sorted order", host)
	}

	// No cp or fw address under any compute or storage id.
	infra := map[string]bool{}
	for _, id := range []string{"cp", "fw", "fw2", "fw3"} {
		for _, a := range entryOf(t, b, id) {
			infra[a] = true
		}
	}
	for _, e := range b.Entries {
		if e.Role == proto.RoleCompute || e.Role == proto.RoleStorage {
			for _, a := range addrStrings(e.Addrs) {
				if infra[a] {
					t.Errorf("%s lists infrastructure address %s", e.NodeID, a)
				}
			}
		}
	}

	// The rendered roster passes the agent's parser.
	if _, err := proto.ParseRosterFile(b.File); err != nil {
		t.Errorf("rendered roster refused: %v\n%s", err, b.File)
	}
	if b.Fingerprint != proto.RosterFingerprint(b.File) {
		t.Error("fingerprint is not the file's")
	}

	// Warn lines: one per dropped fw value naming fw and the field, the
	// cut, c4's bad LANIP, and c5's control-plane address.
	lines := strings.Split(logs.String(), "\n")
	count := func(subs ...string) int {
		n := 0
		for _, l := range lines {
			ok := strings.Contains(l, "level=WARN")
			for _, s := range subs {
				ok = ok && strings.Contains(l, s)
			}
			if ok {
				n++
			}
		}
		return n
	}
	if n := count("node=fw ", "field=hostAddrs"); n != 7 {
		t.Errorf("%d fw hostAddrs drop lines, want 7 (100.64.0.40 and six invalid):\n%s", n, logs)
	}
	if count("node=fw2", "kept=32") != 1 {
		t.Errorf("no cut line for fw2:\n%s", logs)
	}
	if count("node=c4", "field=lanIP") != 1 {
		t.Errorf("no drop line for c4:\n%s", logs)
	}
	if count("node=c5", "address=192.168.1.2") != 1 {
		t.Errorf("no precedence line for c5:\n%s", logs)
	}
	if strings.Contains(logs.String(), "ACCEPT") {
		t.Error("a log line carries the refused value's text")
	}
}

// A failed inventory, Headscale or binding read fails the build, and a
// roster with no controlplane address is refused.
func TestBuild_Refuses(t *testing.T) {
	log, _ := newLog()
	for name, mk := range map[string]func() (*fakeNodes, *fakeMesh, *fakeDevices){
		"inventory": func() (*fakeNodes, *fakeMesh, *fakeDevices) {
			n, m, d := tc38()
			n.listErr = errors.New("db locked")
			return n, m, d
		},
		"headscale": func() (*fakeNodes, *fakeMesh, *fakeDevices) {
			n, m, d := tc38()
			m.err = errors.New("unavailable")
			return n, m, d
		},
		"bindings": func() (*fakeNodes, *fakeMesh, *fakeDevices) {
			n, m, d := tc38()
			d.err = errors.New("db locked")
			return n, m, d
		},
		"no controlplane": func() (*fakeNodes, *fakeMesh, *fakeDevices) {
			return newFakeNodes(node("c1", proto.RoleCompute, "192.168.1.21", newAgent, proto.StatusOnline, nil)), &fakeMesh{}, &fakeDevices{}
		},
	} {
		n, m, d := mk()
		s := mustService(t, n, m, d, &fakeSubmitter{}, log)
		if _, err := s.b.build(context.Background()); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

// A node bound to two devices loses its mesh addresses, a node id the roster
// cannot carry is left out, and hostAddrs of the wrong shape is ignored.
func TestBuild_OddInputs(t *testing.T) {
	log, logs := newLog()
	nodes := newFakeNodes(
		node("cp", proto.RoleControlPlane, "192.168.1.2", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataHostAddrs: "192.168.1.9"}),
		node("fw", proto.RoleFirewall, "192.168.1.1", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataHostAddrs: []string{"203.0.113.7"}}),
		node("fw9", proto.RoleFirewall, "192.168.1.5", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataHostAddrs: []any{7}}),
		node("Bad_ID", proto.RoleCompute, "192.168.1.30", newAgent, proto.StatusOnline, nil),
		node("c1", proto.RoleCompute, "192.168.1.21", newAgent, proto.StatusOnline, nil),
	)
	m := &fakeMesh{nodes: []mesh.HSNode{{ID: "11", IPv4: "100.64.0.11"}, {ID: "12", IPv4: "100.64.0.12"}}}
	d := &fakeDevices{devs: []*mesh.Device{{HSID: "11", RasputinNodeID: "c1"}, {HSID: "12", RasputinNodeID: "c1"}}}
	s := mustService(t, nodes, m, d, &fakeSubmitter{}, log)
	b, err := s.b.build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := entryOf(t, b, "c1"); !slices.Equal(got, []string{"192.168.1.21"}) {
		t.Errorf("c1 = %v", got)
	}
	if got := entryOf(t, b, "cp"); !slices.Equal(got, []string{"192.168.1.2"}) {
		t.Errorf("cp = %v", got)
	}
	if got := entryOf(t, b, "fw"); !slices.Equal(got, []string{"192.168.1.1", "203.0.113.7"}) {
		t.Errorf("fw = %v", got)
	}
	for _, e := range b.Entries {
		if e.NodeID == "Bad_ID" {
			t.Error("Bad_ID listed")
		}
	}
	for _, want := range []string{"node=Bad_ID", "devices=", "not a list", "not a string"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q", want)
		}
	}
}
