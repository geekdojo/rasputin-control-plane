package runnernet

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

func addrs(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, " ")
}

// TC-1218-04: the roster splits into control-plane, other nodes' mesh, other
// nodes' LAN-side and all addresses; this node is in no "other" list; IPv6 is
// in the proxy list only; the fingerprint is proto's; a bad roster is
// no_inventory.
func TestTC1218_04_NewInventory(t *testing.T) {
	roster := fixtureRoster(t)
	inv, err := NewInventory(roster, testNode)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"ControlPlane": {addrs(inv.ControlPlane), "100.64.0.1 192.168.1.10"},
		"OtherMesh":    {addrs(inv.OtherMesh), "100.64.0.2 100.64.0.22"},
		"OtherLAN":     {addrs(inv.OtherLAN), "192.168.1.1 192.168.1.22"},
		"Cluster":      {addrs(inv.Cluster), "100.64.0.1 100.64.0.2 100.64.0.21 100.64.0.22 192.168.1.1 192.168.1.10 192.168.1.21 192.168.1.22"},
		"All":          {addrs(inv.All), "100.64.0.1 100.64.0.2 100.64.0.21 100.64.0.22 192.168.1.1 192.168.1.10 192.168.1.21 192.168.1.22 fd7a:115c:a1e0::21 fd7a:115c:a1e0::22"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %q\nwant %q", name, c[0], c[1])
		}
	}
	if inv.Fingerprint != proto.RosterFingerprint(roster) {
		t.Errorf("fingerprint %s", inv.Fingerprint)
	}
	for _, l := range [][]netip.Addr{inv.OtherLAN, inv.OtherMesh, inv.ControlPlane, inv.Cluster} {
		for _, a := range l {
			if !a.Is4() {
				t.Errorf("IPv6 %s outside the proxy list", a)
			}
		}
	}

	bad := map[string][]byte{
		"absent":           nil,
		"empty":            {},
		"crlf":             []byte(strings.ReplaceAll(string(roster), "\n", "\r\n")),
		"malformed":        []byte(proto.RosterHeader + "\ncp-1 controlplane 192.168.1.010\n"),
		"no control plane": []byte(proto.RosterHeader + "\nc-2 compute 192.168.1.22\n"),
	}
	for name, b := range bad {
		_, err := NewInventory(b, testNode)
		if ReasonOf(err) != ReasonNoInventory {
			t.Errorf("%s: %v, want no_inventory", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "192.168.1.010") {
			t.Errorf("%s: the error repeats roster text: %v", name, fmt.Sprint(err))
		}
	}
}
