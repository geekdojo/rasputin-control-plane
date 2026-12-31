package runnernet

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Inventory is the cluster as the roster lists it: the one cluster list
// (proto.ParseRosterFileBMC), never a second one.
type Inventory struct {
	// ControlPlane is every IPv4 address of a controlplane node.
	ControlPlane []netip.Addr
	// OtherMesh is every other non-controlplane node's IPv4 mesh address
	// (inside 100.64.0.0/10).
	OtherMesh []netip.Addr
	// OtherLAN is every other non-controlplane node's remaining IPv4 address.
	OtherLAN []netip.Addr
	// BMC is every IPv4 address the roster marks as a network BMC's
	// (proto.RosterRoleBMC, geekdojo/geekdojo-brain#1300), whichever node's
	// id it is listed under, this node's included. It is in Cluster and All
	// too, and never in ControlPlane, OtherMesh or OtherLAN, so no switch
	// opens it.
	BMC []netip.Addr
	// Cluster is every IPv4 address in the roster, this node's included.
	Cluster []netip.Addr
	// All is every address in the roster, IPv6 included, for the proxy.
	All []netip.Addr
	// Fingerprint is proto.RosterFingerprint of the file.
	Fingerprint string
}

// NewInventory parses roster for node nodeID. Any roster ParseRosterFileBMC
// refuses, an empty one included, is no_inventory.
func NewInventory(roster []byte, nodeID string) (Inventory, error) {
	entries, err := proto.ParseRosterFileBMC(roster)
	if err != nil {
		return Inventory{}, refuse(ReasonNoInventory, "", fmt.Errorf("cluster roster: %w", err))
	}
	inv := Inventory{Fingerprint: proto.RosterFingerprint(roster)}
	for _, e := range entries {
		other := e.NodeID != nodeID && e.Role != proto.RoleControlPlane
		for _, a := range e.Addrs {
			inv.All = append(inv.All, a)
			if !a.Is4() {
				continue
			}
			inv.Cluster = append(inv.Cluster, a)
			switch {
			case e.Role == proto.RosterRoleBMC:
				inv.BMC = append(inv.BMC, a)
			case e.Role == proto.RoleControlPlane:
				inv.ControlPlane = append(inv.ControlPlane, a)
			case other && meshRange.Contains(a):
				inv.OtherMesh = append(inv.OtherMesh, a)
			case other:
				inv.OtherLAN = append(inv.OtherLAN, a)
			}
		}
	}
	for _, l := range []*[]netip.Addr{&inv.ControlPlane, &inv.OtherMesh, &inv.OtherLAN, &inv.BMC, &inv.Cluster, &inv.All} {
		*l = sortedUnique(*l)
	}
	return inv, nil
}

func sortedUnique(in []netip.Addr) []netip.Addr {
	sort.Slice(in, func(i, j int) bool { return in[i].Less(in[j]) })
	var out []netip.Addr
	for i, a := range in {
		if i == 0 || a != in[i-1] {
			out = append(out, a)
		}
	}
	return out
}
