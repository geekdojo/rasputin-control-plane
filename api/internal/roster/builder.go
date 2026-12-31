// Package roster builds the cluster roster a compute's SSH guard applies and
// delivers it on roster.install (geekdojo/geekdojo-brain#1299). The guard in
// rasputin-os is the only enforcer; this package only supplies the list of
// addresses that belong to cluster nodes, and raises an alert from what each
// compute reports about its guard.
package roster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// maxHostAddrs bounds how many self-reported addresses one node contributes.
const maxHostAddrs = 32

// maxBMCAddrs bounds how many BMC endpoint addresses the BMC host contributes.
const maxBMCAddrs = 8

// Nodes is what the package reads from inventory. *inventory.Store satisfies
// it.
type Nodes interface {
	List(ctx context.Context) ([]*proto.Node, error)
	Presence(ctx context.Context, nodes []*proto.Node)
	ExplainNoResponder(ctx context.Context, subject string) inventory.NoResponder
}

// MeshNodes lists every device Headscale knows, user devices included.
type MeshNodes interface {
	ListNodes(ctx context.Context) ([]mesh.HSNode, error)
}

// Devices lists the api's mesh devices with their node bindings.
// *mesh.Store satisfies it.
type Devices interface {
	ListDevices(ctx context.Context) ([]*mesh.Device, error)
}

// BMCHost reads the configured BMC host's node id (bmc.host_node_id). "" with
// a nil error means no BMC host is configured; an error is a failed read,
// which fails the build rather than dropping the BMC's line.
type BMCHost interface {
	Host(ctx context.Context) (string, error)
}

// Built is one build of the roster and the inventory it was built from.
type Built struct {
	Entries     []proto.RosterEntry
	File        []byte
	Fingerprint string
	// Nodes is the inventory read, with presence set.
	Nodes []*proto.Node
}

// builder turns inventory and Headscale into the roster.
type builder struct {
	nodes   Nodes
	mesh    MeshNodes
	devices Devices
	bmc     BMCHost
	log     *slog.Logger
}

// build reads inventory and Headscale and renders the roster. Each address
// is checked with proto.ValidRosterAddr; one that fails is dropped from its
// node's entry with a warn line, so one node never makes the roster invalid.
//
//   - Every node's LANIP and the mesh addresses Headscale assigned to its
//     bound device are listed.
//   - A controlplane's or firewall's self-reported hostAddrs are listed too,
//     at most maxHostAddrs of them in sorted order, less any address
//     Headscale assigned to any device: mesh addresses are trusted only from
//     Headscale (F-1299-14). A compute's or storage node's are ignored
//     (F-1299-13).
//   - An address in a controlplane or firewall entry is removed from every
//     compute and storage entry.
//   - The configured BMC host's self-reported bmcEndpointAddrs, when it
//     advertises bmc-targets, are listed as its own RosterRoleBMC entry, at
//     most maxBMCAddrs of them (geekdojo/geekdojo-brain#1300). Any other
//     node's are ignored with a warn line: the BMC host is the trust anchor,
//     as for every BMC verb.
//
// A failed inventory, Headscale or BMC-host read fails the build: without the
// mesh listing the roster would leave mesh addresses out and could not tell a
// self-reported mesh address from a real one, and without the BMC host it
// would drop the BMC's line and open it to the runner pool's workers.
func (b *builder) build(ctx context.Context) (Built, error) {
	nodes, err := b.nodes.List(ctx)
	if err != nil {
		return Built{}, fmt.Errorf("read the inventory: %w", err)
	}
	b.nodes.Presence(ctx, nodes)
	hs, err := b.mesh.ListNodes(ctx)
	if err != nil {
		return Built{}, fmt.Errorf("list the mesh devices from Headscale: %w", err)
	}
	devs, err := b.devices.ListDevices(ctx)
	if err != nil {
		return Built{}, fmt.Errorf("read the mesh device bindings: %w", err)
	}
	bmcHost, err := b.bmc.Host(ctx)
	if err != nil {
		return Built{}, fmt.Errorf("read the configured BMC host: %w", err)
	}
	bound, dup := mesh.BoundDevices(devs)
	byHSID := make(map[string]mesh.HSNode, len(hs))
	assigned := map[netip.Addr]bool{}
	for _, n := range hs {
		byHSID[n.ID] = n
		for _, s := range []string{n.IPv4, n.IPv6} {
			if a, err := netip.ParseAddr(s); err == nil {
				assigned[a.Unmap()] = true
			}
		}
	}

	var entries []proto.RosterEntry
	for _, n := range nodes {
		if !proto.ValidRosterNodeID(n.ID) || !proto.ValidRole(n.Role) {
			b.log.WarnContext(ctx, "roster: node left out of the cluster roster: its id or role cannot be listed", "node", n.ID, "role", string(n.Role))
			continue
		}
		e := proto.RosterEntry{NodeID: n.ID, Role: n.Role}
		add := func(field, s string) {
			if a, ok := b.addr(ctx, n.ID, field, s); ok {
				e.Addrs = append(e.Addrs, a)
			}
		}
		if n.LANIP != "" {
			add("lanIP", n.LANIP)
		}
		if ids, ok := dup[n.ID]; ok {
			b.log.WarnContext(ctx, "roster: node bound to more than one mesh device; its mesh addresses are left out", "node", n.ID, "devices", fmt.Sprint(ids))
		} else if d, ok := bound[n.ID]; ok {
			if h, ok := byHSID[d.HSID]; ok {
				if h.IPv4 != "" {
					add("meshIPv4", h.IPv4)
				}
				if h.IPv6 != "" {
					add("meshIPv6", h.IPv6)
				}
			}
		}
		if n.Role == proto.RoleControlPlane || n.Role == proto.RoleFirewall {
			e.Addrs = append(e.Addrs, b.hostAddrs(ctx, n, assigned)...)
		}
		e.Addrs = dedupe(e.Addrs)
		entries = append(entries, e)
		if be, ok := b.bmcEntry(ctx, n, bmcHost); ok {
			entries = append(entries, be)
		}
	}

	infra := map[netip.Addr]bool{}
	for _, e := range entries {
		if e.Role == proto.RoleControlPlane || e.Role == proto.RoleFirewall {
			for _, a := range e.Addrs {
				infra[a] = true
			}
		}
	}
	for i := range entries {
		e := &entries[i]
		if e.Role != proto.RoleCompute && e.Role != proto.RoleStorage {
			continue
		}
		e.Addrs = slices.DeleteFunc(e.Addrs, func(a netip.Addr) bool {
			if infra[a] {
				b.log.WarnContext(ctx, "roster: address dropped from a node's entry: it belongs to the control plane or the firewall",
					"node", e.NodeID, "address", a.String())
				return true
			}
			return false
		})
	}

	file, err := proto.RenderRosterFile(entries)
	if err != nil {
		return Built{}, fmt.Errorf("render the cluster roster: %w", err)
	}
	return Built{Entries: entries, File: file, Fingerprint: proto.RosterFingerprint(file), Nodes: nodes}, nil
}

// addr parses one address for node's field, or logs why it is dropped.
func (b *builder) addr(ctx context.Context, node, field, s string) (netip.Addr, bool) {
	// netip's own parse error quotes the value, which is the node's own
	// text; the line names the node and the field instead.
	a, err := netip.ParseAddr(s)
	if err != nil {
		err = errors.New("not an address")
	} else {
		err = proto.ValidRosterAddr(a)
	}
	if err != nil {
		b.log.WarnContext(ctx, "roster: address dropped from a node's entry", "node", node, "field", field, "err", err.Error())
		return netip.Addr{}, false
	}
	return a, true
}

// metaAddrList is the list of addresses n reports under the metadata key
// field, each checked with b.addr. ok is false when the key is absent.
func (b *builder) metaAddrList(ctx context.Context, n *proto.Node, field string) (addrs []netip.Addr, ok bool) {
	raw, ok := n.Metadata[field]
	if !ok {
		return nil, false
	}
	var list []any
	switch v := raw.(type) {
	case []any:
		list = v
	case []string:
		for _, s := range v {
			list = append(list, s)
		}
	default:
		b.log.WarnContext(ctx, "roster: a node's "+field+" is not a list; none of it is used", "node", n.ID, "field", field)
		return nil, true
	}
	var out []netip.Addr
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			b.log.WarnContext(ctx, "roster: address dropped from a node's entry: not a string", "node", n.ID, "field", field)
			continue
		}
		if a, ok := b.addr(ctx, n.ID, field, s); ok {
			out = append(out, a)
		}
	}
	return out, true
}

// hostAddrs is n's self-reported addresses the roster may list.
func (b *builder) hostAddrs(ctx context.Context, n *proto.Node, assigned map[netip.Addr]bool) []netip.Addr {
	list, ok := b.metaAddrList(ctx, n, proto.MetadataHostAddrs)
	if !ok {
		return nil // an agent that predates the key: LANIP and mesh only
	}
	var out []netip.Addr
	for _, a := range list {
		if assigned[a] {
			b.log.WarnContext(ctx, "roster: address dropped from a node's entry: Headscale assigned it, so only Headscale's listing is trusted for it",
				"node", n.ID, "field", proto.MetadataHostAddrs, "address", a.String())
			continue
		}
		out = append(out, a)
	}
	out = dedupe(out)
	if len(out) > maxHostAddrs {
		b.log.WarnContext(ctx, "roster: a node reported more host addresses than the roster takes; the rest are left out",
			"node", n.ID, "field", proto.MetadataHostAddrs, "reported", len(out), "kept", maxHostAddrs)
		out = out[:maxHostAddrs]
	}
	return out
}

// bmcEntry is n's RosterRoleBMC entry: the endpoint addresses it reports,
// taken only when n is the configured BMC host and advertises bmc-targets.
// ok is false when there is nothing to list.
func (b *builder) bmcEntry(ctx context.Context, n *proto.Node, bmcHost string) (proto.RosterEntry, bool) {
	field := proto.MetadataBMCEndpointAddrs
	if _, reported := n.Metadata[field]; !reported {
		return proto.RosterEntry{}, false // an older agent, or no network BMC
	}
	switch {
	case n.ID != bmcHost:
		b.log.WarnContext(ctx, "roster: BMC addresses ignored: the node is not the configured BMC host", "node", n.ID, "field", field)
		return proto.RosterEntry{}, false
	case !slices.Contains(n.Capabilities, proto.CapabilityBMCTargets):
		b.log.WarnContext(ctx, "roster: BMC addresses ignored: the node does not advertise bmc-targets", "node", n.ID, "field", field)
		return proto.RosterEntry{}, false
	}
	list, _ := b.metaAddrList(ctx, n, field)
	list = dedupe(list)
	if len(list) > maxBMCAddrs {
		b.log.WarnContext(ctx, "roster: the BMC host reported more BMC addresses than the roster takes; the rest are left out",
			"node", n.ID, "field", field, "reported", len(list), "kept", maxBMCAddrs)
		list = list[:maxBMCAddrs]
	}
	if len(list) == 0 {
		return proto.RosterEntry{}, false
	}
	return proto.RosterEntry{NodeID: n.ID, Role: proto.RosterRoleBMC, Addrs: list}, true
}

// dedupe sorts as and drops repeats.
func dedupe(as []netip.Addr) []netip.Addr {
	slices.SortFunc(as, func(x, y netip.Addr) int { return x.Compare(y) })
	return slices.Compact(as)
}
