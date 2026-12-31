package runnernet

import (
	"net/netip"
	"strconv"
	"strings"
)

// Family is an address family. The values are assigned (ARCH-ID).
type Family int

// The families.
const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// Rule is one exact rule: Args are its matches and target in the form
// iptables-save prints them, so a rule and its saved line compare as text.
type Rule struct {
	Family       Family
	Table, Chain string
	Args         []string
}

func (r Rule) saveLine() string { return "-A " + r.Chain + " " + strings.Join(r.Args, " ") }

// RuleSet is everything a unit installs, rendered from its frozen Policy and
// the current Inventory.
type RuleSet struct {
	// Restore4 and Restore6 are iptables-restore --noflush input: every rule
	// of the unit, committed per table.
	Restore4, Restore6 []byte
	// Chains4 is the chain-only input Recheck commits: the unit's chain
	// declarations, which flush them, and their bodies, in one mangle commit.
	Chains4 []byte
	// Checks is every rule, each confirmed with -C.
	Checks []Rule
}

const (
	tableRaw    = "raw"
	tableMangle = "mangle"
	chainPre    = "PREROUTING"
	chainFwd    = "FORWARD"
	ifTailscale = "tailscale0"
)

// hardDenyOut and hardDenyDst are dropped ahead of every accept: the other
// Docker bridges, link-local, loopback, multicast, 0/8, and tailscaled's own
// service address, which the kernel routes into tailscale0 like a peer, so
// the host deny's addrtype LOCAL never sees it (spike F-1213-34).
var (
	hardDenyOut = []string{"docker0", "br-+", "rrp+"}
	hardDenyDst = []string{"169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "0.0.0.0/8", "100.100.100.100/32"}
	// egressPrivate is what the proxy's egress chain drops beyond the hard
	// denies and the cluster: the internet passes.
	egressPrivate = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
)

var (
	argAccept      = []string{"-j", "ACCEPT"}
	argDrop        = []string{"-j", "DROP"}
	argEstablished = []string{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}
)

func join(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func host32(a netip.Addr) string { return netip.PrefixFrom(a, 32).String() }

// topRules are the unit's rules in built-in chains, the ones the order check
// covers: host deny and the IPv6 drop on each bridge, and the FORWARD jumps.
// withSwitch adds the switch bridge and its jump.
func topRules(id UnitID, withSwitch bool) []Rule {
	n := names(id)
	bridges := []string{n.Internal, n.Egress}
	if withSwitch {
		bridges = append(bridges, n.Switch)
	}
	var out []Rule
	for _, br := range bridges {
		out = append(out, Rule{Family: IPv4, Table: tableRaw, Chain: chainPre,
			Args: []string{"-i", br, "-m", "addrtype", "--dst-type", "LOCAL", "-j", "DROP"}})
	}
	for _, br := range bridges {
		out = append(out, Rule{Family: IPv6, Table: tableMangle, Chain: chainPre, Args: []string{"-i", br, "-j", "DROP"}})
	}
	out = append(out, Rule{Family: IPv4, Table: tableMangle, Chain: chainFwd, Args: []string{"-i", n.Egress, "-j", n.EgressChain}})
	if withSwitch {
		out = append(out, Rule{Family: IPv4, Table: tableMangle, Chain: chainFwd, Args: []string{"-i", n.Switch, "-j", n.WorkerChain}})
	}
	return out
}

// chainRules are the bodies of the unit's own chains.
func chainRules(id UnitID, p Policy, inv Inventory) (egress, worker []Rule) {
	n := names(id)
	add := func(dst *[]Rule, chain string, args ...[]string) {
		*dst = append(*dst, Rule{Family: IPv4, Table: tableMangle, Chain: chain, Args: join(args...)})
	}
	hard := func(dst *[]Rule, chain string) {
		for _, o := range hardDenyOut {
			add(dst, chain, []string{"-o", o}, argDrop)
		}
		for _, d := range hardDenyDst {
			add(dst, chain, []string{"-d", d}, argDrop)
		}
	}

	// RRP-e<id>: the proxy's egress. Established replies, then the cluster,
	// the hard denies, the private ranges and the tailnet drop; the internet
	// passes.
	ec := n.EgressChain
	add(&egress, ec, argEstablished)
	for _, a := range inv.Cluster {
		add(&egress, ec, []string{"-d", host32(a)}, argDrop)
	}
	hard(&egress, ec)
	for _, d := range egressPrivate {
		add(&egress, ec, []string{"-d", d}, argDrop)
	}
	add(&egress, ec, []string{"-o", ifTailscale}, argDrop)

	if !p.anySwitch() {
		return egress, nil
	}
	// RRP-w<id>: the worker's switch network (spike §Enforcement point,
	// ruling C), in order.
	wc := n.WorkerChain
	tcp443 := []string{"-p", "tcp", "-m", "tcp", "--dport", "443"}
	add(&worker, wc, argEstablished)
	hard(&worker, wc)
	// Every network BMC is dropped next, ahead of every switch accept, so no
	// switch, entry or 443 allowance can open it, even when its address is
	// also listed as a node's (geekdojo/geekdojo-brain#1300).
	for _, a := range inv.BMC {
		add(&worker, wc, []string{"-d", host32(a)}, argDrop)
	}
	if p.Console {
		for _, a := range inv.ControlPlane {
			add(&worker, wc, []string{"-d", host32(a)}, tcp443, argAccept)
		}
	}
	if p.Home {
		for _, a := range inv.OtherLAN {
			add(&worker, wc, []string{"-d", host32(a)}, tcp443, argAccept)
		}
	}
	if p.Mesh {
		for _, a := range inv.OtherMesh {
			add(&worker, wc, []string{"-d", host32(a), "-o", ifTailscale}, tcp443, argAccept)
		}
	}
	for _, a := range inv.Cluster {
		add(&worker, wc, []string{"-d", host32(a)}, argDrop)
	}
	entry := func(e SwitchEntry, oif []string) {
		dst := join([]string{"-d", e.Prefix.String()}, oif)
		if e.Port == 0 {
			add(&worker, wc, dst, argAccept)
			return
		}
		port := strconv.Itoa(int(e.Port))
		add(&worker, wc, dst, []string{"-p", "tcp", "-m", "tcp", "--dport", port}, argAccept)
		add(&worker, wc, dst, []string{"-p", "udp", "-m", "udp", "--dport", port}, argAccept)
	}
	if p.Home {
		for _, e := range p.HomeEntries {
			entry(e, nil)
		}
	}
	if p.Mesh {
		for _, e := range p.MeshEntries {
			entry(e, []string{"-o", ifTailscale})
		}
	}
	add(&worker, wc, argDrop)
	return egress, worker
}

// RenderRules renders a unit's rules. It is pure.
//
// Every host-side rule is an insert at position 1 of a built-in chain, so it
// runs ahead of Docker's and Tailscale's. The unit's chains are declared in
// the same commit as their bodies, so an existing chain is flushed and
// refilled at once, never left empty.
func RenderRules(id UnitID, p Policy, inv Inventory) RuleSet {
	n := names(id)
	top := topRules(id, p.anySwitch())
	egress, worker := chainRules(id, p, inv)

	var raw, fwd, ip6 []Rule
	for _, r := range top {
		switch {
		case r.Family == IPv6:
			ip6 = append(ip6, r)
		case r.Table == tableRaw:
			raw = append(raw, r)
		default:
			fwd = append(fwd, r)
		}
	}
	chains := func(b *strings.Builder) {
		b.WriteString(":" + n.EgressChain + " - [0:0]\n")
		if worker != nil {
			b.WriteString(":" + n.WorkerChain + " - [0:0]\n")
		}
		for _, r := range append(append([]Rule(nil), egress...), worker...) {
			b.WriteString(r.saveLine() + "\n")
		}
	}
	insert := func(b *strings.Builder, rs []Rule) {
		for _, r := range rs {
			b.WriteString("-I " + r.Chain + " 1 " + strings.Join(r.Args, " ") + "\n")
		}
	}

	var r4 strings.Builder
	r4.WriteString("*raw\n")
	insert(&r4, raw)
	r4.WriteString("COMMIT\n*mangle\n")
	chains(&r4)
	insert(&r4, fwd)
	r4.WriteString("COMMIT\n")

	var r6 strings.Builder
	r6.WriteString("*mangle\n")
	insert(&r6, ip6)
	r6.WriteString("COMMIT\n")

	var c4 strings.Builder
	c4.WriteString("*mangle\n")
	chains(&c4)
	c4.WriteString("COMMIT\n")

	var checks []Rule
	checks = append(checks, top...)
	checks = append(checks, egress...)
	checks = append(checks, worker...)
	return RuleSet{Restore4: []byte(r4.String()), Restore6: []byte(r6.String()), Chains4: []byte(c4.String()), Checks: checks}
}
