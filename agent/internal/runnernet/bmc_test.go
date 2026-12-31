package runnernet

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The BMC deny (geekdojo/geekdojo-brain#1300). Synthetic addresses only: the
// BMC is 192.168.1.9 (inside the Home default range) and fd00::9, listed
// under c-2's id; 192.168.1.8 is a second BMC line under this node's own id.
const (
	testBMC4    = "192.168.1.9"
	testBMC6    = "fd00::9"
	testBMCSelf = "192.168.1.8"
)

func bmcRoster(t testing.TB) []byte {
	t.Helper()
	a := netip.MustParseAddr
	return fixtureRoster(t,
		proto.RosterEntry{NodeID: "c-2", Role: proto.RosterRoleBMC, Addrs: []netip.Addr{a(testBMC4), a(testBMC6)}},
		proto.RosterEntry{NodeID: testNode, Role: proto.RosterRoleBMC, Addrs: []netip.Addr{a(testBMCSelf)}},
	)
}

func bmcInventory(t testing.TB) Inventory {
	t.Helper()
	inv, err := NewInventory(bmcRoster(t), testNode)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// TC-1300-18: a marked roster is no longer no_inventory; its bmc addresses
// are in BMC, Cluster and All and never in OtherLAN, OtherMesh or
// ControlPlane, also when the bmc line is under this node's own id.
func TestNewInventory_BMC_TC1300_18(t *testing.T) {
	inv, err := NewInventory(bmcRoster(t), testNode)
	if err != nil {
		t.Fatalf("marked roster refused: %v (reason %s)", err, ReasonOf(err))
	}
	if got := addrs(inv.BMC); got != testBMCSelf+" "+testBMC4 {
		t.Errorf("BMC = %q", got)
	}
	in := func(l []netip.Addr, s string) bool {
		for _, a := range l {
			if a.String() == s {
				return true
			}
		}
		return false
	}
	for _, b := range []string{testBMC4, testBMCSelf} {
		if !in(inv.Cluster, b) || !in(inv.All, b) {
			t.Errorf("%s is not in Cluster and All", b)
		}
		for name, l := range map[string][]netip.Addr{"OtherLAN": inv.OtherLAN, "OtherMesh": inv.OtherMesh, "ControlPlane": inv.ControlPlane} {
			if in(l, b) {
				t.Errorf("%s is in %s", b, name)
			}
		}
	}
	if !in(inv.All, testBMC6) || in(inv.BMC, testBMC6) || in(inv.Cluster, testBMC6) {
		t.Errorf("IPv6 BMC %s must be in All only", testBMC6)
	}
	// The unmarked lists are as without the bmc lines.
	plain := fixtureInventory(t)
	if addrs(inv.OtherLAN) != addrs(plain.OtherLAN) || addrs(inv.ControlPlane) != addrs(plain.ControlPlane) || addrs(inv.OtherMesh) != addrs(plain.OtherMesh) {
		t.Errorf("node lists changed: OtherLAN %q ControlPlane %q OtherMesh %q", addrs(inv.OtherLAN), addrs(inv.ControlPlane), addrs(inv.OtherMesh))
	}
	if len(plain.BMC) != 0 {
		t.Errorf("an unmarked roster has BMC %v", plain.BMC)
	}
}

// TC-1300-19: in every configuration the worker chain drops each BMC
// address right after the hard denies and before the first accept, no
// accept names it, and the egress chain drops it; the IPv6 rules are as with
// no BMC. The no-BMC goldens are the TC-1218-06 files, unchanged; there is
// no builder-side overlap drop.
func TestRenderRules_BMC_TC1300_19(t *testing.T) {
	inv := bmcInventory(t)
	plain := fixtureInventory(t)
	for _, c := range ruleConfigs {
		t.Run(c.name, func(t *testing.T) {
			p := mustPolicy(t, c.spec)
			rs := RenderRules("7", p, inv)
			golden(t, "rules-"+c.name+"-bmc.v4", rs.Restore4)
			if string(rs.Restore6) != string(RenderRules("7", p, plain).Restore6) {
				t.Errorf("the IPv6 rules changed with a BMC line")
			}
			n := names("7")
			var w, e []string
			for _, r := range rs.Checks {
				switch r.Chain {
				case n.WorkerChain:
					w = append(w, strings.Join(r.Args, " "))
				case n.EgressChain:
					e = append(e, strings.Join(r.Args, " "))
				}
			}
			for _, b := range []string{testBMC4, testBMCSelf} {
				drop := "-d " + b + "/32 -j DROP"
				if indexOf(e, func(l string) bool { return l == drop }) < 0 {
					t.Errorf("egress chain does not drop %s", b)
				}
				for _, l := range append(append([]string(nil), w...), e...) {
					if strings.Contains(l, "-d "+b+"/32") && strings.HasSuffix(l, "-j ACCEPT") {
						t.Errorf("an accept names the BMC: %q", l)
					}
				}
				if !p.anySwitch() {
					continue
				}
				at := indexOf(w, func(l string) bool { return l == drop })
				lastHard := indexOf(w, func(l string) bool { return l == "-d 100.100.100.100/32 -j DROP" })
				firstAccept := indexOf(w[1:], func(l string) bool { return strings.HasSuffix(l, "-j ACCEPT") }) + 1
				if at < 0 || at <= lastHard {
					t.Errorf("%s: BMC drop at %d, hard denies end at %d", b, at, lastHard)
				}
				if firstAccept > 0 && at > firstAccept {
					t.Errorf("%s: BMC drop at %d is after the first accept at %d (%q)", b, at, firstAccept, w[firstAccept])
				}
			}
		})
	}
}

// TC-1300-20: the proxy's to_private names the BMC's IPv4 and IPv6
// addresses, and with Home on NO_PROXY does not name the BMC.
func TestProxy_BMC_TC1300_20(t *testing.T) {
	inv := bmcInventory(t)
	conf := string(RenderSquidConf(mustPolicy(t, Spec{EgressMode: ModeGitHub}), inv))
	found := false
	for _, l := range strings.Split(conf, "\n") {
		if !strings.HasPrefix(l, "acl to_private dst ") {
			continue
		}
		f := strings.Fields(l)
		has := func(s string) bool {
			for _, x := range f {
				if x == s {
					return true
				}
			}
			return false
		}
		if has(testBMC4) && has(testBMC6) && has(testBMCSelf) {
			found = true
		}
	}
	if !found {
		t.Errorf("no to_private line names the BMC:\n%s", conf)
	}
	for _, spec := range []Spec{
		{Home: true, EgressMode: ModeGitHub},
		{Home: true, Mesh: true, Console: true, EgressMode: ModeGitHub},
	} {
		a := attachment("7", mustPolicy(t, spec), inv, "/run/rrp-7/compose.json")
		for _, k := range []string{"NO_PROXY", "no_proxy"} {
			for _, x := range strings.Split(a.Env[k], ",") {
				if x == testBMC4 || x == testBMC6 || x == testBMCSelf {
					t.Errorf("%s names the BMC %s: %q", k, x, a.Env[k])
				}
			}
		}
		if a.Env["NO_PROXY"] == "" {
			t.Errorf("NO_PROXY is empty with Home on; the test checks nothing")
		}
	}
}
