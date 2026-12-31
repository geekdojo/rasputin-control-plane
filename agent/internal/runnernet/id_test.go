package runnernet

import (
	"testing"
)

// TC-1218-01: ParseUnitID accepts only 1-10 of [a-z0-9]; the name sets of any
// two IDs never overlap, every name decodes to exactly one type and ID, the
// residue check for one ID matches no name of the other, and the longest
// bridge and chain names fit their limits.
func TestTC1218_01_UnitIDsAndNames(t *testing.T) {
	for _, bad := range []string{"", "abcdefghijk", "A", "a-b", "a_b", "a/b", "é"} {
		if _, err := ParseUnitID(bad); err == nil {
			t.Errorf("ParseUnitID(%q) accepted", bad)
		}
	}
	valid := []string{"1", "e1", "i1", "s1", "w1", "p1", "a", "proxy", "0123456789", "e", "w", "rrp", "rrpe1"}
	var ids []UnitID
	for _, v := range valid {
		id, err := ParseUnitID(v)
		if err != nil {
			t.Fatalf("ParseUnitID(%q): %v", v, err)
		}
		ids = append(ids, id)
	}
	kinds := func(n unitNames) map[string]string {
		return map[string]string{
			n.Internal: kindInternal, n.Egress: kindEgress, n.Switch: kindSwitch,
			n.WorkerChain: kindWorkerChain, n.EgressChain: kindEgressChain,
			n.Project: kindProject, n.Proxy: kindProxy,
		}
	}
	for _, a := range ids {
		na := names(a)
		if len(kinds(na)) != 7 {
			t.Fatalf("unit %s has a repeated name: %+v", a, na)
		}
		for name, kind := range kinds(na) {
			k, id, ok := decodeName(name)
			if !ok || k != kind || id != a {
				t.Errorf("decodeName(%q) = %q %q %v, want %q %q", name, k, id, ok, kind, a)
			}
		}
		for _, b := range ids {
			if a == b {
				continue
			}
			nb := names(b)
			for _, x := range na.all() {
				if nb.has(x) {
					t.Errorf("units %s and %s share the name %q", a, b, x)
				}
			}
			// The residue check for a never matches b's objects.
			save := ":" + nb.WorkerChain + " - [0:0]\n:" + nb.EgressChain + " - [0:0]\n" +
				"-A PREROUTING -i " + nb.Internal + " -m addrtype --dst-type LOCAL -j DROP\n" +
				"-A FORWARD -i " + nb.Switch + " -j " + nb.WorkerChain + "\n" +
				"-A FORWARD -i " + nb.Egress + " -j " + nb.EgressChain + "\n"
			if got := residueIn([]byte(save), a); len(got) != 0 {
				t.Errorf("residue for %s matched %s's rules: %v", a, b, got)
			}
		}
	}
	for _, pair := range [][2]string{{"1", "e1"}, {"1", "i1"}, {"1", "s1"}, {"1", "w1"}} {
		a, b := names(UnitID(pair[0])), names(UnitID(pair[1]))
		for _, x := range a.all() {
			if b.has(x) {
				t.Errorf("%s/%s collide on %q", pair[0], pair[1], x)
			}
		}
	}
	long := names("0123456789")
	for _, br := range []string{long.Internal, long.Egress, long.Switch} {
		if len(br) > 15 {
			t.Errorf("bridge %q is %d characters, over IFNAMSIZ 15", br, len(br))
		}
	}
	for _, ch := range []string{long.WorkerChain, long.EgressChain} {
		if len(ch) > 28 {
			t.Errorf("chain %q is %d characters, over 28", ch, len(ch))
		}
	}
	for _, foreign := range []string{"rrp+", "rrpx1", "RRP-x1", "rrp-", "rrp-1-proxy-1", "docker0", "RRP-w", "rrpi"} {
		if k, id, ok := decodeName(foreign); ok {
			t.Errorf("decodeName(%q) = %s %s, want no match", foreign, k, id)
		}
	}
}

// TC-1218-18: every Reason string is pinned to its meaning (ARCH-ID).
func TestTC1218_18_ReasonIDs(t *testing.T) {
	want := map[Reason]string{
		ReasonNoPolicy:      "worker_network.no_policy",
		ReasonInvalidPolicy: "worker_network.invalid_policy",
		ReasonNoInventory:   "worker_network.no_inventory",
		ReasonNoLAN:         "worker_network.no_lan",
		ReasonNotWatching:   "worker_network.not_watching",
		ReasonExists:        "worker_network.exists",
		ReasonRules:         "worker_network.rules",
		ReasonNotConfirmed:  "worker_network.not_confirmed",
		ReasonProxy:         "worker_network.proxy",
		ReasonResidue:       "worker_network.residue",
		ReasonUnknownUnit:   "worker_network.unknown_unit",
	}
	if len(want) != 11 {
		t.Fatalf("a Reason is listed twice")
	}
	for r, s := range want {
		if string(r) != s {
			t.Errorf("Reason %q, want %q", r, s)
		}
	}
	if IPv4 != 4 || IPv6 != 6 {
		t.Errorf("Family IDs changed: %d %d", IPv4, IPv6)
	}
}
