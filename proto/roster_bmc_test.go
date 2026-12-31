package proto

import (
	"bytes"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

// sharedMarkedFixtureSHA256 is the sha256sum of testdata/roster/cluster-nodes-bmc,
// the marked roster (a bmc line under c1, the BMC host) that rasputin-os
// carries byte for byte as its shared marked fixture (geekdojo/geekdojo-brain#1300).
// Both repos pin this value, as TC-1299-37 does for the unmarked fixture.
const sharedMarkedFixtureSHA256 = "d8bed05e60837a7a78e67750fcd65c342638073bb718d213c43363152fa65582"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/roster/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TC-1300-01: entries with compute, controlplane and bmc roles render and
// parse back exactly with ParseRosterFileBMC; a bmc entry comes back as its
// own entry, after the same id's node-role entry; and every file
// ParseRosterFile accepts today parses with ParseRosterFileBMC to the same
// entries.
func TestRosterBMC_RoundTrip_TC1300_01(t *testing.T) {
	in := []RosterEntry{
		{NodeID: "tp-host", Role: RosterRoleBMC, Addrs: mustAddrs(t, "192.168.1.9", "fd00::9")},
		{NodeID: "cp", Role: RoleControlPlane, Addrs: mustAddrs(t, "192.168.1.2")},
		{NodeID: "tp-host", Role: RoleCompute, Addrs: mustAddrs(t, "192.168.1.20")},
	}
	file, err := RenderRosterFile(in)
	if err != nil {
		t.Fatal(err)
	}
	want := "rasputin-cluster-nodes 1\n" +
		"cp controlplane 192.168.1.2\n" +
		"tp-host bmc 192.168.1.9\n" +
		"tp-host bmc fd00::9\n" +
		"tp-host compute 192.168.1.20\n"
	if string(file) != want {
		t.Fatalf("render:\n%s\nwant:\n%s", file, want)
	}
	got, err := ParseRosterFileBMC(file)
	if err != nil {
		t.Fatal(err)
	}
	wantEntries := []RosterEntry{
		{NodeID: "cp", Role: RoleControlPlane, Addrs: mustAddrs(t, "192.168.1.2")},
		{NodeID: "tp-host", Role: RoleCompute, Addrs: mustAddrs(t, "192.168.1.20")},
		{NodeID: "tp-host", Role: RosterRoleBMC, Addrs: mustAddrs(t, "192.168.1.9", "fd00::9")},
	}
	if !reflect.DeepEqual(got, wantEntries) {
		t.Errorf("parse:\n got %v\nwant %v", got, wantEntries)
	}
	again, err := RenderRosterFile(got)
	if err != nil || !bytes.Equal(again, file) {
		t.Errorf("re-render: %v\n%s", err, again)
	}

	// The TC-1299-37 fixture: the same entries through either parser.
	fixture := readFixture(t, "cluster-nodes")
	old, err := ParseRosterFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	withBMC, err := ParseRosterFileBMC(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(old, withBMC) {
		t.Errorf("the unmarked fixture parses differently:\n ParseRosterFile    %v\n ParseRosterFileBMC %v", old, withBMC)
	}
}

// TC-1300-02: one id under compute and under bmc is accepted; an id under bmc
// only is accepted; one id under two node roles is still refused, naming the
// second line's number and no line text.
func TestRosterBMC_RoleRules_TC1300_02(t *testing.T) {
	const head = "rasputin-cluster-nodes 1\n"
	const cp = "cp-1 controlplane 192.168.1.2\n"

	got, err := ParseRosterFileBMC([]byte(head + "c1 bmc 192.168.1.9\nc1 compute 192.168.1.20\n" + cp))
	if err != nil {
		t.Fatalf("compute and bmc under one id: %v", err)
	}
	if len(got) != 3 || got[0].NodeID != "c1" || got[0].Role != RoleCompute || got[1].NodeID != "c1" || got[1].Role != RosterRoleBMC {
		t.Errorf("entries = %v", got)
	}

	got, err = ParseRosterFileBMC([]byte(head + "bmc-only bmc 192.168.1.9\n" + cp))
	if err != nil {
		t.Fatalf("bmc only: %v", err)
	}
	if len(got) != 2 || got[0].NodeID != "bmc-only" || got[0].Role != RosterRoleBMC {
		t.Errorf("entries = %v", got)
	}

	_, err = ParseRosterFileBMC([]byte(head + "c1 bmc 192.168.1.9\nc1 compute 192.168.1.20\n" + "c1 storage 192.168.1.21\n" + cp))
	if err == nil || err.Error() != "roster: line 4 lists a node under a second role" {
		t.Errorf("two node roles: err = %v, want line 4 named", err)
	}
	if err != nil && strings.Contains(err.Error(), "192.168.1.21") {
		t.Errorf("error carries line text: %v", err)
	}
}

// TC-1300-03: ParseRosterFile refuses a file with one bmc line as a whole,
// naming that line's number.
func TestRosterBMC_UnawareReaderRefuses_TC1300_03(t *testing.T) {
	file := []byte("rasputin-cluster-nodes 1\nc1 compute 192.168.1.20\ncp controlplane 192.168.1.2\ntp bmc 192.168.1.9\n")
	got, err := ParseRosterFile(file)
	if err == nil || err.Error() != "roster: line 4 has an unknown role" {
		t.Fatalf("err = %v, want line 4 has an unknown role", err)
	}
	if got != nil {
		t.Errorf("entries returned: %v", got)
	}
	// The marked shared fixture likewise.
	if _, err := ParseRosterFile(readFixture(t, "cluster-nodes-bmc")); err == nil || !strings.Contains(err.Error(), "unknown role") {
		t.Errorf("marked fixture: err = %v", err)
	}
}

// TC-1300-04: a bmc line or entry carrying any of the refused address forms
// is refused by both the parser and the renderer, and ValidRole("bmc") is
// false, so no node can register with it.
func TestRosterBMC_AddressVectors_TC1300_04(t *testing.T) {
	const head = "rasputin-cluster-nodes 1\ncp controlplane 192.168.1.2\n"
	lines := map[string]string{
		"cidr":          "192.168.1.0/24",
		"zone":          "fe80::1%eth0",
		"ipv4-mapped":   "::ffff:192.168.1.9",
		"loopback":      "127.0.0.1",
		"multicast":     "224.0.0.1",
		"unspecified":   "0.0.0.0",
		"ipv6 lla":      "fe80::1",
		"non-canonical": "fd00:0::9",
		"leading zero":  "192.168.01.9",
	}
	for name, a := range lines {
		if _, err := ParseRosterFileBMC([]byte(head + "tp bmc " + a + "\n")); err == nil {
			t.Errorf("parser accepted %s (%s)", name, a)
		}
	}
	entries := map[string]netip.Addr{
		"zone":        netip.MustParseAddr("fe80::1%eth0"),
		"ipv4-mapped": netip.MustParseAddr("::ffff:192.168.1.9"),
		"loopback":    netip.MustParseAddr("::1"),
		"multicast":   netip.MustParseAddr("ff02::1"),
		"unspecified": netip.MustParseAddr("::"),
		"ipv6 lla":    netip.MustParseAddr("fe80::9"),
		"invalid":     {},
	}
	cp := RosterEntry{NodeID: "cp", Role: RoleControlPlane, Addrs: mustAddrs(t, "192.168.1.2")}
	for name, a := range entries {
		if _, err := RenderRosterFile([]RosterEntry{cp, {NodeID: "tp", Role: RosterRoleBMC, Addrs: []netip.Addr{a}}}); err == nil {
			t.Errorf("renderer accepted %s (%v)", name, a)
		}
	}
	// A non-canonical form cannot reach the renderer as text: it renders
	// canonically, and that parses.
	b, err := RenderRosterFile([]RosterEntry{cp, {NodeID: "tp", Role: RosterRoleBMC, Addrs: []netip.Addr{netip.MustParseAddr("fd00:0:0::9")}}})
	if err != nil || !strings.Contains(string(b), "tp bmc fd00::9\n") {
		t.Errorf("non-canonical render: %v\n%s", err, b)
	}
	if ValidRole(RosterRoleBMC) {
		t.Error(`ValidRole("bmc") is true: a node could register with the role`)
	}
	for _, r := range AllRoles {
		if r == RosterRoleBMC {
			t.Error("bmc is in AllRoles")
		}
	}
}

// TC-1300-05: a roster with no bmc entry renders byte for byte as before: the
// TC-1299-37 fixture keeps its SHA-256 (TestRosterContract_TC1299_37 checks
// the same pin), and nothing in the unmarked render mentions bmc.
func TestRosterBMC_NoBMCBytesUnchanged_TC1300_05(t *testing.T) {
	fixture := readFixture(t, "cluster-nodes")
	if RosterFingerprint(fixture) != sharedFixtureSHA256 {
		t.Fatalf("the unmarked fixture changed: %s", RosterFingerprint(fixture))
	}
	entries, err := ParseRosterFileBMC(fixture)
	if err != nil {
		t.Fatal(err)
	}
	file, err := RenderRosterFile(entries)
	if err != nil || !bytes.Equal(file, fixture) {
		t.Errorf("render: %v\n%s", err, file)
	}
	if bytes.Contains(file, []byte(" bmc ")) {
		t.Error("an unmarked roster rendered a bmc line")
	}
}

// TC-1300-23: the marked fixture rendered by RenderRosterFile has the SHA-256
// rasputin-os pins for its shared marked fixture, and ParseRosterFileBMC
// accepts it. (The guard's validate accepting it is rasputin-os's half.)
func TestRosterBMC_SharedMarkedFixture_TC1300_23(t *testing.T) {
	fixture := readFixture(t, "cluster-nodes-bmc")
	if got := RosterFingerprint(fixture); got != sharedMarkedFixtureSHA256 {
		t.Fatalf("marked fixture sha256 = %s, want the pinned %s", got, sharedMarkedFixtureSHA256)
	}
	entries, err := ParseRosterFileBMC(fixture)
	if err != nil {
		t.Fatalf("parse the marked fixture: %v", err)
	}
	var bmc []RosterEntry
	for _, e := range entries {
		if e.Role == RosterRoleBMC {
			bmc = append(bmc, e)
		}
	}
	if len(bmc) != 1 || bmc[0].NodeID != "c1" || !reflect.DeepEqual(bmc[0].Addrs, mustAddrs(t, "10.50.0.9")) {
		t.Errorf("bmc entries = %v", bmc)
	}
	// Rendered from entries in another order, the bytes are the fixture's.
	rev := make([]RosterEntry, len(entries))
	for i, e := range entries {
		rev[len(entries)-1-i] = e
	}
	file, err := RenderRosterFile(rev)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(file, fixture) {
		t.Errorf("render:\n%s\nwant the marked fixture:\n%s", file, fixture)
	}
	if RosterFingerprint(file) != sharedMarkedFixtureSHA256 {
		t.Errorf("rendered fingerprint %s", RosterFingerprint(file))
	}
}
