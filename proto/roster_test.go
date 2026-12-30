package proto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func mustAddrs(t *testing.T, ss ...string) []netip.Addr {
	t.Helper()
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// sharedFixtureSHA256 is the sha256sum rasputin-os records for its
// test/fixtures/ssh-guard/roster-valid (PR #296, b56c4860), of which
// testdata/roster/cluster-nodes is a byte-for-byte copy.
const sharedFixtureSHA256 = "4164936d27bdef8f0cae6f938738adebe080c3854c1d58dc9731167ff19a5937"

// TC-1299-37: the roster contract. The shared fixture parses and renders
// back to the same bytes; rendering entries in any order gives the header
// and lines sorted in byte order; every TC-1299-04 refusal vector is
// refused; and the fingerprint is the stable lowercase-hex SHA-256 of the
// bytes, equal to the guard's sha256sum of the shared fixture.
func TestRosterContract_TC1299_37(t *testing.T) {
	fixture, err := os.ReadFile("testdata/roster/cluster-nodes")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ParseRosterFile(fixture)
	if err != nil {
		t.Fatalf("parse the shared fixture: %v", err)
	}
	file, err := RenderRosterFile(entries)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !bytes.Equal(file, fixture) {
		t.Fatalf("render:\n%s\nwant the shared fixture:\n%s", file, fixture)
	}
	if RosterFingerprint(fixture) != sharedFixtureSHA256 {
		t.Errorf("fingerprint of the shared fixture = %s, want the guard's %s", RosterFingerprint(fixture), sharedFixtureSHA256)
	}

	// Entries rendered from another order, then parsed back.
	byHand := []RosterEntry{
		{NodeID: "fw", Role: RoleFirewall, Addrs: mustAddrs(t, "fd7a:115c:a1e0::1", "203.0.113.7", "10.50.0.1", "100.64.0.1")},
		{NodeID: "s1", Role: RoleStorage, Addrs: mustAddrs(t, "10.50.0.30", "100.64.0.30", "fd7a:115c:a1e0::30")},
		{NodeID: "cp", Role: RoleControlPlane, Addrs: mustAddrs(t, "100.64.0.2", "10.50.0.2", "fd7a:115c:a1e0::2")},
		{NodeID: "c2", Role: RoleCompute, Addrs: mustAddrs(t, "10.50.0.20", "100.64.0.20", "fd7a:115c:a1e0::20")},
		{NodeID: "c1", Role: RoleCompute, Addrs: mustAddrs(t, "fd7a:115c:a1e0::10", "10.50.0.10", "100.64.0.10", "10.50.0.10")},
	}
	file, err = RenderRosterFile(byHand)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(file, fixture) {
		t.Errorf("render from another order:\n%s", file)
	}
	lines := strings.Split(strings.TrimSuffix(string(file), "\n"), "\n")
	if lines[0] != "rasputin-cluster-nodes 1" || !strings.HasSuffix(string(file), "\n") {
		t.Errorf("header = %q, or the last line has no LF", lines[0])
	}
	for i := 2; i < len(lines); i++ {
		if lines[i-1] >= lines[i] {
			t.Errorf("lines %d and %d are not in byte order: %q, %q", i, i+1, lines[i-1], lines[i])
		}
	}
	got, err := ParseRosterFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, entries) {
		t.Errorf("round trip:\n got %v\nwant %v", got, entries)
	}

	// The fingerprint: SHA-256 of the bytes, lowercase hex, stable, and
	// different on any byte change.
	sum := sha256.Sum256(file)
	fp := RosterFingerprint(file)
	if fp != hex.EncodeToString(sum[:]) || fp != strings.ToLower(fp) || len(fp) != 64 {
		t.Errorf("fingerprint = %q", fp)
	}
	if RosterFingerprint(file) != fp {
		t.Error("fingerprint not stable across calls")
	}
	flipped := append([]byte(nil), file...)
	flipped[len(flipped)-2] ^= 1
	if RosterFingerprint(flipped) == fp {
		t.Error("a changed byte kept the fingerprint")
	}

	// The guard is stricter than the contract text: it refuses an IPv4
	// octet with a leading zero and an IPv6 address with no colon. Render
	// never emits either, whatever form the address came from.
	odd := []RosterEntry{{NodeID: "cp", Role: RoleControlPlane, Addrs: []netip.Addr{
		netip.AddrFrom4([4]byte{10, 0, 1, 2}),
		netip.MustParseAddr("2001:db8:0:0:0:0:0:1"),
		netip.MustParseAddr("2001:0db8::0001"),
	}}}
	b, err := RenderRosterFile(odd)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")[1:] {
		a := strings.Fields(l)[2]
		if strings.Contains(a, ".") {
			for _, o := range strings.Split(a, ".") {
				if len(o) > 1 && o[0] == '0' {
					t.Errorf("leading zero in %s", a)
				}
			}
		} else if !strings.Contains(a, ":") {
			t.Errorf("IPv6 %s has no colon", a)
		}
	}

	if RosterFilePath != "/var/lib/rasputin/agent-state/cluster-nodes" {
		t.Errorf("RosterFilePath = %q", RosterFilePath)
	}
}

// TC-1299-37 (the TC-1299-04 vectors): each malformed roster is refused as a
// whole, and the error never carries the refused line's text.
func TestParseRosterFile_RefusesTC1299_04Vectors_TC1299_37(t *testing.T) {
	const head = "rasputin-cluster-nodes 1\n"
	const cp = "cp-1 controlplane 192.168.1.2\n"
	cases := map[string]string{
		"wrong header":          "rasputin-cluster-nodes 2\n" + cp,
		"missing header":        cp,
		"no controlplane line":  head + "c1 compute 192.168.1.20\n",
		"injected rule":         head + cp + "c1 compute 1.2.3.4 -j ACCEPT\n",
		"cidr":                  head + cp + "c1 compute 192.168.1.0/24\n",
		"octet 300":             head + cp + "c1 compute 192.168.1.300\n",
		"uppercase ipv6":        head + cp + "c1 compute FD7A::1\n",
		"mapped ipv6":           head + cp + "c1 compute ::ffff:10.0.0.9\n",
		"mapped ipv6 hex":       head + cp + "c1 compute ::ffff:a00:9\n",
		"zone":                  head + cp + "c1 compute fe80::1%eth0\n",
		"ipv6 link-local":       head + cp + "c1 compute fe80::1\n",
		"extra field":           head + cp + "c1 compute 192.168.1.20 extra\n",
		"unknown role":          head + cp + "c1 router 192.168.1.20\n",
		"underscore id":         head + cp + "c_1 compute 192.168.1.20\n",
		"uppercase id":          head + cp + "C1 compute 192.168.1.20\n",
		"crlf":                  strings.ReplaceAll(head+cp, "\n", "\r\n"),
		"empty file":            "",
		"blank line":            head + cp + "\n" + "c1 compute 192.168.1.20\n",
		"leading zero":          head + cp + "c1 compute 192.168.01.20\n",
		"loopback":              head + cp + "c1 compute 127.0.0.1\n",
		"two roles for one id":  head + cp + "cp-1 compute 192.168.1.9\n",
		"non-canonical ipv6":    head + cp + "c1 compute fd7a:0::1\n",
		"multicast":             head + cp + "c1 compute 224.0.0.1\n",
		"unspecified":           head + cp + "c1 compute 0.0.0.0\n",
		"double space":          head + cp + "c1  compute 192.168.1.20\n",
		"header only":           head,
		"marker in a bad field": head + cp + "MARKER-1299 compute 192.168.1.20\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ParseRosterFile([]byte(in))
			if err == nil {
				t.Fatalf("accepted: %v", got)
			}
			if strings.Contains(err.Error(), "MARKER-1299") || strings.Contains(err.Error(), "ACCEPT") {
				t.Errorf("error carries the line's text: %v", err)
			}
		})
	}
	// IPv4 link-local is kept.
	if _, err := ParseRosterFile([]byte(head + cp + "c1 compute 169.254.3.4\n")); err != nil {
		t.Errorf("ipv4 link-local refused: %v", err)
	}
}

// RenderRosterFile refuses what ParseRosterFile would, so the api can never
// send a roster the agent refuses.
func TestRenderRosterFile_Refuses(t *testing.T) {
	cp := RosterEntry{NodeID: "cp-1", Role: RoleControlPlane, Addrs: mustAddrs(t, "192.168.1.2")}
	for name, es := range map[string][]RosterEntry{
		"bad id":    {cp, {NodeID: "C_1", Role: RoleCompute, Addrs: mustAddrs(t, "192.168.1.3")}},
		"bad role":  {cp, {NodeID: "c1", Role: "router", Addrs: mustAddrs(t, "192.168.1.3")}},
		"bad addr":  {cp, {NodeID: "c1", Role: RoleCompute, Addrs: mustAddrs(t, "127.0.0.1")}},
		"no cp":     {{NodeID: "c1", Role: RoleCompute, Addrs: mustAddrs(t, "192.168.1.3")}},
		"cp no ips": {{NodeID: "cp-1", Role: RoleControlPlane}},
	} {
		if _, err := RenderRosterFile(es); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

func TestSSHGuardReport(t *testing.T) {
	for _, c := range []struct{ state, reason, want string }{
		{"applied", "", "applied"}, {"applied", "-", "applied"}, {"failed", "write", "failed/write"},
	} {
		got := SSHGuardReport(c.state, c.reason)
		if got != c.want {
			t.Errorf("SSHGuardReport(%q, %q) = %q", c.state, c.reason, got)
		}
		if s, r := ParseSSHGuardReport(got); s != c.state || (r != c.reason && c.reason != "-") {
			t.Errorf("ParseSSHGuardReport(%q) = %q, %q", got, s, r)
		}
	}
	if RosterInstallSubject("c1") != "rasputin.node.c1.cmd.roster.install" {
		t.Error(RosterInstallSubject("c1"))
	}
	if v, ok := VerbMinAgentVersion(RosterInstallVerb); !ok || v == "" {
		t.Error("roster.install has no floor")
	}
	for _, k := range []string{MetadataClusterRoster, MetadataSSHGuard, MetadataHostAddrs} {
		if v, ok := MetadataMinAgentVersion(k); !ok || v == "" {
			t.Errorf("%s has no floor", k)
		}
	}
}
