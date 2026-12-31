package runnernet

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

// TC-1218-02: every refusal returns a *Refusal with its Reason and a message
// that is a sentence naming the entry.
func TestTC1218_02_ParsePolicyRefusals(t *testing.T) {
	lan := netip.MustParsePrefix(testLAN)
	home := func(e ...string) *Spec { return &Spec{Home: true, HomeEntries: e, EgressMode: ModeGitHub} }
	mesh := func(e ...string) *Spec { return &Spec{Mesh: true, MeshEntries: e, EgressMode: ModeGitHub} }
	egress := func(e ...string) *Spec { return &Spec{EgressEntries: e, EgressMode: ModeGitHub} }
	cases := []struct {
		name   string
		spec   *Spec
		lan    netip.Prefix
		reason Reason
		msg    string
	}{
		{"nil spec", nil, lan, ReasonNoPolicy, "No network policy was given for the worker."},
		{"empty mode", &Spec{}, lan, ReasonInvalidPolicy, "The egress mode is empty. It must be github, registries or open."},
		{"unknown mode", &Spec{EgressMode: "all"}, lan, ReasonInvalidPolicy, `The egress mode "all" is not github, registries or open.`},
		{"home outside LAN", home("10.0.0.0/8"), lan, ReasonInvalidPolicy, `Home network entry "10.0.0.0/8" is outside the LAN range 192.168.1.0/24.`},
		{"mesh outside range", mesh("100.128.0.1"), lan, ReasonInvalidPolicy, `Mesh entry "100.128.0.1" is outside the mesh range 100.64.0.0/10.`},
		{"home IPv6", home("fd00::1"), lan, ReasonInvalidPolicy, `Home network entry "fd00::1" is an IPv6 address, and IPv6 is denied.`},
		{"home malformed CIDR", home("192.168.1.0/33"), lan, ReasonInvalidPolicy, `Home network entry "192.168.1.0/33" is not an IPv4 address or CIDR.`},
		{"home host bits", home("192.168.1.5/24"), lan, ReasonInvalidPolicy, `Home network entry "192.168.1.5/24" has host bits set. Write it as 192.168.1.0/24.`},
		{"port 0", home("192.168.1.5:0"), lan, ReasonInvalidPolicy, `Home network entry "192.168.1.5:0" has the port "0", and a port must be 1 to 65535.`},
		{"port 65536", home("192.168.1.5:65536"), lan, ReasonInvalidPolicy, `Home network entry "192.168.1.5:65536" has the port "65536", and a port must be 1 to 65535.`},
		{"port ab", mesh("100.64.0.9:ab"), lan, ReasonInvalidPolicy, `Mesh entry "100.64.0.9:ab" has the port "ab", and a port must be 1 to 65535.`},
		{"bare star", egress("*"), lan, ReasonInvalidPolicy, `Internet entry "*" is the open mode, not an entry. Choose the open mode instead.`},
		{"inner star", egress("a*.b"), lan, ReasonInvalidPolicy, `Internet entry "a*.b" has a '*' that is not the whole first label. Only *.name is allowed.`},
		{"egress port", egress("example.com:8443"), lan, ReasonInvalidPolicy, `Internet entry "example.com:8443" has a port. Internet entries take no port: they use 80 and 443 only.`},
		{"egress IPv6", egress("2001:db8::1"), lan, ReasonInvalidPolicy, `Internet entry "2001:db8::1" is an IPv6 address, and IPv6 is denied.`},
		{"egress bad CIDR", egress("203.0.113.0/40"), lan, ReasonInvalidPolicy, `Internet entry "203.0.113.0/40" is not a valid IPv4 address or CIDR.`},
		{"egress bad label", egress("-x.example.com"), lan, ReasonInvalidPolicy, `Internet entry "-x.example.com" has the label "-x", which is not a host-name label.`},
		{"egress numeric tld", egress("1.2.3.4x.5"), lan, ReasonInvalidPolicy, `Internet entry "1.2.3.4x.5" looks like a malformed IP address.`},
		{"egress empty", egress(" "), lan, ReasonInvalidPolicy, `Internet entry 1 is empty.`},
		{"home no LAN", home(), netip.Prefix{}, ReasonNoLAN, "Home network is on, but the node has no IPv4 LAN prefix."},
		{"home IPv6 LAN", home(), netip.MustParsePrefix("fd00::/64"), ReasonNoLAN, "Home network is on, but the node has no IPv4 LAN prefix."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParsePolicy(c.spec, c.lan)
			var r *Refusal
			if !errors.As(err, &r) {
				t.Fatalf("err = %v, want *Refusal", err)
			}
			if r.Reason != c.reason {
				t.Errorf("Reason = %s, want %s", r.Reason, c.reason)
			}
			if r.Error() != c.msg {
				t.Errorf("message = %q\nwant      %q", r.Error(), c.msg)
			}
			if m := r.Error(); m[0] < 'A' || m[0] > 'Z' || m[len(m)-1] != '.' {
				t.Errorf("message %q is not a sentence", m)
			}
		})
	}
}

// TC-1218-03: defaults are the whole range on any port, open mode takes '*',
// and the LAN prefix is frozen into the Policy.
func TestTC1218_03_PolicyDefaults(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.1.77/24") // masked when frozen
	p, err := ParsePolicy(&Spec{Home: true, Mesh: true, EgressMode: ModeOpen, EgressEntries: []string{"*"}}, lan)
	if err != nil {
		t.Fatal(err)
	}
	if want := []SwitchEntry{{Prefix: netip.MustParsePrefix("192.168.1.0/24")}}; !reflect.DeepEqual(p.HomeEntries, want) {
		t.Errorf("Home = %v, want %v", p.HomeEntries, want)
	}
	if want := []SwitchEntry{{Prefix: netip.MustParsePrefix("100.64.0.0/10")}}; !reflect.DeepEqual(p.MeshEntries, want) {
		t.Errorf("Mesh = %v, want %v", p.MeshEntries, want)
	}
	if p.LAN != netip.MustParsePrefix("192.168.1.0/24") {
		t.Errorf("LAN = %v", p.LAN)
	}
	if p.Mode != ModeOpen || len(p.egress) != 1 || p.egress[0].kind != egressAny {
		t.Errorf("open mode: %+v", p.egress)
	}
	// Narrowed entries keep their port and are de-duplicated.
	p, err = ParsePolicy(&Spec{Home: true, HomeEntries: []string{"192.168.1.5:22", "192.168.1.5:22", "192.168.1.0/25"}, EgressMode: ModeGitHub}, lan)
	if err != nil {
		t.Fatal(err)
	}
	want := []SwitchEntry{{Prefix: netip.MustParsePrefix("192.168.1.5/32"), Port: 22}, {Prefix: netip.MustParsePrefix("192.168.1.0/25")}}
	if !reflect.DeepEqual(p.HomeEntries, want) {
		t.Errorf("Home = %v, want %v", p.HomeEntries, want)
	}
	// Every preset entry parses (the presets are constants).
	for _, m := range []string{ModeGitHub, ModeRegistries} {
		p, err := ParsePolicy(&Spec{EgressMode: m}, netip.Prefix{})
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		list, _ := preset(m)
		if len(p.egress) != len(list) {
			t.Errorf("%s: %d entries, want %d", m, len(p.egress), len(list))
		}
	}
	// An entry of a switch that is off is not used.
	p, err = ParsePolicy(&Spec{HomeEntries: []string{"10.0.0.0/8"}, EgressMode: ModeGitHub}, lan)
	if err != nil || p.HomeEntries != nil {
		t.Errorf("off switch: %v %v", p.HomeEntries, err)
	}
}
