package roster

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func fakeIfaces() []Iface {
	return []Iface{
		{Name: "lo", Loopback: true, Addrs: addrs("127.0.0.1", "::1")},
		{Name: "eth0", Addrs: addrs("192.168.1.20", "169.254.3.4", "fe80::1", "2001:db8::20")},
		{Name: "wan", Addrs: addrs("203.0.113.7")},
		{Name: "br-lan", Addrs: addrs("192.168.2.1")},
		{Name: "tailscale0", Addrs: addrs("100.64.0.5", "fd7a:115c:a1e0::5")},
		{Name: "docker0", Addrs: addrs("172.17.0.1")},
		{Name: "veth1", Addrs: addrs("172.17.0.9")},
		{Name: "rrp0", Addrs: addrs("10.99.0.1")},
		{Name: "br-0123456789ab", Addrs: addrs("172.18.0.1")},
		{Name: "eth1", Addrs: addrs("224.0.0.1", "::ffff:10.0.0.9")},
	}
}

// TC-1299-41: the collector reports eth0's two IPv4 addresses, wan, br-lan
// and the global IPv6, and skips loopback, IPv6 link-local, multicast,
// tailscale0, docker0, veth*, rrp* and br-<12 hex>. A signal with an
// unchanged set re-registers zero times, a changed set exactly once.
func TestHostAddrs_TC1299_41(t *testing.T) {
	got := CollectHostAddrs(fakeIfaces())
	want := []string{"10.0.0.9", "169.254.3.4", "192.168.1.20", "192.168.2.1", "2001:db8::20", "203.0.113.7"}
	// ::ffff:10.0.0.9 on eth1 is the IPv4 address 10.0.0.9 seen through the
	// mapped form, which Unmap turns back into it.
	if !slices.Equal(got, want) {
		t.Fatalf("collected %v, want %v", got, want)
	}

	ifaces := fakeIfaces()
	rereg := 0
	c := NewHostAddrs(func() ([]Iface, error) { return ifaces, nil }, func() { rereg++ }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if r := c.Report(); !slices.Equal(r, want) {
		t.Fatalf("report = %v", r)
	}
	c.OnSignal()
	if rereg != 0 {
		t.Errorf("unchanged set re-registered %d times", rereg)
	}
	ifaces = append(ifaces, Iface{Name: "eth2", Addrs: addrs("192.168.3.4")})
	c.OnSignal()
	if rereg != 1 {
		t.Errorf("changed set re-registered %d times, want 1", rereg)
	}

	// Run re-reads once on subscribing, then follows the signal until it
	// closes. rereg here does not register, so the set still differs from the
	// last registered on both reads.
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	close(ch)
	c.Run(context.Background(), func(context.Context) (<-chan struct{}, error) { return ch, nil })
	if rereg != 3 {
		t.Errorf("Run: rereg = %d, want 3 (one re-read on subscribing, one signal)", rereg)
	}
	// No signal off Linux: Run returns.
	c.Run(context.Background(), func(context.Context) (<-chan struct{}, error) { return nil, errors.ErrUnsupported })

	// An unreadable interface list reports nothing and re-registers nothing.
	bad := NewHostAddrs(func() ([]Iface, error) { return nil, errors.New("boom") }, func() { rereg++ }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if bad.Report() != nil {
		t.Error("reported on error")
	}
	bad.OnSignal()
	if rereg != 3 {
		t.Error("re-registered on error")
	}
}

// F-1299-52: the first registration reports before the address subscription
// opens. An address that lands in that gap sends no signal, so Run re-reads
// once on subscribing: a changed set re-registers exactly once with no signal,
// an unchanged one not at all.
func TestHostAddrs_GapBeforeSubscribe_F1299_52(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lease bool
		want  int
	}{
		{"address lands in the gap", true, 1},
		{"no change", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ifaces := []Iface{{Name: "eth0", Addrs: addrs("192.168.1.1")}}
			rereg := 0
			c := NewHostAddrs(func() ([]Iface, error) { return ifaces, nil }, func() { rereg++ }, slog.New(slog.NewTextHandler(io.Discard, nil)))
			c.Report() // the first registration, before the subscription
			signal := func(context.Context) (<-chan struct{}, error) {
				if tc.lease {
					// The WAN lease arrives before the subscription opens.
					ifaces = append(ifaces, Iface{Name: "wan", Addrs: addrs("203.0.113.7")})
				}
				ch := make(chan struct{})
				close(ch) // no signal ever arrives
				return ch, nil
			}
			c.Run(context.Background(), signal)
			if rereg != tc.want {
				t.Errorf("rereg = %d, want %d", rereg, tc.want)
			}
		})
	}
}

func TestSystemInterfaces(t *testing.T) {
	ifs, err := SystemInterfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(ifs) == 0 {
		t.Fatal("no interfaces")
	}
	for _, a := range CollectHostAddrs(ifs) {
		if netip.MustParseAddr(a).IsLoopback() {
			t.Errorf("loopback %s collected", a)
		}
	}
}
