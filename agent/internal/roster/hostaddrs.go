package roster

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Iface is one network interface and its addresses.
type Iface struct {
	Name     string
	Loopback bool
	Addrs    []netip.Addr
}

// Interfaces lists the node's interfaces. SystemInterfaces is the production
// one.
type Interfaces func() ([]Iface, error)

// AddrSignal subscribes to "an address may have changed" signals; the channel
// closes when the subscription ends. netlinkwatch.Subscribe, bound to its
// address groups, is the production one.
type AddrSignal func(ctx context.Context) (<-chan struct{}, error)

// GroupIPv6IfAddr is RTMGRP_IPV6_IFADDR (RTNLGRP_IPV6_IFADDR = 9), the IPv6
// address group netlinkwatch does not name. Joined beside
// netlinkwatch.GroupIPv4IfAddr, whose RTM_NEWADDR and RTM_DELADDR types the
// IPv6 messages share, so they signal too.
const GroupIPv6IfAddr uint32 = 0x100

// dockerBridge is Docker's user-network bridge name, br-<12 hex>. OpenWrt's
// br-lan does not match it.
var dockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// skipIface reports whether the addresses of interface name are left out of
// hostAddrs: the tailnet, Docker's and the runner pool's interfaces, whose
// addresses are not where this node's own SSH answers from outside.
func skipIface(name string) bool {
	return name == "tailscale0" || name == "docker0" ||
		strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "rrp") ||
		dockerBridge.MatchString(name)
}

// CollectHostAddrs is every roster-valid address (proto.ValidRosterAddr) on
// every interface but loopback and those skipIface names, sorted and
// deduplicated, as canonical strings.
func CollectHostAddrs(ifaces []Iface) []string {
	var out []string
	for _, i := range ifaces {
		if i.Loopback || skipIface(i.Name) {
			continue
		}
		for _, a := range i.Addrs {
			a = a.Unmap()
			if proto.ValidRosterAddr(a) == nil {
				out = append(out, a.String())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// HostAddrs reports this node's host addresses on every registration, and
// re-registers when an address signal finds the set changed.
type HostAddrs struct {
	list  Interfaces
	rereg func()
	log   *slog.Logger

	mu   sync.Mutex
	last []string
}

// NewHostAddrs builds the collector. Every argument is required.
func NewHostAddrs(list Interfaces, rereg func(), log *slog.Logger) *HostAddrs {
	return &HostAddrs{list: list, rereg: rereg, log: log}
}

// Report is the proto.MetadataHostAddrs value for a registration, recorded as
// the set last registered. nil when the interfaces cannot be read.
func (c *HostAddrs) Report() []string {
	addrs, ok := c.collect()
	if !ok {
		return nil
	}
	c.mu.Lock()
	c.last = addrs
	c.mu.Unlock()
	return addrs
}

func (c *HostAddrs) collect() ([]string, bool) {
	ifaces, err := c.list()
	if err != nil {
		c.log.Warn("roster: the node's interface addresses could not be read; hostAddrs is not reported", "err", err.Error())
		return nil, false
	}
	return CollectHostAddrs(ifaces), true
}

// OnSignal re-registers when the set differs from the one last registered.
func (c *HostAddrs) OnSignal() {
	addrs, ok := c.collect()
	if !ok {
		return
	}
	c.mu.Lock()
	same := slices.Equal(addrs, c.last)
	c.mu.Unlock()
	if !same {
		c.rereg()
	}
}

// Run follows signal until ctx ends or the subscription closes. Off Linux,
// where no signal exists, it logs once and returns: the set still rides on
// every registration.
//
// Once subscribed it re-reads the set once before waiting on a signal: the
// first registration can report before the subscription opens, and an address
// that arrives in that gap sends no signal (F-1299-52). A subscription that
// ends is not re-established, as with every netlinkwatch caller: its OnStop
// logs that changes are no longer followed.
func (c *HostAddrs) Run(ctx context.Context, signal AddrSignal) {
	ch, err := signal(ctx)
	if err != nil {
		c.log.Info("roster: address changes are not followed; hostAddrs is sent on each registration only", "err", err.Error())
		return
	}
	c.OnSignal()
	for range ch {
		c.OnSignal()
	}
}

// SystemInterfaces reads the node's interfaces through package net.
func SystemInterfaces() ([]Iface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Iface, 0, len(ifs))
	for _, i := range ifs {
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		f := Iface{Name: i.Name, Loopback: i.Flags&net.FlagLoopback != 0}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				f.Addrs = append(f.Addrs, ip.Unmap())
			}
		}
		out = append(out, f)
	}
	return out, nil
}
