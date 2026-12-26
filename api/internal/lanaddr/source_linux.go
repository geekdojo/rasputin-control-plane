//go:build linux

package lanaddr

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"math"
	"net"
	"strings"
	"syscall"

	"github.com/geekdojo/rasputin-control-plane/netlinkwatch"
)

// Netlink constants the syscall package does not export.
const (
	// rtmgrpIPv4IfAddr is the legacy multicast group bit for IPv4 address
	// changes: 1 << (RTNLGRP_IPV4_IFADDR-1), RTNLGRP_IPV4_IFADDR = 5. It is the
	// only group this source joins.
	rtmgrpIPv4IfAddr = netlinkwatch.GroupIPv4IfAddr
	// ifaFlags is IFA_FLAGS, the 32-bit flags attribute. The kernel sends it
	// alongside the 8-bit ifa_flags header field when flags do not fit in 8 bits.
	ifaFlags = 8
)

// SystemSource returns the kernel's view of the node's addresses, over a
// NETLINK_ROUTE socket. Both halves are unprivileged: any process may dump
// addresses and join the IPv4 address multicast group.
func SystemSource() Source { return netlinkSource{} }

type netlinkSource struct{}

// Subscribe joins RTMGRP_IPV4_IFADDR and signals on every RTM_NEWADDR or
// RTM_DELADDR, through the shared subscription in netlinkwatch: a non-blocking
// socket on the runtime poller, closed when ctx ends, so there is no read
// timeout and no polling loop. A receive error that ends the subscription is
// logged here.
func (netlinkSource) Subscribe(ctx context.Context) (<-chan struct{}, error) {
	ch, err := netlinkwatch.Subscribe(ctx, netlinkwatch.Config{
		Groups: rtmgrpIPv4IfAddr,
		OnStop: func(err error) { log.Printf("lanaddr: netlink receive: %v", err) },
	})
	if err != nil {
		return nil, fmt.Errorf("lanaddr: %w", err)
	}
	return ch, nil
}

// datagramAction is what the subscription loop does with one receive.
type datagramAction = netlinkwatch.Action

const (
	datagramIgnore = netlinkwatch.Ignore // nothing address-related: keep reading
	datagramNotify = netlinkwatch.Notify // the address set may have changed: signal once
	datagramStop   = netlinkwatch.Stop   // the socket is unusable: end the subscription
)

// classifyDatagram is the receive loop's policy for this source's one group,
// netlinkwatch.Classify under rtmgrpIPv4IfAddr: ENOBUFS and an unparseable
// datagram notify, any other receive error stops, RTM_NEWADDR or RTM_DELADDR
// notifies, anything else is ignored.
func classifyDatagram(datagram []byte, rerr error) datagramAction {
	return netlinkwatch.Classify(datagram, rerr, rtmgrpIPv4IfAddr)
}

// List dumps every IPv4 address (RTM_GETADDR) and joins each to its interface.
func (netlinkSource) List() ([]Addr, error) {
	tab, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("lanaddr: dump addresses: %w", err)
	}
	msgs, err := syscall.ParseNetlinkMessage(tab)
	if err != nil {
		return nil, fmt.Errorf("lanaddr: parse address dump: %w", err)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("lanaddr: interfaces: %w", err)
	}
	byIndex := make(map[int]net.Interface, len(ifaces))
	for _, ifc := range ifaces {
		byIndex[ifc.Index] = ifc
	}
	return parseAddrDump(msgs, byIndex), nil
}

// parseAddrDump turns RTM_NEWADDR messages into Addrs. Split from List so the
// parsing is testable against hand-built messages.
func parseAddrDump(msgs []syscall.NetlinkMessage, byIndex map[int]net.Interface) []Addr {
	var out []Addr
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type == syscall.NLMSG_DONE {
			break
		}
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		// struct ifaddrmsg: family, prefixlen, flags, scope (one byte each), then
		// the interface index as a host-endian u32.
		if m.Data[0] != syscall.AF_INET {
			continue
		}
		flags := uint32(m.Data[2])
		rawIndex := binary.NativeEndian.Uint32(m.Data[4:8])
		if rawIndex > math.MaxInt32 {
			continue
		}
		index := int(rawIndex)

		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		var local, address net.IP
		var label string
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFA_LOCAL:
				local = ipv4(a.Value)
			case syscall.IFA_ADDRESS:
				address = ipv4(a.Value)
			case syscall.IFA_LABEL:
				label = strings.TrimRight(string(a.Value), "\x00")
			case ifaFlags:
				if len(a.Value) >= 4 {
					flags = binary.NativeEndian.Uint32(a.Value[:4])
				}
			}
		}
		// For IPv4, IFA_LOCAL is the interface's own address; IFA_ADDRESS is the
		// peer on a point-to-point link and equals IFA_LOCAL everywhere else.
		ip := local
		if ip == nil {
			ip = address
		}
		if ip == nil {
			continue
		}
		a := Addr{IP: ip, Index: index, Bits: int(m.Data[1]), Dynamic: flags&syscall.IFA_F_PERMANENT == 0}
		if ifc, ok := byIndex[index]; ok {
			a.Link = ifc.Name
			a.Loopback = ifc.Flags&net.FlagLoopback != 0
		} else {
			// The interface went away between the two dumps; the label is the
			// best name left, and the next event re-lists anyway.
			a.Link = label
		}
		out = append(out, a)
	}
	return out
}

func ipv4(b []byte) net.IP {
	if len(b) != net.IPv4len {
		return nil
	}
	return net.IPv4(b[0], b[1], b[2], b[3]).To4()
}
