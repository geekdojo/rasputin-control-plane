// Package netlinkwatch subscribes to the kernel's rtnetlink multicast groups
// and signals when the node's addresses or routes may have changed.
//
// It is the one subscription shared by the control plane's LAN-address
// follower (api/internal/lanaddr) and the compute node's app proxy
// (agent/internal/proxy). A signal carries no detail: the receiver re-reads
// whatever it depends on, so a dropped or coalesced event loses nothing.
//
// Only Linux delivers these events. Everywhere else Subscribe returns an error
// wrapping errors.ErrUnsupported.
package netlinkwatch

// The legacy rtnetlink multicast group bits, 1 << (RTNLGRP_x - 1). The syscall
// package does not export them.
const (
	// GroupIPv4IfAddr is RTMGRP_IPV4_IFADDR (RTNLGRP_IPV4_IFADDR = 5): an IPv4
	// address was added or removed.
	GroupIPv4IfAddr uint32 = 0x10
	// GroupIPv4Route is RTMGRP_IPV4_ROUTE (RTNLGRP_IPV4_ROUTE = 7): an IPv4
	// route was added or removed.
	GroupIPv4Route uint32 = 0x40
)

// Config is what Subscribe joins and whom it tells when it ends.
type Config struct {
	// Groups is the bitwise OR of the Group* constants to join. Only the
	// message types of the joined groups signal.
	Groups uint32
	// OnStop is called once, with the receive error, when that error ends the
	// subscription. It is never called when ctx ends. nil means no callback.
	OnStop func(error)
}

// Action is what the receive loop does with one receive.
type Action int

const (
	// Ignore: nothing the joined groups describe; keep reading.
	Ignore Action = iota
	// Notify: what the joined groups describe may have changed; signal once.
	Notify
	// Stop: the socket is unusable; end the subscription.
	Stop
)
