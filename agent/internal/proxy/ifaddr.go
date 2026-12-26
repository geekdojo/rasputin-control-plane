package proxy

import "net"

// InterfaceIPv4 returns a resolver for the first IPv4 address on the named
// interface, read from the kernel each time it is called. It returns "" when
// the interface does not exist or carries no IPv4 address.
//
// The agent uses it for the tailnet address on tailscaled's interface, so the
// value comes from the same kernel fact that triggers the address check
// (NetlinkAddressWatcher), with no command run.
func InterfaceIPv4(name string) func() string {
	return func() string {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			return ""
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return ""
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if v4 := ipn.IP.To4(); v4 != nil {
					return v4.String()
				}
			}
		}
		return ""
	}
}
