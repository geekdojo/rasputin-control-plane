package proctest

import (
	"fmt"
	"os"
)

// ephemeralRange is the kernel's range for bind(:0) and connect, inclusive,
// from /proc/sys/net/ipv4/ip_local_port_range. It covers TCP and UDP.
func ephemeralRange() (lo, hi int, err error) {
	const path = "/proc/sys/net/ipv4/ip_local_port_range"
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	if _, err := fmt.Sscan(string(b), &lo, &hi); err != nil {
		return 0, 0, fmt.Errorf("parse %s %q: %w", path, b, err)
	}
	return lo, hi, nil
}
