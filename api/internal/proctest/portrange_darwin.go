package proctest

import "golang.org/x/sys/unix"

// ephemeralRange is the kernel's range for bind(:0) and connect, inclusive,
// from the net.inet.ip.portrange sysctls.
func ephemeralRange() (lo, hi int, err error) {
	first, err := unix.SysctlUint32("net.inet.ip.portrange.first")
	if err != nil {
		return 0, 0, err
	}
	last, err := unix.SysctlUint32("net.inet.ip.portrange.last")
	if err != nil {
		return 0, 0, err
	}
	return int(first), int(last), nil
}
