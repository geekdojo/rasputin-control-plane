//go:build !linux && !darwin

package proctest

import "errors"

// ephemeralRange is read only on Linux and darwin; elsewhere FreePort fails
// closed.
func ephemeralRange() (lo, hi int, err error) {
	return 0, 0, errors.New("the kernel's ephemeral port range is not known on this system")
}
