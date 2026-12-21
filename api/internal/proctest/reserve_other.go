//go:build !unix

package proctest

import "errors"

// reserveUDP is unix-only: FreePort refuses rather than hand out a port it
// cannot hold.
func reserveUDP(int) (func(), error) {
	return nil, errors.New("udp reservation is not supported on this system")
}
