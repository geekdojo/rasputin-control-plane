//go:build linux

package proxy

// The runner's port-443 condition for geekdojo/geekdojo-brain#1020
// (F-1020-39). Some CI runners keep a listener of their own on 127.0.0.2:443
// (/opt/hca/outbound-proxy). While any socket listens on a specific address
// at port 443, a wildcard bind of :443 fails with EADDRINUSE, so the #831 race
// test's api stand-in and its ":443 free to bind" cleanup failed on about one
// runner in 25. holdForeign443 puts that condition on every run.

import (
	"errors"
	"net"
	"syscall"
	"testing"
)

// foreign443 stands in for the runner's own listener on 127.0.0.2:443. No
// other test uses the address.
const foreign443 = "127.83.1.1:443"

// holdForeign443 listens on foreign443 until the test ends, then checks the
// hazard is live: a wildcard bind of :443 must fail with EADDRINUSE beside it.
// A hold that cannot bind, or a wildcard bind that succeeds, fails the test.
func holdForeign443(t *testing.T) {
	t.Helper()
	hold, err := net.Listen("tcp", foreign443)
	if err != nil {
		t.Fatalf("hold %s (the stand-in for the runner's own port-443 listener): %v", foreign443, err)
	}
	t.Cleanup(func() { _ = hold.Close() })
	ln, err := net.Listen("tcp", apiAddr)
	if err == nil {
		_ = ln.Close()
		t.Fatalf("hazard not reproduced: %s bound while %s was held, want EADDRINUSE", apiAddr, foreign443)
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("hazard not reproduced: bind %s while %s was held: %v, want EADDRINUSE", apiAddr, foreign443, err)
	}
}
