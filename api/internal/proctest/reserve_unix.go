//go:build unix

package proctest

import (
	"fmt"
	"sync"
	"syscall"
)

// reserveUDP binds a UDP socket on 127.0.0.1:port, without SO_REUSEADDR or
// SO_REUSEPORT, and returns a release that closes it. The socket is a raw fd,
// with no os.File and so no finalizer around it: nothing closes it but
// release or the end of this process. It is close-on-exec, set under
// ForkLock as the net package does, so no child inherits the hold.
// A port another reserver holds fails with an error that is errors.Is
// syscall.EADDRINUSE.
func reserveUDP(port int) (release func(), err error) {
	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("udp socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("udp bind: %w", err)
	}
	// Once: a second close could close an fd number reused since.
	var once sync.Once
	return func() { once.Do(func() { _ = syscall.Close(fd) }) }, nil
}
