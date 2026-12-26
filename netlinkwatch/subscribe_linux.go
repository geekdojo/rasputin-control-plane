//go:build linux

package netlinkwatch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Subscribe joins cfg.Groups on a NETLINK_ROUTE socket and signals on the
// returned channel whenever a message of a joined group arrives. The channel
// has a buffer of one and a signal is dropped while one is pending, so a burst
// of events is one signal; the receiver re-reads everything it depends on.
//
// The socket is non-blocking and handed to the runtime poller via os.NewFile,
// so closing it when ctx ends unblocks the reader: no read timeout and no
// polling loop. The channel closes when ctx ends or when a receive error ends
// the subscription (cfg.OnStop is told about the latter). Joining these groups
// needs no privilege.
func Subscribe(ctx context.Context, cfg Config) (<-chan struct{}, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: cfg.Groups}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	f := os.NewFile(uintptr(fd), "netlink-route")
	rc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("netlink conn: %w", err)
	}

	ch := make(chan struct{}, 1)
	notify := func() {
		select {
		case ch <- struct{}{}:
		default: // one is already pending; the receiver re-reads everything
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })

	buf := make([]byte, 1<<16)
	recv := func() ([]byte, error, bool) {
		var n int
		var rerr error
		err := rc.Read(func(s uintptr) bool {
			n, _, rerr = syscall.Recvfrom(int(s), buf, 0)
			return !errors.Is(rerr, syscall.EAGAIN)
		})
		if err != nil {
			return nil, nil, true // the file was closed: ctx ended
		}
		if rerr == nil && n > 0 {
			return buf[:n], nil, false
		}
		return nil, rerr, false
	}

	go func() {
		defer close(ch)
		defer stop()
		defer f.Close()
		loop(recv, cfg.Groups, notify, cfg.OnStop)
	}()
	return ch, nil
}

// loop reads until recv reports the socket closed or Classify says stop. It
// only reads and acts; the policy is Classify's. onStop, when not nil, is
// called once with the receive error that ended the loop, and never on close.
func loop(recv func() (datagram []byte, rerr error, closed bool), groups uint32, notify func(), onStop func(error)) {
	for {
		datagram, rerr, closed := recv()
		if closed {
			return
		}
		switch Classify(datagram, rerr, groups) {
		case Notify:
			notify()
		case Stop:
			if onStop != nil {
				onStop(rerr)
			}
			return
		}
	}
}

// Classify decides what one recvfrom result means. It is the whole policy of
// the receive loop, split out so it is testable with hand-built netlink bytes.
//
//   - ENOBUFS: the socket buffer overflowed and events were dropped. That is
//     exactly why receivers re-read instead of applying deltas, so one
//     notification recovers the true state.
//   - Any other receive error: stop. Nothing is retried on a timer; the
//     caller's OnStop says that changes are no longer followed.
//   - A datagram that does not parse: notify. The socket is only subscribed to
//     the joined groups, so whatever it was, a re-read is the safe answer.
//   - A message of a joined group anywhere in the datagram: notify, once,
//     however many messages it carries. RTM_NEWADDR and RTM_DELADDR belong to
//     GroupIPv4IfAddr; RTM_NEWROUTE and RTM_DELROUTE to GroupIPv4Route.
//   - Anything else: ignore.
func Classify(datagram []byte, rerr error, groups uint32) Action {
	if errors.Is(rerr, syscall.ENOBUFS) {
		return Notify
	}
	if rerr != nil {
		return Stop
	}
	msgs, err := syscall.ParseNetlinkMessage(datagram)
	if err != nil {
		return Notify
	}
	for _, m := range msgs {
		if signals(m.Header.Type, groups) {
			return Notify
		}
	}
	return Ignore
}

// signals reports whether a message of type typ belongs to one of groups.
func signals(typ uint16, groups uint32) bool {
	switch typ {
	case syscall.RTM_NEWADDR, syscall.RTM_DELADDR:
		return groups&GroupIPv4IfAddr != 0
	case syscall.RTM_NEWROUTE, syscall.RTM_DELROUTE:
		return groups&GroupIPv4Route != 0
	}
	return false
}
