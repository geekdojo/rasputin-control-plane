//go:build linux

package netlinkwatch

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"testing"
)

// Hand-built rtnetlink bytes, so the policy is tested without a socket. The
// builders follow api/internal/lanaddr/source_linux_parse_test.go; test
// helpers cannot be imported across modules.

type nlAttr struct {
	typ uint16
	val []byte
}

// nlAddrMsg encodes one netlink message carrying a struct ifaddrmsg and attrs.
func nlAddrMsg(msgType uint16, index uint32, attrs ...nlAttr) []byte {
	ne := binary.NativeEndian
	body := make([]byte, syscall.SizeofIfAddrmsg)
	body[0] = syscall.AF_INET
	body[1] = 24 // prefix length
	ne.PutUint32(body[4:8], index)
	for _, a := range attrs {
		l := syscall.SizeofRtAttr + len(a.val)
		b := make([]byte, (l+3)&^3)
		ne.PutUint16(b[0:2], uint16(l))
		ne.PutUint16(b[2:4], a.typ)
		copy(b[4:], a.val)
		body = append(body, b...)
	}
	msg := make([]byte, syscall.NLMSG_HDRLEN, syscall.NLMSG_HDRLEN+len(body))
	ne.PutUint32(msg[0:4], uint32(syscall.NLMSG_HDRLEN+len(body)))
	ne.PutUint16(msg[4:6], msgType)
	return append(msg, body...)
}

// nlBare encodes a netlink message with a 4-byte empty payload.
func nlBare(msgType uint16) []byte {
	msg := make([]byte, syscall.NLMSG_HDRLEN+4)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:6], msgType)
	return msg
}

func local(ip string) nlAttr { return nlAttr{syscall.IFA_LOCAL, net.ParseIP(ip).To4()} }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// TC-1293-13 (a): Classify gives lanaddr's actions for lanaddr's rows under
// GroupIPv4IfAddr alone, and route messages signal only when the route group
// is joined.
func TestClassify_TC1293_13(t *testing.T) {
	newAddr := nlAddrMsg(syscall.RTM_NEWADDR, 2, local("192.168.1.2"))
	delAddr := nlAddrMsg(syscall.RTM_DELADDR, 2, local("192.168.1.2"))
	newRoute := nlBare(syscall.RTM_NEWROUTE)
	delRoute := nlBare(syscall.RTM_DELROUTE)
	link := nlBare(syscall.RTM_NEWLINK)
	truncated := nlBare(syscall.RTM_NEWADDR)
	binary.NativeEndian.PutUint32(truncated[0:4], 200)

	const addr = GroupIPv4IfAddr
	const both = GroupIPv4IfAddr | GroupIPv4Route
	for _, tc := range []struct {
		name     string
		datagram []byte
		rerr     error
		groups   uint32
		want     Action
	}{
		// lanaddr's TestClassifyDatagram rows, under its one group.
		{"RTM_NEWADDR", newAddr, nil, addr, Notify},
		{"RTM_DELADDR", delAddr, nil, addr, Notify},
		{"several address messages in one datagram: one notify", cat(newAddr, delAddr, newAddr), nil, addr, Notify},
		{"address message after an unrelated one", cat(link, delAddr), nil, addr, Notify},
		{"unrelated message type", link, nil, addr, Ignore},
		{"empty datagram", nil, nil, addr, Ignore},
		{"unparseable datagram (header claims more than arrived)", truncated, nil, addr, Notify},
		{"runt shorter than a header", []byte{1, 2, 3}, nil, addr, Ignore},
		{"ENOBUFS: events dropped, re-read", nil, syscall.ENOBUFS, addr, Notify},
		{"wrapped ENOBUFS", nil, errors.Join(errors.New("recv"), syscall.ENOBUFS), addr, Notify},
		{"other receive error: stop", nil, syscall.EBADF, addr, Stop},
		{"receive error wins over a datagram", newAddr, syscall.EIO, addr, Stop},

		// Route messages: ignored unless the route group is joined.
		{"RTM_NEWROUTE, address group only", newRoute, nil, addr, Ignore},
		{"RTM_DELROUTE, address group only", delRoute, nil, addr, Ignore},
		{"RTM_NEWROUTE, both groups", newRoute, nil, both, Notify},
		{"RTM_DELROUTE, both groups", delRoute, nil, both, Notify},
		{"route message after an unrelated one, both groups", cat(link, delRoute), nil, both, Notify},
		{"address message, route group only", newAddr, nil, GroupIPv4Route, Ignore},
		{"address message, both groups", newAddr, nil, both, Notify},
		{"unrelated message type, both groups", link, nil, both, Ignore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.datagram, tc.rerr, tc.groups); got != tc.want {
				t.Fatalf("Classify = %v, want %v", got, tc.want)
			}
		})
	}
}

// recvResult is one scripted recv for loop.
type recvResult struct {
	datagram []byte
	rerr     error
	closed   bool
}

// scriptedRecv returns each result in turn and fails the test if loop asks
// for more than the script holds.
func scriptedRecv(t *testing.T, script ...recvResult) (recv func() ([]byte, error, bool), calls *int) {
	t.Helper()
	n := 0
	return func() ([]byte, error, bool) {
		if n >= len(script) {
			t.Fatalf("loop called recv %d times, past the end of its %d-step script", n+1, len(script))
		}
		r := script[n]
		n++
		return r.datagram, r.rerr, r.closed
	}, &n
}

// TC-1293-13 (b): ENOBUFS and an address datagram each notify and the loop
// reads on; a stopping error calls onStop exactly once, with that error, and
// the loop returns without reading again.
func TestLoop_TC1293_13_StopsOnceOnAReceiveError(t *testing.T) {
	recv, calls := scriptedRecv(t,
		recvResult{rerr: syscall.ENOBUFS},
		recvResult{datagram: nlAddrMsg(syscall.RTM_NEWADDR, 2, local("192.0.2.2"))},
		recvResult{rerr: syscall.EBADF},
	)
	notified := 0
	var stops []error
	loop(recv, GroupIPv4IfAddr, func() { notified++ }, func(err error) { stops = append(stops, err) })

	if notified != 2 {
		t.Errorf("notify called %d times, want 2 (ENOBUFS, then the address datagram)", notified)
	}
	if len(stops) != 1 || !errors.Is(stops[0], syscall.EBADF) {
		t.Errorf("onStop calls = %v, want exactly one with EBADF", stops)
	}
	if *calls != 3 {
		t.Errorf("recv called %d times, want 3 (no read after the stop)", *calls)
	}
}

// TC-1293-13 (c): a closed socket (ctx ended) returns quietly: no onStop.
func TestLoop_TC1293_13_CloseCallsNoOnStop(t *testing.T) {
	recv, calls := scriptedRecv(t, recvResult{closed: true})
	stops := 0
	loop(recv, GroupIPv4IfAddr, func() { t.Error("notify called on close") }, func(error) { stops++ })
	if stops != 0 {
		t.Errorf("onStop called %d times on close, want 0", stops)
	}
	if *calls != 1 {
		t.Errorf("recv called %d times, want 1", *calls)
	}
}

// A nil onStop is allowed: the loop still ends on a stopping error.
func TestLoop_NilOnStop(t *testing.T) {
	recv, _ := scriptedRecv(t, recvResult{rerr: syscall.EIO})
	loop(recv, GroupIPv4IfAddr, func() {}, nil)
}
