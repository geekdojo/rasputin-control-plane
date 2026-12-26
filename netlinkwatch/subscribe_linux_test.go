//go:build linux

package netlinkwatch

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// within bounds every wait below. Each wait is on a checkable fact; the bound
// only stops a broken test.
const within = 5 * time.Second

// waitFor polls cond until it holds, failing with what never happened.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never happened within %s: %s", within, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TC-1293-13 (e): an ordinary user joins both groups, and when ctx ends the
// channel closes, the socket is released, and OnStop is not called.
func TestSubscribe_TC1293_13_CtxEndClosesQuietly(t *testing.T) {
	var stops atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := Subscribe(ctx, Config{
		Groups: GroupIPv4IfAddr | GroupIPv4Route,
		OnStop: func(error) { stops.Add(1) },
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	cancel()
	deadline := time.After(within)
	for closed := false; !closed; {
		select {
		case _, ok := <-ch:
			closed = !ok
		case <-deadline:
			t.Fatal("subscription channel not closed after ctx ended")
		}
	}
	if n := stops.Load(); n != 0 {
		t.Errorf("OnStop called %d times after ctx ended, want 0", n)
	}
}

const burstChildEnv = "RASPUTIN_NETLINKWATCH_BURST_CHILD"

// TC-1293-13 (d): three real kernel events with no reader leave exactly one
// signal pending. Adding addresses needs CAP_NET_ADMIN, so the test re-executes
// itself in a fresh network namespace, never the host's, inside a user
// namespace when not root. Where the host forbids that, it skips and says so,
// as api/internal/lanaddr's live test does.
func TestSubscribe_TC1293_13_BurstCoalesces(t *testing.T) {
	if os.Getenv(burstChildEnv) == "1" {
		burstBody(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSubscribe_TC1293_13_BurstCoalesces$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), burstChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	if os.Geteuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}}
	}
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Skipf("cannot create a network namespace here (%v); burst test not run", err)
		}
		t.Fatalf("burst child failed: %v\n%s", err, text)
	}
	if strings.Contains(text, "--- SKIP") {
		t.Skipf("burst child skipped:\n%s", text)
	}
	if !strings.Contains(text, "--- PASS: TestSubscribe_TC1293_13_BurstCoalesces") {
		t.Fatalf("burst child did not report a pass:\n%s", text)
	}
}

func burstBody(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("lo: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	groups := GroupIPv4IfAddr | GroupIPv4Route
	ch, err := Subscribe(ctx, Config{Groups: groups})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	for i, ip := range []net.IP{{192, 0, 2, 11}, {192, 0, 2, 12}, {192, 0, 2, 13}} {
		if err := addAddr(lo.Index, ip); err != nil {
			if i == 0 && (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) {
				t.Skipf("no CAP_NET_ADMIN in the namespace (%v)", err)
			}
			t.Fatalf("add %s: %v", ip, err)
		}
	}
	// The kernel queues each event on the socket before the add is acked, so
	// once the socket's receive queue is empty the loop has read all three.
	waitFor(t, "the subscription reading every queued event", func() bool {
		rmem, ok := netlinkRmem(t, groups)
		return ok && rmem == 0 && len(ch) == 1
	})
	if n := len(ch); n != 1 {
		t.Fatalf("%d signals pending after three events, want exactly 1", n)
	}
}

// netlinkRmem reads this namespace's /proc/net/netlink and returns the receive
// queue of the one socket bound to groups. In a fresh namespace that socket
// is the subscription's.
func netlinkRmem(t *testing.T, groups uint32) (int, bool) {
	t.Helper()
	f, err := os.Open("/proc/net/netlink")
	if err != nil {
		t.Fatalf("open /proc/net/netlink: %v", err)
	}
	defer f.Close()
	want := fmt.Sprintf("%08x", groups)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode
		fs := strings.Fields(sc.Text())
		if len(fs) < 5 || fs[1] != strconv.Itoa(syscall.NETLINK_ROUTE) || fs[3] != want {
			continue
		}
		rmem, err := strconv.Atoi(fs[4])
		if err != nil {
			t.Fatalf("/proc/net/netlink Rmem %q: %v", fs[4], err)
		}
		return rmem, true
	}
	return 0, false
}

// addAddr adds ip/24 on ifindex over rtnetlink and waits for the kernel's ACK.
// It follows api/internal/lanaddr's addrRequest.
func addAddr(ifindex int, ip net.IP) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	ne := binary.NativeEndian
	msg := nlAddrMsg(syscall.RTM_NEWADDR, uint32(ifindex), local(ip.String()), nlAttr{syscall.IFA_ADDRESS, ip.To4()})
	ne.PutUint16(msg[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_EXCL)
	ne.PutUint32(msg[8:12], 1)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
			if code := int32(ne.Uint32(m.Data[0:4])); code != 0 {
				return syscall.Errno(-code)
			}
			return nil
		}
	}
	return errors.New("no netlink ack")
}
