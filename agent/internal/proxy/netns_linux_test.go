//go:build linux

package proxy

// The runner's port-443 condition for geekdojo/geekdojo-brain#1020
// (F-1020-39). Some CI runners keep a listener of their own on 127.0.0.2:443
// (/opt/hca/outbound-proxy). While any socket listens on a specific address
// at port 443, a wildcard bind of :443 fails with EADDRINUSE, so the #831 race
// test's api stand-in and its ":443 free to bind" cleanup failed on about one
// runner in 25.
//
// The race test therefore runs its rows in a private network namespace,
// where only Caddy and the stand-in can hold port 443 (rerunInLANNetns,
// setUpLANNetns), and its parent in the host namespace holds a foreign
// listener and checks the hazard is live on every run (holdForeign443).

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/host"
)

// foreign443 stands in for the runner's own listener on 127.0.0.2:443. No
// other test uses the address.
const foreign443 = "127.83.1.1:443"

// netnsChildEnv marks the re-executed test binary that runs inside the
// private network namespace.
const netnsChildEnv = "RASPUTIN_C831_NETNS_CHILD"

// netnsLANIP is the namespace's LAN address, on c831lan.
const netnsLANIP = "192.0.2.2"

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

// rerunInLANNetns re-executes the test binary to run test alone in a new
// network namespace, with netnsChildEnv set, and passes only when the child
// exits 0 and reports test's PASS with no FAIL and no SKIP. The child's
// stdout and stderr go to a file, not a pipe: a Caddy the child failed to
// stop inherits them and could hold a pipe open past the child's exit, so
// Wait would never return. The child's output is logged in full.
//
// Only a namespace the kernel refuses at Start follows requireFunctional's
// rule (fail under RASPUTIN_CADDY_FUNCTIONAL=required, skip otherwise). A
// child that ran and failed, or skipped, fails the parent either way.
func rerunInLANNetns(t *testing.T, test string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(t.TempDir(), "netns-child-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	args := []string{"-test.run=^" + test + "$", "-test.v", "-test.count=1"}
	if d, ok := t.Deadline(); ok {
		// Leave the parent time to log the child's output if the child
		// times out.
		args = append(args, "-test.timeout="+max(time.Until(d)-15*time.Second, time.Second).String())
	}
	cmd := exec.Command(self, args...)
	cmd.Env = append(os.Environ(), netnsChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		if os.Getenv("RASPUTIN_CADDY_FUNCTIONAL") == "required" {
			t.Fatalf("RASPUTIN_CADDY_FUNCTIONAL=required but a network namespace cannot be created here: %v", err)
		}
		t.Skipf("cannot create a network namespace here (%v); the race test needs one", err)
	}
	waitErr := cmd.Wait()
	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatalf("read the namespace child's output: %v", err)
	}
	text := string(b)
	t.Logf("--- namespace child's output ---\n%s--- end of namespace child's output ---", text)
	switch {
	case waitErr != nil:
		t.Fatalf("namespace child failed: %v", waitErr)
	case strings.Contains(text, "--- FAIL"):
		t.Fatal("namespace child reported a FAIL")
	case strings.Contains(text, "--- SKIP"):
		t.Fatal("namespace child skipped; a skip inside the namespace is a failure")
	case !strings.Contains(text, "--- PASS: "+test+" ("):
		t.Fatalf("namespace child did not report --- PASS: %s", test)
	}
}

// setUpLANNetns gives the child's namespace a LAN: lo up, the veth pair
// c831lan and c831peer up, netnsLANIP/24 on c831lan and a default route
// through it, so host.PrimaryLANIP, the proxy's LANIP, is netnsLANIP. The
// namespace has no route to the internet. Any ip command that fails is
// fatal.
func setUpLANNetns(t *testing.T) {
	t.Helper()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	ip("link", "set", "lo", "up")
	ip("link", "add", "c831lan", "type", "veth", "peer", "name", "c831peer")
	ip("addr", "add", netnsLANIP+"/24", "dev", "c831lan")
	ip("link", "set", "c831peer", "up")
	ip("link", "set", "c831lan", "up")
	ip("route", "add", "default", "dev", "c831lan")
	waitFor(t, convergeWithin, "host.PrimaryLANIP() == "+netnsLANIP+" in the namespace", func() bool {
		return host.PrimaryLANIP() == netnsLANIP
	})
}
