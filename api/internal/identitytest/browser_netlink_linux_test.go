package identitytest

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// netlinkProbeEnv makes TestBrowserLauncherProbe run; only
// TestBrowserLauncherDeniesRouteNetlink sets it, for the process it starts
// behind the launcher.
const netlinkProbeEnv = "IDENTITYTEST_NETLINK_PROBE"

// F-1229-70: the browser's launcher denies exactly the socket Chrome watches
// the host's addresses with (NETLINK_ROUTE), in the program it execs, and
// leaves other netlink families and ordinary sockets alone.
func TestBrowserLauncherDeniesRouteNetlink(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A filter that denied more than its socket would leave the probe
	// unable to run at all; stepTimeout bounds that, and the kill ends it.
	ctx, cancel := context.WithTimeout(t.Context(), stepTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestBrowserLauncherProbe$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), netlinkProbeEnv+"=1")
	launchBehindFilter(cmd, self)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestBrowserLauncherProbe") {
		t.Fatalf("the probe behind the launcher: %v\n%s", err, out)
	}
	// Outside the launcher the same socket opens: the filter is the launcher's.
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatalf("NETLINK_ROUTE socket in the test process: %v", err)
	}
	_ = unix.Close(fd)
}

// TestBrowserLauncherProbe runs only behind the launcher.
func TestBrowserLauncherProbe(t *testing.T) {
	if os.Getenv(netlinkProbeEnv) == "" {
		t.Skip("runs only behind the browser's launcher (TestBrowserLauncherDeniesRouteNetlink)")
	}
	if _, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE); !errors.Is(err, unix.EACCES) {
		t.Errorf("NETLINK_ROUTE socket behind the launcher: %v, want EACCES", err)
	}
	for _, s := range []struct {
		name               string
		domain, typ, proto int
	}{
		{"NETLINK_KOBJECT_UEVENT", unix.AF_NETLINK, unix.SOCK_DGRAM, unix.NETLINK_KOBJECT_UEVENT},
		{"TCP", unix.AF_INET, unix.SOCK_STREAM, 0},
		{"UDP over IPv6", unix.AF_INET6, unix.SOCK_DGRAM, 0},
	} {
		fd, err := unix.Socket(s.domain, s.typ|unix.SOCK_CLOEXEC, s.proto)
		if err != nil {
			t.Errorf("%s socket behind the launcher: %v, want it open", s.name, err)
			continue
		}
		_ = unix.Close(fd)
	}
}

// F-1229-70: checkBehindFilter, which startBrowser runs on every browser,
// passes a process the launcher started and refuses one started without it.
func TestCheckBehindFilter(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := func(behind bool) int {
		t.Helper()
		// The shell says ready once it runs, so the check reads the
		// launched program and not the launcher before its exec.
		ctx, cancel := context.WithTimeout(t.Context(), stepTimeout)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "echo ready; exec cat")
		if behind {
			launchBehindFilter(cmd, self)
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
		if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
			t.Fatalf("the shell said %q (%v), want ready", line, err)
		}
		return cmd.Process.Pid
	}
	if err := checkBehindFilter(start(true)); err != nil {
		t.Errorf("a process behind the launcher: %v, want nil", err)
	}
	err = checkBehindFilter(start(false))
	if err == nil || !strings.Contains(err.Error(), "runs without its launcher's netlink filter") {
		t.Errorf("a process without the launcher: %v, want the refusal", err)
	}
}
