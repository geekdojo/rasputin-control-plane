package identitytest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The browser never sees the host's interfaces change (F-1229-70,
// geekdojo/geekdojo-brain#1229). Chrome on Linux watches the host's
// addresses over a NETLINK_ROUTE socket, and on any address change, such as
// the IPv6 link-local address a container's new veth gets about two seconds
// after a `docker restart`, it fails every connection it is still opening
// with net::ERR_NETWORK_CHANGED. The harness's pages are all on loopback,
// which no container change touches, so that failure is never about the page.
//
// So Chrome starts behind a launcher: the test binary itself, re-run with
// browserLaunchArg, which denies socket(AF_NETLINK, *, NETLINK_ROUTE) with
// EACCES under a seccomp filter and then execs Chrome in its place, keeping
// the pid chromedp and close know. Chrome and every process it forks inherit
// the filter. Without that socket Chrome's address tracker cannot start and
// takes its designed fallback, online with no change notifications, so no
// page load can fail with ERR_NETWORK_CHANGED. Other netlink families and
// every other socket are untouched.

// browserLaunchArg, as the test binary's first argument, makes it the
// browser's launcher: the second argument is the browser and the rest are
// its arguments. Nothing else starts the test binary with it.
const browserLaunchArg = "-identitytest.browser-launch"

func init() {
	if len(os.Args) > 2 && os.Args[1] == browserLaunchArg {
		launchBrowser(os.Args[2], os.Args[3:])
	}
}

// launchBrowser installs the filter and execs path with args. It never
// returns: on a failure it says why on stderr, which chromedp reports with
// the browser's output, and exits 127.
func launchBrowser(path string, args []string) {
	err := denyRouteNetlink()
	if err == nil {
		err = syscall.Exec(path, append([]string{path}, args...), os.Environ())
	}
	_, _ = fmt.Fprintf(os.Stderr, "identitytest: the browser's launcher: %v\n", err)
	os.Exit(127)
}

// auditArch is the AUDIT_ARCH of the seccomp_data a filter sees on this
// build's architecture, or zero where the harness has none.
func auditArch() uint32 {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64
	}
	return 0
}

// denyRouteNetlink makes socket(AF_NETLINK, *, NETLINK_ROUTE) fail with
// EACCES in every thread of this process and in whatever it execs. It sets
// no_new_privs first, which is what lets a process without CAP_SYS_ADMIN
// install a filter.
func denyRouteNetlink() error {
	arch := auditArch()
	if arch == 0 {
		return fmt.Errorf("no seccomp filter for %s", runtime.GOARCH)
	}
	const (
		offNr   = 0  // seccomp_data.nr
		offArch = 4  // seccomp_data.arch
		offArg0 = 16 // low 32 bits of args[0], little-endian
		offArg2 = 32 // low 32 bits of args[2]
	)
	// Each test loads one word of the call and goes on only while it
	// matches, else jumps to allow. A call that passes every test is
	// denied.
	tests := [][2]uint32{
		{offArch, arch},
		{offNr, uint32(unix.SYS_SOCKET)},
		{offArg0, unix.AF_NETLINK},
		{offArg2, unix.NETLINK_ROUTE},
	}
	var filter []unix.SockFilter
	for i, tc := range tests {
		// From instruction 2i+1, allow is the last of 2*len(tests)+2.
		skip := uint8(2*(len(tests)-i) - 1)
		filter = append(filter,
			unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: tc[0]},
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: tc[1], Jf: skip})
	}
	filter = append(filter,
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EACCES)},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("install the seccomp filter: %w", errno)
	}
	return nil
}

// launchBehindFilter makes cmd start the browser through self, the running
// test binary, as its launcher.
func launchBehindFilter(cmd *exec.Cmd, self string) {
	cmd.Args = append([]string{self, browserLaunchArg, cmd.Path}, cmd.Args[1:]...)
	cmd.Path = self
}

// checkBehindFilter proves the browser at pid runs under the launcher's
// filter: it has more seccomp filters than this process, which has the
// same ancestry without the launcher's.
func checkBehindFilter(pid int) error {
	theirs, err := seccompFilters(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return err
	}
	ours, err := seccompFilters("/proc/self/status")
	if err != nil {
		return err
	}
	if theirs <= ours {
		return fmt.Errorf("identitytest: the browser (pid %d) runs without its launcher's netlink filter: %d seccomp filters, the harness %d", pid, theirs, ours)
	}
	return nil
}

func seccompFilters(status string) (int, error) {
	b, err := os.ReadFile(status)
	if err != nil {
		return 0, fmt.Errorf("identitytest: %w", err)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Seccomp_filters:"); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return 0, fmt.Errorf("identitytest: %s: %w", status, err)
			}
			return n, nil
		}
	}
	return 0, errors.New("identitytest: " + status + " has no Seccomp_filters line")
}
