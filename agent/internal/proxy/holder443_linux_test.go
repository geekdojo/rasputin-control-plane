//go:build linux

package proxy

// The port-holder dump for geekdojo/geekdojo-brain#1020 (F-1020-39): when the
// race test's cleanup times out, it says which process or socket holds the
// port, and what every caddy this process started is doing. It reads only
// /proc. Every section is logged as it is read, so a read that blocks behind a
// thread stuck in the kernel loses nothing printed before it, and cmdline is
// never read (it takes the target's mmap lock).

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// procNetTCP are the kernel's TCP socket tables, IPv4 then IPv6.
var procNetTCP = []string{"/proc/net/tcp", "/proc/net/tcp6"}

// tcpRow is one socket row of a /proc/net/tcp{,6} table.
type tcpRow struct {
	port  int    // local port
	state string // hex TCP state: 0A is LISTEN
	inode string // socket inode; "0" when no file references the socket
	line  string // the row as the kernel printed it
}

// tcpTableRows parses the text of a /proc/net/tcp{,6} table, skipping the
// header and any short line.
func tcpTableRows(data string) ([]tcpRow, error) {
	var rows []tcpRow
	for _, line := range strings.Split(data, "\n")[1:] {
		f := strings.Fields(line)
		// sl local_address rem_address st ... inode is field 9.
		if len(f) < 10 {
			continue
		}
		i := strings.LastIndexByte(f[1], ':')
		port, err := strconv.ParseInt(f[1][i+1:], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("parse port of %q: %w", f[1], err)
		}
		rows = append(rows, tcpRow{port: int(port), state: f[3], inode: f[9], line: strings.TrimSpace(line)})
	}
	return rows, nil
}

// socketInodes maps each socket inode open in fdDir (a /proc/<pid>/fd or
// /proc/<pid>/task/<tid>/fd directory) to the fd that holds it.
func socketInodes(fdDir string) (map[string]string, error) {
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, err
	}
	inodes := map[string]string{}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err == nil && strings.HasPrefix(link, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = fd.Name()
		}
	}
	return inodes, nil
}

// procRead returns a /proc file's text, or the read error inline as <err>.
func procRead(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return strings.TrimSpace(string(b))
}

// procStat returns comm, state and ppid from a /proc stat file, or the read
// error inline as <err> in all three.
func procStat(path string) (comm, state, ppid string) {
	b, err := os.ReadFile(path)
	if err != nil {
		e := "<" + err.Error() + ">"
		return e, e, e
	}
	l, r := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if l < 0 || r < l {
		return "<unparsed>", "<unparsed>", "<unparsed>"
	}
	f := strings.Fields(string(b[r+1:]))
	if len(f) < 2 {
		return string(b[l+1 : r]), "<unparsed>", "<unparsed>"
	}
	return string(b[l+1 : r]), f[0], f[1]
}

// procPIDs lists every numeric /proc entry.
func procPIDs() []string {
	entries, _ := os.ReadDir("/proc")
	var out []string
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, e.Name())
		}
	}
	return out
}

// describePortHolders logs, through logf and section by section:
//   - every /proc/net/tcp{,6} row with local port port, in any state;
//   - the pid and tid that hold each of those sockets, found by scanning
//     /proc/*/task/*/fd (a zombie leader's own fd directory lists empty, its
//     live threads' do not), or "NO process holds it";
//   - every caddy child of this process, zombies included, and every pid in
//     pids: its status lines and, per thread, the state, wchan, syscall and
//     kernel stack.
//
// A /proc read that fails is logged inline as <err> and never ends the dump.
func describePortHolders(logf func(format string, args ...any), port int, caddyBin string, pids []int) {
	logf("===== port %d holders (test pid %d) =====", port, os.Getpid())

	logf("--- /proc/net/tcp{,6} rows with local port %d (any state; 0A is LISTEN)", port)
	type sock struct{ table, state string }
	socks := map[string]sock{}
	var inodes []string
	for _, table := range procNetTCP {
		data, err := os.ReadFile(table)
		if err != nil {
			logf("  %s: <%v>", table, err)
			continue
		}
		rows, err := tcpTableRows(string(data))
		if err != nil {
			logf("  %s: <%v>", table, err)
			continue
		}
		for _, r := range rows {
			if r.port != port {
				continue
			}
			logf("  %s port=%d state=%s inode=%s | %s", table, r.port, r.state, r.inode, r.line)
			if _, dup := socks[r.inode]; !dup {
				inodes = append(inodes, r.inode)
			}
			socks[r.inode] = sock{table, r.state}
		}
	}

	logf("--- owners of those sockets (scanning /proc/*/task/*/fd)")
	owned := map[string]bool{}
	unreadable := 0
	for _, pid := range procPIDs() {
		tasks, err := os.ReadDir(filepath.Join("/proc", pid, "task"))
		if err != nil {
			unreadable++
			continue
		}
		seen := map[string]bool{}
		for _, task := range tasks {
			held, err := socketInodes(filepath.Join("/proc", pid, "task", task.Name(), "fd"))
			if err != nil {
				unreadable++
				continue
			}
			for ino, fd := range held {
				s, ok := socks[ino]
				if !ok || seen[ino] {
					continue
				}
				seen[ino], owned[ino] = true, true
				comm, state, ppid := procStat(filepath.Join("/proc", pid, "stat"))
				logf("  owner of inode %s (%s state=%s): pid=%s tid=%s fd=%s ppid=%s procstate=%s comm=%q exe=%s",
					ino, s.table, s.state, pid, task.Name(), fd, ppid, state, comm, procExe(pid))
			}
		}
	}
	if unreadable > 0 {
		logf("  (%d /proc task or fd directories could not be read)", unreadable)
	}
	for _, ino := range inodes {
		if !owned[ino] {
			s := socks[ino]
			logf("  inode %s (%s state=%s): NO process holds it", ino, s.table, s.state)
		}
	}

	wantExe, err := filepath.EvalSymlinks(caddyBin)
	if err != nil {
		wantExe = "<" + err.Error() + ">"
	}
	self := strconv.Itoa(os.Getpid())
	logf("--- caddy children of this process (exe %s or comm caddy, zombies included) and recorded pids %v", wantExe, pids)
	listed := map[string]bool{}
	for _, pid := range procPIDs() {
		comm, _, ppid := procStat(filepath.Join("/proc", pid, "stat"))
		if ppid != self || (comm != "caddy" && procExe(pid) != wantExe) {
			continue
		}
		listed[pid] = true
		describeProcess(logf, pid)
	}
	for _, p := range pids {
		if pid := strconv.Itoa(p); !listed[pid] {
			listed[pid] = true
			describeProcess(logf, pid)
		}
	}
	logf("===== end of port %d holders =====", port)
}

// procExe returns /proc/<pid>/exe's target, or the error inline as <err>.
func procExe(pid string) string {
	exe, err := os.Readlink(filepath.Join("/proc", pid, "exe"))
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return exe
}

// describeProcess logs one process's status lines and each thread's state,
// wchan, syscall and kernel stack.
func describeProcess(logf func(format string, args ...any), pid string) {
	comm, state, ppid := procStat(filepath.Join("/proc", pid, "stat"))
	logf("  pid=%s ppid=%s state=%s comm=%q exe=%s", pid, ppid, state, comm, procExe(pid))
	status, err := os.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		logf("    status: <%v>", err)
	}
	for _, l := range strings.Split(string(status), "\n") {
		for _, k := range []string{"State:", "Threads:", "SigPnd:", "ShdPnd:", "SigBlk:"} {
			if strings.HasPrefix(l, k) {
				logf("    %s", l)
			}
		}
	}
	tasks, err := os.ReadDir(filepath.Join("/proc", pid, "task"))
	if err != nil {
		logf("    task: <%v>", err)
		return
	}
	for _, task := range tasks {
		td := filepath.Join("/proc", pid, "task", task.Name())
		tcomm, tstate, _ := procStat(filepath.Join(td, "stat"))
		logf("    task tid=%s comm=%q state=%s wchan=%s syscall=%s", task.Name(), tcomm, tstate,
			procRead(filepath.Join(td, "wchan")), procRead(filepath.Join(td, "syscall")))
		for _, l := range strings.Split(procRead(filepath.Join(td, "stack")), "\n") {
			if l != "" {
				logf("        %s", l)
			}
		}
	}
}

// supervisorStacks logs the goroutines of this process that supervise caddy:
// RunCaddy, os/exec's context watcher and os.(*Process).Wait. When caddy is
// not reaped, they say whether the kill never fired or nobody is waiting.
func supervisorStacks(logf func(format string, args ...any)) {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	logf("--- goroutines supervising caddy (RunCaddy, os/exec, os.(*Process))")
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "proxy.RunCaddy") || strings.Contains(g, "os/exec.") || strings.Contains(g, "os.(*Process)") {
			logf("%s", g)
		}
	}
}

// collectLog returns a logf that appends each line to b.
func collectLog(b *strings.Builder) func(format string, args ...any) {
	return func(format string, args ...any) { fmt.Fprintf(b, format+"\n", args...) }
}

// ownerLine returns the dump's "owner of inode" line naming pid, or "".
func ownerLine(dump string, pid int) string {
	for _, l := range strings.Split(dump, "\n") {
		if strings.Contains(l, "owner of inode") && strings.Contains(l, " pid="+strconv.Itoa(pid)+" ") {
			return l
		}
	}
	return ""
}

// rowLine returns the dump's row line for table and port, or "".
func rowLine(dump, table string, port int) string {
	prefix := "  " + table + " port=" + strconv.Itoa(port) + " "
	for _, l := range strings.Split(dump, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

// ownsRow reports whether owner, a dump's "owner of inode" line, names the
// inode of row, a dump's row line, and a task (tid) whose fd links to it.
func ownsRow(owner, row string) bool {
	for _, f := range strings.Fields(row) {
		if ino, ok := strings.CutPrefix(f, "inode="); ok {
			return strings.Contains(owner, "owner of inode "+ino+" ") && strings.Contains(owner, " tid=")
		}
	}
	return false
}

// testListener is a TCP listener this process holds, with its local port.
type testListener struct {
	net.Listener
	addr string
	port int
	ipv6 bool // bound to an IPv6 address, so listed in /proc/net/tcp6
}

func netListen(addr string) (*testListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	a := ln.Addr().(*net.TCPAddr)
	return &testListener{Listener: ln, addr: a.String(), port: a.Port, ipv6: a.IP.To4() == nil}, nil
}

// statusIs reports whether dump has a status line key (such as "State:")
// whose value starts with want.
func statusIs(dump, key, want string) bool {
	for _, l := range strings.Split(dump, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == key && f[1] == want {
			return true
		}
	}
	return false
}

// TC-1020-41: the dump names a real IPv4 holder: this process's listener on
// 127.0.0.1:P, as a /proc/net/tcp row in state 0A owned by os.Getpid(). Once
// the listener closes, the dump has no row for P and names no owner.
func TestDescribePortHolders_NamesListener(t *testing.T) {
	noCaddy := filepath.Join(t.TempDir(), "no-such-caddy")
	ln, err := netListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.port

	var held strings.Builder
	describePortHolders(collectLog(&held), port, noCaddy, nil)
	dump := held.String()
	row := rowLine(dump, "/proc/net/tcp", port)
	if !strings.Contains(row, " state=0A ") {
		_ = ln.Close()
		t.Fatalf("no /proc/net/tcp row for port %d in state 0A:\n%s", port, dump)
	}
	if !ownsRow(ownerLine(dump, os.Getpid()), row) {
		_ = ln.Close()
		t.Fatalf("dump names no owner pid=%d, through a task fd, of the row's inode for port %d:\n%s", os.Getpid(), port, dump)
	}

	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	var closed strings.Builder
	describePortHolders(collectLog(&closed), port, noCaddy, nil)
	dump = closed.String()
	if row := rowLine(dump, "/proc/net/tcp", port); row != "" {
		t.Errorf("row for port %d after the listener closed: %s\n%s", port, row, dump)
	}
	if strings.Contains(dump, "owner of inode") {
		t.Errorf("dump names an owner after the listener on %d closed:\n%s", port, dump)
	}
}

// TC-1020-42: the inode match works in /proc/net/tcp6, in the api stand-in's
// own shape: net.Listen("tcp", ":0") is a dual-stack [::] socket.
func TestDescribePortHolders_NamesDualStackListener(t *testing.T) {
	ln, err := netListen(":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !ln.ipv6 {
		t.Fatalf("net.Listen(tcp, :0) bound %s, not a dual-stack [::] socket; this host has no IPv6, so the tcp6 match cannot be tested", ln.addr)
	}

	var b strings.Builder
	describePortHolders(collectLog(&b), ln.port, filepath.Join(t.TempDir(), "no-such-caddy"), nil)
	dump := b.String()
	row := rowLine(dump, "/proc/net/tcp6", ln.port)
	if !strings.Contains(row, " state=0A ") {
		t.Fatalf("no /proc/net/tcp6 row for port %d in state 0A:\n%s", ln.port, dump)
	}
	if owner := ownerLine(dump, os.Getpid()); !strings.Contains(owner, "(/proc/net/tcp6 ") || !ownsRow(owner, row) {
		t.Fatalf("dump names no owner pid=%d of the tcp6 socket on %d:\n%s", os.Getpid(), ln.port, dump)
	}
}

// TC-1020-43: a SIGKILLed child not yet waited on is a zombie. processGone is
// false on it, caddyPIDs hides it, and the dump lists it with State Z and its
// task entries. Once cmd.Wait reaps it, processGone is true.
func TestDescribePortHolders_ListsZombieCaddy(t *testing.T) {
	dir := t.TempDir()
	sleep, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "caddy")
	if err := os.WriteFile(bin, sleep, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "600")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	reaped := false
	t.Cleanup(func() {
		if !reaped {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	stat := filepath.Join("/proc", strconv.Itoa(pid), "stat")
	waitFor(t, stubWithin, "child pid "+strconv.Itoa(pid)+" a zombie (state Z in "+stat+") after SIGKILL", func() bool {
		_, state, _ := procStat(stat)
		return state == "Z"
	})

	if processGone(pid) {
		t.Errorf("processGone(%d) = true for an unreaped zombie, want false", pid)
	}
	if pids := caddyPIDs(bin); slices.Contains(pids, pid) {
		t.Errorf("caddyPIDs(%s) = %v lists the zombie %d, want it hidden", bin, pids, pid)
	}
	var b strings.Builder
	describePortHolders(collectLog(&b), 1, bin, []int{pid})
	dump := b.String()
	if !strings.Contains(dump, "  pid="+strconv.Itoa(pid)+" ") {
		t.Errorf("dump does not list the zombie pid=%d:\n%s", pid, dump)
	}
	if !statusIs(dump, "State:", "Z") {
		t.Errorf("dump shows no State: Z line for the zombie:\n%s", dump)
	}
	if !strings.Contains(dump, "    task tid="+strconv.Itoa(pid)+" ") {
		t.Errorf("dump lists no task entry for the zombie's leader tid=%d:\n%s", pid, dump)
	}
	if strings.Count(dump, "  pid="+strconv.Itoa(pid)+" ") != 1 {
		t.Errorf("dump lists pid=%d more than once (child scan and recorded pids):\n%s", pid, dump)
	}

	reaped = true
	if err := cmd.Wait(); err == nil {
		t.Fatalf("cmd.Wait after SIGKILL returned nil, want the kill")
	}
	if !processGone(pid) {
		t.Errorf("processGone(%d) = false after cmd.Wait reaped it, want true", pid)
	}
}

// TC-1020-45: a recorded pid that no longer exists prints inline errors and
// never ends the dump: the row and owner of a live listener follow.
func TestDescribePortHolders_MissingPidDoesNotAbort(t *testing.T) {
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	gone := cmd.Process.Pid
	if !processGone(gone) {
		t.Fatalf("pid %d still exists after cmd.Run reaped it", gone)
	}
	ln, err := netListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var b strings.Builder
	describePortHolders(collectLog(&b), ln.port, filepath.Join(t.TempDir(), "no-such-caddy"), []int{gone})
	dump := b.String()
	missing := "  pid=" + strconv.Itoa(gone) + " ppid=<"
	if !strings.Contains(dump, missing) || !strings.Contains(dump, "status: <") || !strings.Contains(dump, "task: <") {
		t.Fatalf("dump shows no inline <err> for the missing pid %d:\n%s", gone, dump)
	}
	if rowLine(dump, "/proc/net/tcp", ln.port) == "" || ownerLine(dump, os.Getpid()) == "" {
		t.Fatalf("dump lost the row or owner for port %d:\n%s", ln.port, dump)
	}
	if !strings.HasSuffix(strings.TrimSpace(dump), "end of port "+strconv.Itoa(ln.port)+" holders =====") {
		t.Fatalf("dump did not run to its end:\n%s", dump)
	}
}
