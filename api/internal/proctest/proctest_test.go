package proctest

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// These tests run /bin/sh fakes; nothing here needs a real server.

// writeFake writes an executable /bin/sh script into its own temp dir.
func writeFake(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// fifo makes a named pipe the fake writes to. Reading it blocks until the
// fake has written, so a test waits on that fact and on no timer.
func fifo(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pid.fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func readInts(t *testing.T, path string) []int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out []int
	for _, f := range strings.Fields(string(b)) {
		n, err := strconv.Atoi(f)
		if err != nil {
			t.Fatalf("pid %q: %v", f, err)
		}
		out = append(out, n)
	}
	return out
}

func assertReaped(t *testing.T, pid int) {
	t.Helper()
	if pid <= 0 {
		t.Fatalf("no pid to check (%d)", pid)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("kill -0 %d = %v, want ESRCH: the process is still there", pid, err)
	}
}

// launched starts a fake that runs setup, then writes its PID, then runs
// body, and returns once the PID is written (a fact).
func launched(t *testing.T, spec Spec, setup, body string) (*Proc, int) {
	t.Helper()
	pidPipe := fifo(t)
	spec.Bin = writeFake(t, setup+`echo $$ > "`+pidPipe+`"
`+body)
	if spec.Name == "" {
		spec.Name = "secret store"
	}
	p, err := Start(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Signal(syscall.SIGKILL); <-p.Exited() })
	return p, readInts(t, pidPipe)[0]
}

// TC-966-16 (moved from secretstoretest's TestLineLogTail): the line log
// keeps only the last lines, an unterminated last line included, for the
// early-exit error.
func TestLineLogTail(t *testing.T) {
	l := newLineLog(Spec{Logger: slog.New(slog.DiscardHandler)}, "stderr", 3)
	if got := l.tail(); got != "(none)" {
		t.Errorf("empty tail = %q", got)
	}
	l.consume(strings.NewReader("a\nb\r\nc\npartial"))
	if got := l.tail(); got != "b | c | partial" {
		t.Errorf("tail = %q, want %q", got, "b | c | partial")
	}
}

// TC-966-16 (moved from secretstoretest's TestLineLogConsume_ReadError,
// F-753-19): a read that fails with anything but EOF cuts the stream short,
// so consume logs one WARN naming the stream and the error. EOF logs no WARN.
func TestLineLogConsume_ReadError(t *testing.T) {
	errX := errors.New("read broke")
	log, rec := logkittest.New()
	l := newLineLog(Spec{Logger: log, Name: "secret store", Source: "openbao"}, "stderr", 3)
	l.consume(io.MultiReader(strings.NewReader("a\n"), iotest.ErrReader(errX)))

	warns := rec.AtLevel(slog.LevelWarn)
	if len(warns) != 1 {
		t.Fatalf("%d WARN records, want 1:\n%s", len(warns), rec.Text())
	}
	if warns[0].Message != "secret store output read failed" {
		t.Errorf("WARN message = %q", warns[0].Message)
	}
	for key, want := range map[string]string{"source": "openbao", "stream": "stderr", "err": errX.Error()} {
		if got, ok := logkittest.Attr(warns[0], key); !ok || got != want {
			t.Errorf("WARN %s = %q (present %t), want %q", key, got, ok, want)
		}
	}
	if got := l.tail(); got != "a" {
		t.Errorf("tail = %q, want the line read before the error", got)
	}

	eofLog, eofRec := logkittest.New()
	newLineLog(Spec{Logger: eofLog}, "stdout", 0).consume(strings.NewReader("a\nb"))
	if w := eofRec.AtLevel(slog.LevelWarn); len(w) != 0 {
		t.Errorf("EOF input logged %d WARN record(s), want 0:\n%s", len(w), eofRec.Text())
	}
}

// TC-966-16 (moved from secretstoretest's
// TestClose_KillsAStoreThatIgnoresSIGTERM, TC-753-07): a process that
// ignores SIGTERM is SIGKILLed only because the ctx given to Stop has ended,
// with one WARN naming its pid, and Stop proves it was reaped.
func TestStop_KillsAProcessThatIgnoresSIGTERM(t *testing.T) {
	log, rec := logkittest.New()
	p, pid := launched(t, Spec{Logger: log}, "trap '' TERM\n", "exec tail -f /dev/null\n")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := p.Stop(ctx); err != nil {
		t.Errorf("Stop = %v, want nil", err)
	}
	assertReaped(t, pid)
	warns := rec.Matching(slog.LevelWarn, "secret store ignored SIGTERM; killed")
	if len(warns) != 1 {
		t.Fatalf("%d WARN records, want 1", len(warns))
	}
	if got, _ := logkittest.Attr(warns[0], "pid"); got != strconv.Itoa(pid) {
		t.Errorf("WARN pid = %q, want %d", got, pid)
	}
	if st := rec.Matching(slog.LevelInfo, "secret store stopped"); len(st) != 1 {
		t.Errorf("%d 'stopped' records, want 1", len(st))
	}
}

// TC-966-16: a process that honours SIGTERM stops with no SIGKILL and no
// WARN, even under a ctx that never ends.
func TestStop_SIGTERMIsEnough(t *testing.T) {
	log, rec := logkittest.New()
	p, pid := launched(t, Spec{Logger: log}, "", "exec tail -f /dev/null\n")
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop = %v", err)
	}
	assertReaped(t, pid)
	if w := rec.AtLevel(slog.LevelWarn); len(w) != 0 {
		t.Errorf("%d WARN records for a process that honoured SIGTERM", len(w))
	}
}

// alivePipe is an anonymous pipe whose write end the child inherits as fd 3.
// A process that keeps fd 3 holds the pipe open while it lives; reading the
// read end to EOF then means every holder has closed it, which a process
// does when it dies, whether or not anything has reaped it. That is the fact
// the tests below wait on: an orphan that died stays a zombie until init
// reaps it, and kill(2) cannot tell a zombie from a live process.
//
// It is an anonymous pipe, not a named one: on macOS a read on a FIFO can
// stay blocked after its last writer has exited (F-966-13), and a pipe's EOF
// does not depend on that.
func alivePipe(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	return r, w
}

// awaitReady reads the line the member writes to fd 3 once it is set up, so
// a test signals it only after that fact. It closes this process's copy of
// the write end first, so the pipe's only writers are the child's.
func awaitReady(t *testing.T, r, w *os.File) {
	t.Helper()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("ready\n"))
	if _, err := io.ReadFull(r, buf); err != nil || string(buf) != "ready\n" {
		t.Fatalf("ready line = %q, %v", buf, err)
	}
}

// assertDead reads the alive pipe to EOF: every holder has closed it.
func assertDead(t *testing.T, r *os.File) {
	t.Helper()
	if _, err := io.ReadAll(r); err != nil {
		t.Errorf("read the alive pipe: %v", err)
	}
}

// F-966-01: with Spec.Group, a launcher whose real server is a child it does
// not exec (kc.sh runs java in the background and waits) is stopped whole:
// the SIGTERM reaches the child too.
func TestStop_GroupStopsTheChild(t *testing.T) {
	r, w := alivePipe(t)
	// The child is an exec'd sh that says it is ready and then execs tail,
	// so by the time the test reads the line it is a process with the
	// default SIGTERM disposition. A bare "tail &" is not: bash's forked
	// child drops a SIGTERM that arrives before its exec, and the tail lives
	// on. The launcher closes its own fd 3, so only the child holds it.
	bin := writeFake(t, `sh -c 'echo ready >&3; exec tail -f /dev/null' &
exec 3>&-
wait
`)
	p, err := Start(Spec{Bin: bin, Logger: slog.New(slog.DiscardHandler), Name: "identity service", Group: true, ExtraFiles: []*os.File{w}})
	if err != nil {
		t.Fatal(err)
	}
	awaitReady(t, r, w)
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop = %v", err)
	}
	assertReaped(t, p.Pid())
	assertDead(t, r)
}

// F-966-01: a group member that outlives its leader (it ignores SIGTERM, and
// the leader does not wait for it) is killed with the group once the leader
// has exited.
func TestStop_GroupKillsAMemberThatOutlivesItsLeader(t *testing.T) {
	r, w := alivePipe(t)
	// The member's output goes elsewhere, as a daemonised helper's does; one
	// still holding the pipe keeps Exited open, and Stop's ctx ends that. It
	// says it is ready only after its trap is set, so the signal can only
	// arrive once it has its disposition.
	//
	// The leader sets no trap and execs tail, so it has the default SIGTERM
	// disposition at every point after the member's ready line (F-966-13). A
	// "trap 'exit 0' TERM; wait" leader does not: bash holds a trapped TERM
	// that lands before it reaches wait until wait returns, and wait never
	// returns because the member ignores TERM.
	bin := writeFake(t, `(trap '' TERM; echo ready >&3; exec tail -f /dev/null >/dev/null 2>&1) &
exec 3>&-
exec tail -f /dev/null
`)
	p, err := Start(Spec{Bin: bin, Logger: slog.New(slog.DiscardHandler), Name: "identity service", Group: true, ExtraFiles: []*os.File{w}})
	if err != nil {
		t.Fatal(err)
	}
	awaitReady(t, r, w)
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop = %v", err)
	}
	assertReaped(t, p.Pid())
	assertDead(t, r)
}

// F-966-17: Stop's group SIGKILL treats ESRCH as a group already gone, and
// EPERM too only when every member left is a zombie or exiting (darwin's
// answer for such a group). Any other EPERM, an EPERM whose members cannot be
// listed, and any other error are returned.
func TestGroupKillResult(t *testing.T) {
	listErr := errors.New("sysctl failed")
	cases := []struct {
		name    string
		err     error
		exiting bool
		zerr    error
		want    error // nil: no error
	}{
		{"killed", nil, false, nil, nil},
		{"already gone", syscall.ESRCH, false, nil, nil},
		{"only zombies or exiting left", syscall.EPERM, true, nil, nil},
		{"a live member we may not signal", syscall.EPERM, false, nil, syscall.EPERM},
		{"members not listable", syscall.EPERM, false, listErr, listErr},
		{"other error", syscall.EINVAL, true, nil, syscall.EINVAL},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			asked := 0
			got := groupKillResult(42, c.err, func(pgid int) (bool, error) {
				asked++
				if pgid != 42 {
					t.Errorf("exiting asked about group %d, want 42", pgid)
				}
				return c.exiting, c.zerr
			})
			if c.want == nil {
				if got != nil {
					t.Fatalf("groupKillResult = %v, want nil", got)
				}
			} else if !errors.Is(got, c.want) || !strings.Contains(got.Error(), "process group 42") {
				t.Fatalf("groupKillResult = %v, want it to wrap %v and name group 42", got, c.want)
			}
			if wantAsked := errors.Is(c.err, syscall.EPERM); (asked == 1) != wantAsked {
				t.Errorf("exiting asked %d times; want asked only on EPERM", asked)
			}
		})
	}
}

// TC-966-16: Await returns nil as soon as the check answers true, and notes
// each change of answer once.
func TestAwait_EndsOnTheCheck(t *testing.T) {
	p, _ := launched(t, Spec{Logger: slog.New(slog.DiscardHandler)}, "", "exec tail -f /dev/null\n")
	n := 0
	var noted []string
	err := Await(t.Context(), p, func(context.Context) (bool, string, error) {
		n++
		switch {
		case n < 3:
			return false, "starting", nil
		case n < 5:
			return false, "", errors.New("connection refused")
		default:
			return true, "up", nil
		}
	}, func(last string) { noted = append(noted, last) })
	if err != nil {
		t.Fatalf("Await = %v", err)
	}
	if strings.Join(noted, ",") != "starting,connection refused" {
		t.Errorf("noted = %q, want each change once", noted)
	}
}

// TC-966-16: a process that exits before the check holds ends Await at once
// with ExitError, carrying the exit status and the last lines of both kept
// streams.
func TestAwait_EndsOnExit(t *testing.T) {
	bin := writeFake(t, "echo out-line\necho bind: address already in use >&2\nexit 3\n")
	p, err := Start(Spec{Bin: bin, Logger: slog.New(slog.DiscardHandler), Name: "identity service", StdoutTail: 5, StderrTail: 5})
	if err != nil {
		t.Fatal(err)
	}
	err = Await(t.Context(), p, func(context.Context) (bool, string, error) { return false, "not yet", nil }, nil)
	var exited *ExitedError
	if !errors.As(err, &exited) {
		t.Fatalf("Await = %v, want an *ExitedError", err)
	}
	var ee interface{ ExitCode() int }
	if !errors.As(err, &ee) || ee.ExitCode() != 3 {
		t.Errorf("Await = %v, want it to wrap exit status 3", err)
	}
	for _, want := range []string{"exit status 3", "last stderr: bind: address already in use", "last stdout: out-line"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to carry %q", err, want)
		}
	}
}

// TC-966-16: ctx ending first returns a *NotReadyError naming the last
// answer, never the answer a cancelled request gave.
func TestAwait_EndsOnCtx(t *testing.T) {
	p, _ := launched(t, Spec{Logger: slog.New(slog.DiscardHandler)}, "", "exec tail -f /dev/null\n")
	ctx, cancel := context.WithCancel(t.Context())
	n := 0
	err := Await(ctx, p, func(rctx context.Context) (bool, string, error) {
		n++
		if n == 1 {
			return false, "503 starting", nil
		}
		cancel()
		return false, "", rctx.Err()
	}, nil)
	var nr *NotReadyError
	if !errors.As(err, &nr) || nr.Last != "503 starting" || !errors.Is(err, context.Canceled) {
		t.Fatalf("Await = %v, want a NotReadyError with the last answer 503 starting", err)
	}
	if !strings.Contains(err.Error(), "last answer: 503 starting") {
		t.Errorf("err = %v, want it to name the last answer", err)
	}
}

// testGate is a Gate a test holds and releases.
type testGate struct {
	mu   sync.Mutex
	cond *sync.Cond
	held bool
	// waiting is closed the first time a reader waits while held.
	waiting chan struct{}
	once    sync.Once
}

func newTestGate() *testGate {
	g := &testGate{held: true, waiting: make(chan struct{})}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *testGate) Wait() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.held {
		g.once.Do(func() { close(g.waiting) })
		g.cond.Wait()
	}
}

func (g *testGate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = false
	g.cond.Broadcast()
}

// TC-966-16: a held Gate pauses the reader before each line until it is
// released, and the reader then reads to EOF; a nil gate never blocks.
func TestGate_PausesTheReaderUntilReleased(t *testing.T) {
	g := newTestGate()
	l := newLineLog(Spec{Logger: slog.New(slog.DiscardHandler)}, "stdout", 5)
	l.gate = g
	done := make(chan struct{})
	go func() { defer close(done); l.consume(strings.NewReader("a\nb\n")) }()
	<-g.waiting
	if got := l.tail(); got != "(none)" {
		t.Fatalf("tail = %q while held, want nothing read", got)
	}
	g.release()
	<-done
	if got := l.tail(); got != "a | b" {
		t.Fatalf("tail = %q, want both lines once released", got)
	}

	open := newLineLog(Spec{Logger: slog.New(slog.DiscardHandler)}, "stdout", 5)
	open.consume(strings.NewReader("c\n"))
	if got := open.tail(); got != "c" {
		t.Errorf("tail with no gate = %q", got)
	}
}

// Watch sees every line of both streams, which is how a harness reads a port
// the process reports.
func TestWatch_SeesEveryLine(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	bin := writeFake(t, "echo one\necho two >&2\n")
	p, err := Start(Spec{Bin: bin, Logger: slog.New(slog.DiscardHandler), Watch: func(l string) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, l)
	}})
	if err != nil {
		t.Fatal(err)
	}
	<-p.Exited()
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Errorf("seen = %q, want both lines", seen)
	}
}

// Start refuses a Spec with no logger and names a binary it cannot start;
// Signal on an exited process is not an error.
func TestStart_Refusals(t *testing.T) {
	if _, err := Start(Spec{Bin: "/bin/true"}); err == nil || !strings.Contains(err.Error(), "Logger") {
		t.Errorf("Start with no Logger = %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := Start(Spec{Bin: missing, Logger: slog.New(slog.DiscardHandler)}); err == nil || !strings.Contains(err.Error(), "start "+missing) {
		t.Errorf("Start of a missing binary = %v", err)
	}
	p, err := Start(Spec{Bin: "/bin/sh", Args: []string{"-c", "exit 0"}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	<-p.Exited()
	if err := p.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("Signal after exit = %v", err)
	}
	if err := p.Stop(context.Background()); err != nil {
		t.Errorf("Stop after exit = %v", err)
	}
}

// A *Final check error ends Await at once with the wrapped error, and a nil
// Proc is a wait only the check and ctx can end.
func TestAwait_FinalAndNoProcess(t *testing.T) {
	gone := errors.New("container is not running")
	err := Await(t.Context(), nil, func(context.Context) (bool, string, error) {
		return false, "", &Final{Err: gone}
	}, nil)
	if !errors.Is(err, gone) {
		t.Fatalf("Await = %v, want the final error", err)
	}
	n := 0
	if err := Await(t.Context(), nil, func(context.Context) (bool, string, error) {
		n++
		return n == 2, "x", nil
	}, nil); err != nil || n != 2 {
		t.Fatalf("Await with no process = %v after %d checks", err, n)
	}
}

// ---- FreePort (geekdojo/geekdojo-brain#1033) ----
//
// The real-socket cases use only ports in [guardLow, FreePortLow), which
// FreePort never hands out, so no other package's tests can hold them.
// Port guardLow itself is the sentinel TestMain holds; the rest are split
// between the cases below, none overlapping:
//
//	20001-20003  TC-1033-37
//	20008-20071  TC-1033-41
//	20072-20073  TC-1033-42
//	20074-20075  TC-1033-43

// TestMain serves the child modes TC-1033-41 and TC-1033-42 re-run this
// binary in. In parent mode it first takes the sentinel, so two proctest runs
// on one host (many sessions share the dev Mac) never contend for the test
// band: a second run waits until the first exits, bounded by -test.timeout.
func TestMain(m *testing.M) {
	if mode := os.Getenv(childModeEnv); mode != "" {
		os.Exit(runChild(mode))
	}
	flag.Parse()
	release, err := takeSentinel(sentinelBound())
	if err != nil {
		fmt.Fprintln(os.Stderr, "proctest:", err)
		os.Exit(1)
	}
	code := m.Run()
	release()
	os.Exit(code)
}

// defaultSentinelBound is go test's own default -test.timeout. It bounds the
// sentinel wait for a binary run directly with no timeout (F-1033-24).
const defaultSentinelBound = 10 * time.Minute

// sentinelBound is the -test.timeout flag's value, after flag.Parse. The
// testing package's alarm is armed only inside m.Run, so TestMain bounds its
// own wait (F-1033-24).
func sentinelBound() time.Duration {
	if f := flag.Lookup("test.timeout"); f != nil {
		if g, ok := f.Value.(flag.Getter); ok {
			if d, ok := g.Get().(time.Duration); ok && d > 0 {
				return d
			}
		}
	}
	return defaultSentinelBound
}

// takeSentinel reserves 127.0.0.1:guardLow, waiting on the fact "the
// sentinel binds" while another proctest run holds it, for at most bound.
func takeSentinel(bound time.Duration) (release func(), err error) {
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	err = Await(ctx, nil, func(context.Context) (bool, string, error) {
		r, err := reserveUDP(guardLow)
		if errors.Is(err, syscall.EADDRINUSE) {
			return false, "held by another proctest run", nil
		}
		if err != nil {
			return false, "", &Final{Err: err}
		}
		release = r
		return true, "taken", nil
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("sentinel 127.0.0.1:%d, which serializes proctest runs on this host, not taken within %s: %w", guardLow, bound, err)
	}
	return release, nil
}

// The child modes. A child picks PROCTEST_N ports over
// [PROCTEST_LOW, PROCTEST_HIGH) with start 0, prints "port <p>" for each,
// then "ready", and holds them until its stdin closes. A failed pick prints
// "error <msg>" and exits 3.
const (
	childModeEnv  = "PROCTEST_CHILD"
	childPick     = "pick"           // the real reserveUDP and probeLoopback
	childNoReserv = "pick-noreserve" // a reserve that holds nothing: the negative control
)

func runChild(mode string) int {
	var reserve func(int) (func(), error)
	switch mode {
	case childPick:
		reserve = reserveUDP
	case childNoReserv:
		reserve = func(int) (func(), error) { return func() {}, nil }
	default:
		fmt.Printf("error unknown %s %q\n", childModeEnv, mode)
		return 2
	}
	var nums [3]int
	for i, k := range []string{"PROCTEST_LOW", "PROCTEST_HIGH", "PROCTEST_N"} {
		n, err := strconv.Atoi(os.Getenv(k))
		if err != nil {
			fmt.Printf("error %s: %v\n", k, err)
			return 2
		}
		nums[i] = n
	}
	p := portPicker{low: nums[0], high: nums[1], start: func(int) int { return 0 }, reserve: reserve, probe: probeLoopback}
	for range nums[2] {
		port, err := p.pick()
		if err != nil {
			fmt.Printf("error %v\n", err)
			return 3
		}
		if os.Getenv("PROCTEST_BINDCLOSE") != "" {
			// A unit that bound its port and then stopped.
			if err := probeLoopback(port); err != nil {
				fmt.Printf("error bind %d: %v\n", port, err)
				return 3
			}
		}
		fmt.Printf("port %d\n", port)
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// child is one running child-mode process of this test binary.
type child struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  *bufio.Scanner
	stderr *strings.Builder
	waited bool
}

// startChild starts this test binary in child mode, with a TMPDIR of its
// own. Cleanup closes its stdin and reaps it, killing it first if the test
// has failed, so no child outlives the case (F-1033-25).
func startChild(t *testing.T, mode string, low, high, n int, extraEnv ...string) *child {
	t.Helper()
	cmd := exec.Command(os.Args[0]) // G204: this test binary itself
	cmd.Env = append(os.Environ(),
		childModeEnv+"="+mode,
		"PROCTEST_LOW="+strconv.Itoa(low),
		"PROCTEST_HIGH="+strconv.Itoa(high),
		"PROCTEST_N="+strconv.Itoa(n),
		"TMPDIR="+t.TempDir(),
		// Under -race a process sleeps 1s at exit by default; a child has
		// nothing to report then, and reaping 25 of them would cost 25s.
		"GORACE="+strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"),
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	c := &child{cmd: cmd, stderr: &strings.Builder{}}
	cmd.Stderr = c.stderr
	var err error
	if c.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.lines = bufio.NewScanner(out)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			_ = cmd.Process.Kill()
		}
		c.reap(t)
	})
	return c
}

// result reads the child's output to "ready" or "error ...": its ports, and
// the error text if it failed.
func (c *child) result(t *testing.T) (ports []int, errText string) {
	t.Helper()
	for c.lines.Scan() {
		line := c.lines.Text()
		t.Logf("child %d: %s", c.cmd.Process.Pid, line)
		switch {
		case line == "ready":
			return ports, ""
		case strings.HasPrefix(line, "error "):
			return ports, strings.TrimPrefix(line, "error ")
		case strings.HasPrefix(line, "port "):
			p, err := strconv.Atoi(strings.TrimPrefix(line, "port "))
			if err != nil {
				t.Fatalf("child line %q: %v", line, err)
			}
			ports = append(ports, p)
		}
	}
	t.Fatalf("child %d ended its output with neither ready nor error (scan: %v); stderr: %s", c.cmd.Process.Pid, c.lines.Err(), c.stderr)
	return nil, ""
}

// reap closes the child's stdin, which ends its hold, and waits for it.
func (c *child) reap(t *testing.T) {
	t.Helper()
	if c.waited {
		return
	}
	c.waited = true
	_ = c.stdin.Close()
	if err := c.cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Errorf("wait child %d: %v", c.cmd.Process.Pid, err)
		}
	}
}

// heldReserve is the real reserveUDP, with every reservation it makes
// released at the test's cleanup, so a real-socket case passes again under
// -count=2 (F-1033-25).
func heldReserve(t *testing.T) func(int) (func(), error) {
	return func(port int) (func(), error) {
		release, err := reserveUDP(port)
		if err == nil {
			t.Cleanup(release)
		}
		return release, err
	}
}

// fakeNet is a recording reserve and probe. A nil error func succeeds.
type fakeNet struct {
	reserveErr, probeErr       func(port int) error
	reserved, probed, released []int
}

func (f *fakeNet) reserve(port int) (func(), error) {
	f.reserved = append(f.reserved, port)
	if f.reserveErr != nil {
		if err := f.reserveErr(port); err != nil {
			return nil, err
		}
	}
	return func() { f.released = append(f.released, port) }, nil
}

func (f *fakeNet) probe(port int) error {
	f.probed = append(f.probed, port)
	if f.probeErr != nil {
		return f.probeErr(port)
	}
	return nil
}

func (f *fakeNet) picker(low, high, start int) portPicker {
	return portPicker{low: low, high: high, start: func(int) int { return start }, reserve: f.reserve, probe: f.probe}
}

// errOn fails with err on the given port only.
func errOn(port int, err error) func(int) error {
	return func(p int) error {
		if p == port {
			return err
		}
		return nil
	}
}

func always(err error) func(int) error { return func(int) error { return err } }

const fakeLow = 30000 // the fakes touch no socket; any band will do

// TC-1033-34: a port whose reservation or probe reports address in use is
// skipped, and a reservation whose probe failed is released.
func TestPick_TC1033_34_SkipsAddressInUse(t *testing.T) {
	f := &fakeNet{
		reserveErr: errOn(fakeLow, syscall.EADDRINUSE),
		probeErr:   errOn(fakeLow+1, syscall.EADDRINUSE),
	}
	got, err := f.picker(fakeLow, fakeLow+3, 0).pick()
	if err != nil || got != fakeLow+2 {
		t.Fatalf("pick = %d, %v; want %d, nil", got, err, fakeLow+2)
	}
	if want := []int{fakeLow, fakeLow + 1, fakeLow + 2}; !slices.Equal(f.reserved, want) {
		t.Errorf("reserved %v, want %v", f.reserved, want)
	}
	if want := []int{fakeLow + 1, fakeLow + 2}; !slices.Equal(f.probed, want) {
		t.Errorf("probed %v, want %v (never the port whose reservation failed)", f.probed, want)
	}
	if want := []int{fakeLow + 1}; !slices.Equal(f.released, want) {
		t.Errorf("released %v, want %v (only the probe-failed port; never the returned one)", f.released, want)
	}
}

// TC-1033-35: any other error ends the walk at once, naming the port.
func TestPick_TC1033_35_OtherErrorsAreNotRetried(t *testing.T) {
	name := fmt.Sprintf("127.0.0.1:%d", fakeLow)
	t.Run("probe", func(t *testing.T) {
		f := &fakeNet{probeErr: errOn(fakeLow, syscall.EACCES)}
		got, err := f.picker(fakeLow, fakeLow+3, 0).pick()
		if got != 0 || !errors.Is(err, syscall.EACCES) || !strings.Contains(err.Error(), name) {
			t.Fatalf("pick = %d, %v; want 0 and an EACCES error naming %s", got, err, name)
		}
		if len(f.reserved) != 1 || len(f.probed) != 1 || !slices.Equal(f.released, []int{fakeLow}) {
			t.Errorf("reserved %v, probed %v, released %v; want one of each, for %d", f.reserved, f.probed, f.released, fakeLow)
		}
	})
	t.Run("reserve", func(t *testing.T) {
		f := &fakeNet{reserveErr: errOn(fakeLow, syscall.EACCES)}
		got, err := f.picker(fakeLow, fakeLow+3, 0).pick()
		if got != 0 || !errors.Is(err, syscall.EACCES) || !strings.Contains(err.Error(), name) {
			t.Fatalf("pick = %d, %v; want 0 and an EACCES error naming %s", got, err, name)
		}
		if len(f.reserved) != 1 || len(f.probed) != 0 {
			t.Errorf("reserved %v, probed %v; want 1 reserve and no probe", f.reserved, f.probed)
		}
	})
}

// TC-1033-36: the walk covers the band once and then stops.
func TestPick_TC1033_36_WalksTheBandOnce(t *testing.T) {
	const high = fakeLow + 50
	band := fmt.Sprintf("[%d,%d)", fakeLow, high)
	t.Run("every probe in use", func(t *testing.T) {
		f := &fakeNet{probeErr: always(syscall.EADDRINUSE)}
		_, err := f.picker(fakeLow, high, 17).pick()
		if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), band) {
			t.Fatalf("pick error = %v; want one naming %s and wrapping EADDRINUSE", err, band)
		}
		if len(f.probed) != high-fakeLow || len(f.released) != high-fakeLow {
			t.Errorf("%d probes and %d releases, want %d of each", len(f.probed), len(f.released), high-fakeLow)
		}
	})
	t.Run("every reservation in use", func(t *testing.T) {
		f := &fakeNet{reserveErr: always(syscall.EADDRINUSE)}
		_, err := f.picker(fakeLow, high, 17).pick()
		if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), band) {
			t.Fatalf("pick error = %v; want one naming %s and wrapping EADDRINUSE", err, band)
		}
		if len(f.reserved) != high-fakeLow || len(f.probed) != 0 {
			t.Errorf("%d reserves and %d probes, want %d and 0", len(f.reserved), len(f.probed), high-fakeLow)
		}
	})
}

// TC-1033-37: one process never gets the same port twice, and it is the
// kernel that refuses it (F-1033-23).
func TestFreePort_TC1033_37_NeverTheSamePortTwice(t *testing.T) {
	p := portPicker{low: 20001, high: 20004, start: func(int) int { return 0 }, reserve: heldReserve(t), probe: probeLoopback}
	seen := map[int]bool{}
	for range 3 {
		port, err := p.pick()
		if err != nil {
			t.Fatalf("pick: %v", err)
		}
		if port < 20001 || port >= 20004 || seen[port] {
			t.Fatalf("pick = %d, a repeat or outside [20001,20004) (had %v)", port, seen)
		}
		seen[port] = true
	}
	_, err := p.pick()
	if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), "[20001,20004)") {
		t.Fatalf("4th pick = %v; want exhaustion naming [20001,20004), wrapping EADDRINUSE", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:20001")
	if err != nil {
		t.Fatalf("TCP listen beside the reservation: %v", err)
	}
	_ = l.Close()
}

// TC-1033-38: the walk starts at the random offset and wraps around.
func TestPick_TC1033_38_StartAndWrap(t *testing.T) {
	f := &fakeNet{probeErr: errOn(fakeLow+3, syscall.EADDRINUSE)}
	got, err := f.picker(fakeLow, fakeLow+4, 3).pick()
	if err != nil || got != fakeLow {
		t.Fatalf("start 3: pick = %d, %v; want %d (wrapped)", got, err, fakeLow)
	}
	if want := []int{fakeLow + 3, fakeLow}; !slices.Equal(f.probed, want) {
		t.Errorf("start 3: probed %v, want %v", f.probed, want)
	}
	f = &fakeNet{}
	if got, err := f.picker(fakeLow, fakeLow+4, 1).pick(); err != nil || got != fakeLow+1 {
		t.Fatalf("start 1: pick = %d, %v; want %d", got, err, fakeLow+1)
	}
}

// TC-1033-39: the ephemeral-range guard fails closed, and FreePort touches
// no port when it refuses.
func TestFreePort_TC1033_39_EphemeralGuard(t *testing.T) {
	eph := func(lo, hi int, err error) func() (int, int, error) {
		return func() (int, int, error) { return lo, hi, err }
	}
	if err := checkOutside(20000, 32768, eph(32768, 60999, nil)); err != nil {
		t.Errorf("32768-60999: %v, want nil", err)
	}
	for _, r := range [][2]int{{30000, 40000}, {1024, 65535}} {
		err := checkOutside(20000, 32768, eph(r[0], r[1], nil))
		want := fmt.Sprintf("%d-%d", r[0], r[1])
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "[20000,32768)") {
			t.Errorf("%s: %v; want an error naming %s and [20000,32768)", want, err, want)
		}
	}
	readErr := errors.New("no sysctl")
	if err := checkOutside(20000, 32768, eph(0, 0, readErr)); !errors.Is(err, readErr) {
		t.Errorf("read error: %v; want it wrapped", err)
	}

	f := &fakeNet{}
	port, err := freePort(eph(30000, 40000, nil), f.picker(FreePortLow, FreePortHigh, 0))
	if port != 0 || err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("freePort over an overlapping range = %d, %v; want the overlap error", port, err)
	}
	if len(f.reserved) != 0 || len(f.probed) != 0 {
		t.Errorf("refused, yet reserved %v and probed %v", f.reserved, f.probed)
	}
}

// TC-1033-40: the real FreePort on this host. The port it returns is still
// reserved after it returns. That reservation lasts for this test process's
// life by design, and FreePort picks from 12,672 ports at random, so -count=2
// still passes.
func TestFreePort_TC1033_40_OnThisHost(t *testing.T) {
	lo, hi, err := ephemeralRange()
	if err != nil {
		t.Fatalf("ephemeralRange: %v", err)
	}
	t.Logf("ephemeral range %d-%d", lo, hi)
	if lo < FreePortHigh && hi >= guardLow {
		t.Fatalf("ephemeral range %d-%d overlaps [%d,%d)", lo, hi, guardLow, FreePortHigh)
	}
	port, err := FreePort()
	if err != nil {
		t.Fatalf("FreePort: %v", err)
	}
	t.Logf("FreePort = %d", port)
	if port < FreePortLow || port >= FreePortHigh {
		t.Fatalf("FreePort = %d, outside [%d,%d)", port, FreePortLow, FreePortHigh)
	}
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("TCP listen on the FreePort port: %v", err)
	}
	_ = l.Close()
	release, err := reserveUDP(port)
	if err == nil {
		release()
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("UDP bind on %d after FreePort = %v; want EADDRINUSE (the reservation is held)", port, err)
	}
}

// TC-1033-41: no two concurrent processes get the same port (F-1033-20).
// Eight children pick eight ports each over a 64-port band, all starting at
// the same offset, so only the reservation keeps them apart.
func TestFreePort_TC1033_41_NoTwoProcessesShareAPort(t *testing.T) {
	const low, high, procs, each = 20008, 20072, 8, 8
	band := fmt.Sprintf("[%d,%d)", low, high)
	run := func(t *testing.T, mode string) [][]int {
		kids := make([]*child, procs)
		for i := range kids {
			kids[i] = startChild(t, mode, low, high, each)
		}
		got := make([][]int, procs)
		for i, c := range kids {
			ports, errText := c.result(t)
			if errText != "" {
				t.Fatalf("child %d: %s", i, errText)
			}
			if len(ports) != each {
				t.Fatalf("child %d reported %d ports, want %d", i, len(ports), each)
			}
			got[i] = ports
		}
		return got
	}

	t.Run("reserved", func(t *testing.T) {
		got := run(t, childPick)
		seen := map[int]bool{}
		for _, ports := range got {
			for _, p := range ports {
				if p < low || p >= high || seen[p] {
					t.Fatalf("port %d is a repeat or outside %s; all: %v", p, band, got)
				}
				seen[p] = true
			}
		}
		if len(seen) != procs*each {
			t.Fatalf("%d distinct ports, want %d", len(seen), procs*each)
		}
		ninth := startChild(t, childPick, low, high, 1)
		ports, errText := ninth.result(t)
		if len(ports) != 0 || !strings.Contains(errText, "no free loopback port in "+band) {
			t.Fatalf("9th child: ports %v, error %q; want the exhaustion error naming %s", ports, errText, band)
		}
	})

	// Negative control: with a reserve that holds nothing, the same children
	// share ports.
	t.Run("no reservation", func(t *testing.T) {
		got := run(t, childNoReserv)
		owner := map[int]int{}
		for i, ports := range got {
			for _, p := range ports {
				if j, ok := owner[p]; ok && j != i {
					return
				}
				owner[p] = i
			}
		}
		t.Fatalf("no two children reported the same port without a reservation: %v; the control does not discriminate", got)
	})
}

// TC-1033-42: a reservation outlives a stopped child and is freed when its
// process dies, SIGKILL included (the restart window, F-1033-20).
func TestFreePort_TC1033_42_HeldThroughAStopFreedOnDeath(t *testing.T) {
	const p = 20072
	a := startChild(t, childPick, p, p+1, 1, "PROCTEST_BINDCLOSE=1")
	if ports, errText := a.result(t); errText != "" || !slices.Equal(ports, []int{p}) {
		t.Fatalf("child A: ports %v, error %q; want [%d]", ports, errText, p)
	}
	b := startChild(t, childPick, p, p+2, 1)
	if ports, errText := b.result(t); errText != "" || !slices.Equal(ports, []int{p + 1}) {
		t.Fatalf("child B while A lives: ports %v, error %q; want [%d], never A's stopped port", ports, errText, p+1)
	}
	if err := a.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	a.reap(t)
	c := startChild(t, childPick, p, p+1, 1)
	if ports, errText := c.result(t); errText != "" || !slices.Equal(ports, []int{p}) {
		t.Fatalf("child C after A was killed and reaped: ports %v, error %q; want [%d]", ports, errText, p)
	}
}

// TC-1033-43: the real probe recognises the kernel's EADDRINUSE, and a
// reservation whose probe failed is given back.
func TestFreePort_TC1033_43_RealProbeSkipsAListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:20074")
	if err != nil {
		t.Fatalf("hold 20074: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p := portPicker{low: 20074, high: 20076, start: func(int) int { return 0 }, reserve: heldReserve(t), probe: probeLoopback}
	if got, err := p.pick(); err != nil || got != 20075 {
		t.Fatalf("pick = %d, %v; want 20075", got, err)
	}
	if err := probeLoopback(20074); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("probeLoopback(20074) = %v; want errors.Is EADDRINUSE", err)
	}
	release, err := reserveUDP(20074)
	if err != nil {
		t.Fatalf("UDP bind on 20074 after its probe failed = %v; want success (the reservation was released)", err)
	}
	release()
}
