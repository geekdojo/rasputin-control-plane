package runnernet

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

type recRunner struct {
	calls [][]string
	stdin []string
	out   map[string]string // first two argv words -> stdout
	err   map[string]error
}

func (r *recRunner) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	argv := append([]string{name}, args...)
	r.calls = append(r.calls, argv)
	r.stdin = append(r.stdin, string(stdin))
	key := strings.Join(argv[:min(len(argv), 2)], " ")
	return []byte(r.out[key]), r.err[key]
}

func TestIPTablesCommands(t *testing.T) {
	if _, err := NewIPTables(nil); err == nil {
		t.Fatal("NewIPTables(nil) accepted")
	}
	rr := &recRunner{out: map[string]string{"ip6tables-save": "*mangle\nCOMMIT\n"}, err: map[string]error{}}
	ipt, err := NewIPTables(rr.run)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r := Rule{Family: IPv6, Table: "mangle", Chain: "PREROUTING", Args: []string{"-i", "rrpi1", "-j", "DROP"}}
	if err := ipt.Restore(ctx, IPv4, []byte("*raw\nCOMMIT\n")); err != nil {
		t.Fatal(err)
	}
	if ok, err := ipt.Check(ctx, r); !ok || err != nil {
		t.Fatalf("Check = %v %v", ok, err)
	}
	if err := ipt.Delete(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := ipt.FlushChain(ctx, IPv4, "mangle", "RRP-w1"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.DeleteChain(ctx, IPv4, "mangle", "RRP-e1"); err != nil {
		t.Fatal(err)
	}
	out, err := ipt.Save(ctx, IPv6)
	if err != nil || string(out) != "*mangle\nCOMMIT\n" {
		t.Fatalf("Save = %q %v", out, err)
	}
	want := [][]string{
		{"iptables-restore", "-w", "--noflush"},
		{"ip6tables", "-w", "-t", "mangle", "-C", "PREROUTING", "-i", "rrpi1", "-j", "DROP"},
		{"ip6tables", "-w", "-t", "mangle", "-D", "PREROUTING", "-i", "rrpi1", "-j", "DROP"},
		{"iptables", "-w", "-t", "mangle", "-F", "RRP-w1"},
		{"iptables", "-w", "-t", "mangle", "-X", "RRP-e1"},
		{"ip6tables-save"},
	}
	if !reflect.DeepEqual(rr.calls, want) {
		t.Errorf("calls\n%v\nwant\n%v", rr.calls, want)
	}
	if rr.stdin[0] != "*raw\nCOMMIT\n" {
		t.Errorf("restore stdin %q", rr.stdin[0])
	}
	// Never a built-in chain or a whole table.
	for _, ch := range []string{"FORWARD", "PREROUTING", "", "DOCKER-USER", "RRP-x1"} {
		if err := ipt.FlushChain(ctx, IPv4, "mangle", ch); err == nil {
			t.Errorf("FlushChain(%q) accepted", ch)
		}
		if err := ipt.DeleteChain(ctx, IPv4, "mangle", ch); err == nil {
			t.Errorf("DeleteChain(%q) accepted", ch)
		}
	}
	// Exit 1 on -C is absent; any other failure is an error.
	rr.err["ip6tables -w"] = &ExecError{Name: "ip6tables", Code: 1}
	if ok, err := ipt.Check(ctx, r); ok || err != nil {
		t.Errorf("exit 1: %v %v", ok, err)
	}
	rr.err["ip6tables -w"] = &ExecError{Name: "ip6tables", Code: 3, Stderr: "table does not exist"}
	if _, err := ipt.Check(ctx, r); err == nil || !strings.Contains(err.Error(), "table does not exist") {
		t.Errorf("exit 3: %v", err)
	}
	if err := ipt.Delete(ctx, r); err == nil {
		t.Errorf("Delete error swallowed")
	}
	rr.err["iptables-restore -w"] = errors.New("boom")
	if err := ipt.Restore(ctx, IPv4, nil); err == nil {
		t.Errorf("Restore error swallowed")
	}
	rr.err["iptables -w"] = errors.New("boom")
	if err := ipt.FlushChain(ctx, IPv4, "mangle", "RRP-w1"); err == nil {
		t.Errorf("FlushChain error swallowed")
	}
	rr.err["ip6tables-save"] = errors.New("boom")
	if _, err := ipt.Save(ctx, IPv6); err == nil {
		t.Errorf("Save error swallowed")
	}
}

func TestExecRun(t *testing.T) {
	ctx := context.Background()
	out, err := ExecRun(ctx, []byte("hello"), "cat")
	if err != nil || string(out) != "hello" {
		t.Fatalf("cat = %q %v", out, err)
	}
	_, err = ExecRun(ctx, nil, "sh", "-c", "echo oops >&2; exit 3")
	var xe *ExecError
	if !errors.As(err, &xe) || xe.ExitCode() != 3 || xe.Stderr != "oops" || exitCode(err) != 3 {
		t.Fatalf("exit 3 = %v", err)
	}
	if !strings.Contains(err.Error(), "exited 3: oops") {
		t.Errorf("message %q", err.Error())
	}
	if (&ExecError{Name: "x", Code: 1}).Error() != "x exited 1" {
		t.Errorf("message without stderr")
	}
	if _, err := ExecRun(ctx, nil, "/nonexistent/rrp-binary"); err == nil || exitCode(err) != -1 {
		t.Errorf("missing binary = %v", err)
	}
}

type fakeStream struct {
	io.Reader
	closed bool
}

func (f *fakeStream) Close() error { f.closed = true; return nil }

func TestDockerEngine(t *testing.T) {
	if _, err := NewDockerEngine(nil, nil); err == nil {
		t.Fatal("NewDockerEngine(nil) accepted")
	}
	rr := &recRunner{out: map[string]string{}, err: map[string]error{}}
	var stream *fakeStream
	var streamErr error
	logs := func(ctx context.Context, c string) (io.ReadCloser, error) {
		if streamErr != nil {
			return nil, streamErr
		}
		return stream, nil
	}
	e, err := NewDockerEngine(rr.run, logs)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.Up(ctx, "rrp-1", "/run/rrp-1/compose.json"); err != nil {
		t.Fatal(err)
	}
	if err := e.Down(ctx, "rrp-1"); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"docker", "compose", "-p", "rrp-1", "-f", "/run/rrp-1/compose.json", "up", "-d"},
		{"docker", "compose", "-p", "rrp-1", "down"},
	}
	if !reflect.DeepEqual(rr.calls, want) {
		t.Errorf("calls %v", rr.calls)
	}
	rr.err["docker compose"] = errors.New("boom")
	if e.Up(ctx, "rrp-1", "x") == nil || e.Down(ctx, "rrp-1") == nil {
		t.Errorf("compose errors swallowed")
	}

	stream = &fakeStream{Reader: strings.NewReader("2026/12/30 starting\n2026/12/30| Accepting HTTP Socket connections at conn3 local=[::]:3128\n")}
	if err := e.WaitReady(ctx, "rrp-1-proxy"); err != nil || !stream.closed {
		t.Errorf("ready line: %v closed=%v", err, stream.closed)
	}
	stream = &fakeStream{Reader: strings.NewReader("FATAL: bad config\n")}
	if err := e.WaitReady(ctx, "rrp-1-proxy"); err == nil || !strings.Contains(err.Error(), "exited before") {
		t.Errorf("stream end = %v", err)
	}
	cctx, cancel := context.WithTimeout(ctx, time.Nanosecond)
	defer cancel()
	<-cctx.Done()
	stream = &fakeStream{Reader: strings.NewReader("")}
	if err := e.WaitReady(cctx, "rrp-1-proxy"); err == nil || !strings.Contains(err.Error(), "within its bound") {
		t.Errorf("bound = %v", err)
	}
	streamErr = errors.New("no such container")
	if err := e.WaitReady(ctx, "rrp-1-proxy"); err == nil {
		t.Errorf("stream error swallowed")
	}

	rr = &recRunner{out: map[string]string{
		"docker ps": "rrp-1-proxy\t1\trrpi1,rrpe1\n" +
			"worker-x\t\trrps1\n" +
			"rrp-11-proxy\t11\trrpi11,rrpe11\n" +
			"app\t\tbr-app\n" +
			"labelled\t1\t\n",
		"docker network": "rrpi1\t1\nrrpe1\t\nrrpi11\t11\nbridge\t\nx\t1\n",
	}, err: map[string]error{}}
	e, _ = NewDockerEngine(rr.run, logs)
	left, err := e.Leftovers(ctx, "1")
	if err != nil {
		t.Fatal(err)
	}
	wantLeft := []string{"container labelled", "container rrp-1-proxy", "container worker-x", "network rrpe1", "network rrpi1", "network x"}
	if !reflect.DeepEqual(left, wantLeft) {
		t.Errorf("Leftovers %v, want %v", left, wantLeft)
	}
	rr.err["docker network"] = errors.New("boom")
	if _, err := e.Leftovers(ctx, "1"); err == nil {
		t.Errorf("network ls error swallowed")
	}
	rr.err["docker ps"] = errors.New("boom")
	if _, err := e.Leftovers(ctx, "1"); err == nil {
		t.Errorf("ps error swallowed")
	}
}

func TestExecLogs(t *testing.T) {
	// docker is not needed to show the stream ends: a missing binary fails
	// at start, which WaitReady reports.
	t.Setenv("PATH", t.TempDir())
	if _, err := ExecLogs(context.Background(), "x"); err == nil {
		t.Errorf("ExecLogs with no docker succeeded")
	}
}

func TestParseSaveRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"nested table":   "*raw\n*mangle\nCOMMIT\n",
		"nameless table": "*\nCOMMIT\n",
		"stray commit":   "COMMIT\n",
		"chain outside":  ":X - [0:0]\n",
		"empty chain":    "*raw\n:\nCOMMIT\n",
		"no commit":      "*raw\n",
	} {
		if _, err := parseSave([]byte(text)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	sv, err := parseSave([]byte("# c\n*raw\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING  -j  DROP\nCOMMIT\n"))
	if err != nil || !reflect.DeepEqual(sv["raw"]["PREROUTING"], []string{"-A PREROUTING -j DROP"}) {
		t.Errorf("parse %v %v", sv, err)
	}
}
