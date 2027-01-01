package docker

import (
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// proxySpec is the spec a worker on a switch network gets: two networks and
// every proxy variable the agent allows.
func proxySpec() WorkerSpec {
	s := testWorkerSpec()
	s.Networks = []string{"rrpi1", "rrps1"}
	s.Env = map[string]string{
		"HTTP_PROXY": "http://rrp-proxy:3128", "HTTPS_PROXY": "http://rrp-proxy:3128",
		"http_proxy": "http://rrp-proxy:3128", "https_proxy": "http://rrp-proxy:3128",
		"NO_PROXY": "192.168.1.0/24", "no_proxy": "192.168.1.0/24",
	}
	return s
}

// TC-1219-11: two networks in order, one sorted --env per entry, nothing
// else that sets the environment or the entry point, the image after --.
func TestWorkerCreateArgvNetworksAndEnv(t *testing.T) {
	s := testWorkerSpec()
	s.Networks = []string{"a", "b"}
	s.Env = map[string]string{"https_proxy": "http://p:3128", "HTTP_PROXY": "http://p:3128"}
	args := createArgs(s)
	want := []string{"--env", "HTTP_PROXY=http://p:3128", "--env", "https_proxy=http://p:3128",
		"--name", s.Name, "--network", "a", "--network", "b", "--", s.Image}
	if got := args[len(args)-len(want):]; !reflect.DeepEqual(got, want) {
		t.Fatalf("argv tail = %q", got)
	}
	envs := 0
	for _, a := range args {
		switch a {
		case "--env":
			envs++
		case "-e", "--env-file", "--entrypoint":
			t.Errorf("argv carries %s", a)
		}
	}
	if envs != 2 {
		t.Errorf("%d --env flags, want 2", envs)
	}
}

// TC-1219-11: the observed parse returns every network and Config.Env.
func TestParseObservedWorkerNetworksAndEnv(t *testing.T) {
	o, err := parseObservedWorker([]byte(`{"Config":{"Env":["A=1","HTTP_PROXY=x"]},` +
		`"NetworkSettings":{"Networks":{"rrps1":{},"rrpi1":{}}},"HostConfig":{"NetworkMode":"rrpi1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(o.Networks, []string{"rrpi1", "rrps1"}) || !reflect.DeepEqual(o.Env, []string{"A=1", "HTTP_PROXY=x"}) ||
		o.NetworkMode != "rrpi1" {
		t.Fatalf("observed networks %v, env %v, mode %q", o.Networks, o.Env, o.NetworkMode)
	}
}

// TC-1219-46 (#1224 condition 2, flag side): no spec the tests build lets
// createArgs set the hook variables, an env file or an entry point.
func TestCreateArgsNeverSetsTheHook(t *testing.T) {
	plain := testWorkerSpec()
	empty := testWorkerSpec()
	empty.Env = map[string]string{}
	for name, s := range map[string]WorkerSpec{"plain": plain, "empty env": empty, "every proxy key": proxySpec()} {
		args := createArgs(s)
		for i, a := range args {
			if a == "--env-file" || a == "--entrypoint" || strings.HasPrefix(a, "--env-file=") || strings.HasPrefix(a, "--entrypoint=") {
				t.Errorf("%s: argv carries %s", name, a)
			}
			if (a == "--env" || a == "-e") && i+1 < len(args) {
				k, _, _ := strings.Cut(args[i+1], "=")
				if strings.HasPrefix(k, "ACTIONS_RUNNER_HOOK_") || k == "RASPUTIN_JOBGATE_CONTAINER" {
					t.Errorf("%s: argv sets %s", name, k)
				}
			}
		}
	}
}

// fakeAttach is a scripted `docker start --attach` child.
type fakeAttach struct {
	mu      sync.Mutex
	args    []string
	stdin   []byte
	signals []os.Signal
	out     *io.PipeWriter
	// script writes the child's stdout; it runs once the child starts.
	script func(w *io.PipeWriter)
	// startErr fails the start itself.
	startErr error
	waited   chan struct{}
}

func (f *fakeAttach) run(_ context.Context, stdin []byte, args ...string) (*attachedProc, error) {
	f.mu.Lock()
	f.args = args
	f.stdin = append([]byte(nil), stdin...)
	f.mu.Unlock()
	if f.startErr != nil {
		return nil, f.startErr
	}
	pr, pw := io.Pipe()
	f.out = pw
	f.waited = make(chan struct{})
	go f.script(pw)
	return &attachedProc{
		Stdout: pr,
		Signal: func(s os.Signal) error {
			f.mu.Lock()
			f.signals = append(f.signals, s)
			f.mu.Unlock()
			_ = pw.CloseWithError(errors.New("killed"))
			return nil
		},
		Wait: func() error { close(f.waited); return nil },
	}, nil
}

const (
	testReady = "rasputin-runner-pool: rrp-shim: registration received"
	marker    = "UkFTUFVUSU4tTUFSS0VSLUNISUxE"
)

// TC-1219-12: the argv, the stdin bytes, the ready line, and the kill of the
// CLI child only; every failure is start_failed's error and never carries
// the child's output or the registration.
func TestStartWithStdin(t *testing.T) {
	id := strings.Repeat("c", 64)
	jit := []byte("QUJD")
	t.Run("ready", func(t *testing.T) {
		f := &fakeAttach{script: func(w *io.PipeWriter) {
			_, _ = io.WriteString(w, "noise "+marker+"\n"+testReady+"\n")
		}}
		w := &WorkerRuntime{attach: f.run}
		if err := w.StartWithStdin(context.Background(), id, jit, testReady); err != nil {
			t.Fatal(err)
		}
		if want := []string{"start", "--attach", "--interactive", "--", id}; !reflect.DeepEqual(f.args, want) {
			t.Errorf("argv %q", f.args)
		}
		if string(f.stdin) != "QUJD\n" {
			t.Errorf("stdin %q, want the registration and a newline", f.stdin)
		}
		if !reflect.DeepEqual(f.signals, []os.Signal{syscall.SIGKILL}) {
			t.Errorf("signals %v, want one SIGKILL to the child", f.signals)
		}
		<-f.waited
	})
	failures := map[string]func(w *io.PipeWriter){
		"exits first": func(w *io.PipeWriter) {
			_, _ = io.WriteString(w, marker+"\n")
			_ = w.Close()
		},
		"line too long": func(w *io.PipeWriter) {
			_, _ = io.WriteString(w, strings.Repeat(marker, maxStartLine/len(marker)+2)+"\n")
		},
	}
	for name, script := range failures {
		t.Run(name, func(t *testing.T) {
			f := &fakeAttach{script: script}
			err := (&WorkerRuntime{attach: f.run}).StartWithStdin(context.Background(), id, jit, testReady)
			if !errors.Is(err, ErrWorkerNotReady) || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "QUJD") {
				t.Fatalf("err = %v", err)
			}
			if len(f.signals) != 1 || f.signals[0] != syscall.SIGKILL {
				t.Errorf("signals %v", f.signals)
			}
		})
	}
	t.Run("no ready line within the bound", func(t *testing.T) {
		f := &fakeAttach{script: func(w *io.PipeWriter) { _, _ = io.WriteString(w, "still starting\n") }}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		err := (&WorkerRuntime{attach: f.run}).StartWithStdin(ctx, id, jit, testReady)
		if !errors.Is(err, ErrWorkerNotReady) || !reflect.DeepEqual(f.signals, []os.Signal{syscall.SIGKILL}) {
			t.Fatalf("err = %v, signals %v", err, f.signals)
		}
	})
	t.Run("the CLI does not start", func(t *testing.T) {
		f := &fakeAttach{startErr: errors.New("exec: docker: " + marker)}
		err := (&WorkerRuntime{attach: f.run}).StartWithStdin(context.Background(), id, jit, testReady)
		if err == nil || strings.Contains(err.Error(), marker) {
			t.Fatalf("err = %v", err)
		}
	})
}

// TC-1219-13: Kill's argv, an absent container, and a failure without the
// CLI's output.
func TestWorkerKill(t *testing.T) {
	r := &recordingExec{answers: []execAnswer{{}}}
	if err := (&WorkerRuntime{exec: r.run}).Kill(context.Background(), "w1"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"kill", "--", "w1"}; !reflect.DeepEqual(r.calls[0], want) {
		t.Errorf("argv %q", r.calls[0])
	}
	r = &recordingExec{answers: []execAnswer{{out: "Error response from daemon: No such container: w1", err: errors.New("exit status 1")}}}
	if err := (&WorkerRuntime{exec: r.run}).Kill(context.Background(), "w1"); err != nil {
		t.Errorf("absent container: %v", err)
	}
	r = &recordingExec{answers: []execAnswer{{out: "Error response from daemon: " + marker, err: errors.New("exit status 1")}}}
	err := (&WorkerRuntime{exec: r.run}).Kill(context.Background(), "w1")
	if err == nil || strings.Contains(err.Error(), marker) {
		t.Errorf("a failed kill = %v", err)
	}
}
