package runnerworker

// FT-A, TC-1219-33 to -37: the start verb on the dind fixture, through the
// real Service, WorkerRuntime.StartWithStdin and FileGenerationStore, with
// fnShim standing in for rrp-shim. What it proves: the registration reaches
// the worker's /rrp/cred and nowhere else this side of the bus (no inspect
// field, no argument list or environment on the daemon's side or the
// agent's, no log, no ack, no file under the daemon's root or the agent's
// state directory); a worker the network policy does not verify gets none;
// a worker is started once; a worker that exits or stays silent is
// start_failed. What it does not prove: the real rrp-shim and runner image
// (TC-1219-41, in runnerpool/test/functional.sh), the real network policy
// (FT-C), or Rasputin OS's own Docker and disks (TC-1219-43, the bench).

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// ftRegistration is a registration fnShim accepts: a base64 JSON map whose
// .runner is base64 JSON holding marker, and the decoded .runner. extra is
// added to the map (fnShim's "noready").
func ftRegistration(marker, extra string) (proto.RunnerJIT, string) {
	runner := `{"AgentId":7,"AgentName":"rrp-ft","Note":"` + marker + `"}`
	m := map[string]string{".runner": base64.StdEncoding.EncodeToString([]byte(runner)),
		".credentials": base64.StdEncoding.EncodeToString([]byte(`{"d":"` + marker + `"}`))}
	if extra != "" {
		m[extra] = "1"
	}
	b, _ := json.Marshal(m)
	return proto.RunnerJIT(base64.StdEncoding.EncodeToString(b)), runner
}

// b64Stable is the part of base64(pad + s + tail) that depends only on s:
// the encoding of every 3-byte group wholly inside s.
func b64Stable(s string, pad int) string {
	enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("A", pad) + s + "AAA"))
	from, to := 4*((pad+2)/3), 4*((pad+len(s))/3)
	return enc[from:to]
}

// needles is the marker plain, base64 at three alignments, and base64 of
// each of those at three alignments.
func needles(marker string) []string {
	out := []string{marker}
	for p := range 3 {
		inner := b64Stable(marker, p)
		out = append(out, inner)
		for q := range 3 {
			if n := b64Stable(inner, q); len(n) >= 8 {
				out = append(out, n)
			}
		}
	}
	return out
}

func newMarker(t *testing.T) string {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "RW1219M" + strings.ToUpper(hex.EncodeToString(b))
}

// grepIn runs grep -F with the needles from a file written through stdin,
// never in argv, in the dind container, and prints the matching regular
// files under paths. Regular files only: a running container's merged
// overlay holds FIFOs, which a plain grep -r would block on.
func (f *fixture) grepIn(t *testing.T, ns []string, paths ...string) string {
	t.Helper()
	put := exec.Command("docker", "exec", "-i", f.name, "sh", "-c", "cat > /tmp/rw1219-needles")
	put.Env = f.hostEnv
	put.Stdin = strings.NewReader(strings.Join(ns, "\n") + "\n")
	if out, err := put.CombinedOutput(); err != nil {
		t.Fatalf("write the needles: %v %s", err, out)
	}
	args := append([]string{"exec", f.name, "sh", "-c", `for p in "$@"; do [ -e "$p" ] && find "$p" -xdev -type f -exec grep -lF -f /tmp/rw1219-needles {} +; done; true`, "sh"}, paths...)
	cmd := exec.Command("docker", args...)
	cmd.Env = f.hostEnv
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}

// procSweep is every /proc/*/cmdline and environ in dind holding a needle.
func (f *fixture) procSweep(t *testing.T, ns []string) string {
	t.Helper()
	ps := f.host(t, "exec", f.name, "ps", "-o", "args")
	for _, n := range ns {
		if strings.Contains(ps, n) {
			return "ps args"
		}
	}
	return f.grepIn(t, ns, "/proc/1/environ", "/proc/self/environ") + f.dindProc(t, ns)
}

func (f *fixture) dindProc(t *testing.T, ns []string) string {
	t.Helper()
	cmd := exec.Command("docker", "exec", f.name, "sh", "-c",
		`for p in /proc/[0-9]*; do for x in cmdline environ; do grep -qF -f /tmp/rw1219-needles "$p/$x" 2>/dev/null && echo "$p/$x"; done; done; true`)
	cmd.Env = f.hostEnv
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}

// hostProcSampler samples this process's and every docker CLI child's
// cmdline and environ while a start runs (Linux only: the agent's side).
type hostProcSampler struct {
	mu   sync.Mutex
	hits []string
	seen int
	stop chan struct{}
	done chan struct{}
}

func sampleHostProcs(ns []string) *hostProcSampler {
	s := &hostProcSampler{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			pids, _ := filepath.Glob("/proc/[0-9]*")
			for _, p := range pids {
				cmdline, err := os.ReadFile(p + "/cmdline")
				if err != nil {
					continue
				}
				self := p == fmt.Sprintf("/proc/%d", os.Getpid())
				if !self && !strings.HasPrefix(string(cmdline), "docker\x00start\x00--attach") {
					continue
				}
				env, _ := os.ReadFile(p + "/environ")
				s.mu.Lock()
				if !self {
					s.seen++
				}
				for _, n := range ns {
					if strings.Contains(string(cmdline), n) || strings.Contains(string(env), n) {
						s.hits = append(s.hits, p)
					}
				}
				s.mu.Unlock()
			}
			select {
			case <-s.stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return s
}

func (s *hostProcSampler) finish() (hits []string, sawCLI int) {
	close(s.stop)
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits, s.seen
}

func startBytes(t *testing.T, svc *Service, log *lockedBuffer, cmd proto.RunnerWorkerStartCmd, bound time.Duration) proto.RunnerWorkerStartAck {
	t.Helper()
	b, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	return handleStart(ctx, tNode, svc, slogTo(log), b)
}

func startFT(t *testing.T, fx *fixture, e *fnEnv) {
	logs := &lockedBuffer{}
	e.log = logs
	svc := e.service(t)
	gen := uint64(100)
	admit := func(t *testing.T) proto.RunnerWorkerAdmitCmd {
		t.Helper()
		gen++
		cmd := fnCmd(gen, tAttempt)
		ack := admitCmd(t, svc, cmd)
		if !ack.OK {
			t.Fatalf("admit %+v", ack)
		}
		t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", "--", ack.ContainerID).CombinedOutput() }) // test residue only
		return cmd
	}
	state := func(cmd proto.RunnerWorkerAdmitCmd) string {
		return dind(t, "inspect", "-f", "{{.State.Status}}", "--", workerName(cmd.Scope))
	}
	var acks []string

	// TC-1219-33: delivery, with the decoded .runner as the positive control.
	t.Run("TC-1219-33 delivery", func(t *testing.T) {
		cmd := admit(t)
		marker := newMarker(t)
		jit, runner := ftRegistration(marker, "")
		ack := startBytes(t, svc, logs, proto.RunnerWorkerStartCmd{Version: 1, Admission: cmd, EncodedJITConfig: jit}, time.Minute)
		acks = append(acks, fmt.Sprint(ack))
		if !ack.OK {
			t.Fatalf("start %+v\n%s", ack, logs.String())
		}
		if got := dind(t, "exec", workerName(cmd.Scope), "cat", "/rrp/cred/.runner"); got != runner {
			t.Fatalf("/rrp/cred/.runner = %q, want %q", got, runner)
		}
		if st := state(cmd); st != "running" {
			t.Fatalf("after the CLI child was killed the worker is %s", st)
		}
	})

	// TC-1219-34: no registration without the network's verify.
	t.Run("TC-1219-34 no verify, no registration", func(t *testing.T) {
		dind(t, "rm", "-f", "--", workerName(fnCmd(gen, tAttempt).Scope))
		cmd := admit(t)
		e.policy.mu.Lock()
		e.policy.verifyErr = errors.New("a rule is missing")
		e.policy.mu.Unlock()
		defer func() { e.policy.mu.Lock(); e.policy.verifyErr = nil; e.policy.mu.Unlock() }()
		marker := newMarker(t)
		jit, _ := ftRegistration(marker, "")
		ack := startBytes(t, svc, logs, proto.RunnerWorkerStartCmd{Version: 1, Admission: cmd, EncodedJITConfig: jit}, time.Minute)
		acks = append(acks, fmt.Sprint(ack))
		if ack.Refusal != proto.RunnerWorkerNetworkPolicyUnavailable {
			t.Fatalf("ack %+v", ack)
		}
		if st := state(cmd); st != "created" {
			t.Fatalf("the worker is %s", st)
		}
		if hit := fx.grepIn(t, needles(marker), "/var/lib/docker", "/var/lib/containerd"); hit != "" {
			t.Fatalf("the needles are on the daemon's disk: %s", hit)
		}
	})

	// TC-1219-35: a started worker is started once, across a new Service.
	t.Run("TC-1219-35 duplicate start", func(t *testing.T) {
		dind(t, "rm", "-f", "--", workerName(fnCmd(gen, tAttempt).Scope))
		since := dind(t, "info", "--format", "{{.SystemTime}}")
		cmd := admit(t)
		jit, _ := ftRegistration(newMarker(t), "")
		start := proto.RunnerWorkerStartCmd{Version: 1, Admission: cmd, EncodedJITConfig: jit}
		if ack := startBytes(t, svc, logs, start, time.Minute); !ack.OK {
			t.Fatalf("first start %+v", ack)
		}
		if ack := startBytes(t, svc, logs, start, time.Minute); ack.Refusal != proto.RunnerWorkerAlreadyStarted {
			t.Fatalf("second start %+v", ack)
		}
		if ack := startBytes(t, e.service(t), logs, start, time.Minute); ack.Refusal != proto.RunnerWorkerAlreadyStarted {
			t.Fatalf("a new Service's start %+v", ack)
		}
		events := dind(t, "events", "--since", since, "--until", dind(t, "info", "--format", "{{.SystemTime}}"),
			"--filter", "container="+workerName(cmd.Scope), "--filter", "event=start", "--format", "{{.Action}}")
		if n := len(strings.Fields(events)); n != 1 {
			t.Fatalf("%d start events, want 1: %q", n, events)
		}
	})

	// TC-1219-36: the marker sweep, with positive controls.
	t.Run("TC-1219-36 marker absence", func(t *testing.T) {
		dind(t, "rm", "-f", "--", workerName(fnCmd(gen, tAttempt).Scope))
		cmd := admit(t)
		marker := newMarker(t)
		ns := needles(marker)
		jit, _ := ftRegistration(marker, "")
		var sampler *hostProcSampler
		if runtime.GOOS == "linux" {
			sampler = sampleHostProcs(ns)
		}
		ack := startBytes(t, svc, logs, proto.RunnerWorkerStartCmd{Version: 1, Admission: cmd, EncodedJITConfig: jit}, time.Minute)
		acks = append(acks, fmt.Sprint(ack))
		if sampler != nil {
			hits, saw := sampler.finish()
			if len(hits) != 0 {
				t.Errorf("the needles are in the agent's or the docker CLI's argv or environment: %v", hits)
			}
			t.Logf("sampled the docker CLI child %d time(s) during the start", saw)
		} else {
			t.Log("not Linux: the agent-side /proc sample is skipped (CI runs it)")
		}
		if !ack.OK {
			t.Fatalf("start %+v", ack)
		}
		name := workerName(cmd.Scope)
		// Positive controls: the needle is in /rrp/cred through exec, and a
		// decoy labelled with it is found by the same inspect sweep.
		if got := dind(t, "exec", name, "cat", "/rrp/cred/.runner"); !strings.Contains(got, marker) {
			t.Fatal("positive control: the marker is not in /rrp/cred")
		}
		decoy := dind(t, "create", "--label", "rw1219.decoy="+marker, fnRepo+"@"+fnDigests[runtime.GOARCH])
		if !strings.Contains(dind(t, "inspect", decoy), marker) || fx.grepIn(t, ns, "/var/lib/docker/containers/"+decoy) == "" {
			t.Fatal("positive control: the decoy's marker was not found")
		}
		dind(t, "rm", "-f", "--", decoy)
		sweep := func(when string) {
			t.Helper()
			all := strings.Fields(dind(t, "ps", "-aq"))
			for _, c := range all {
				ins := dind(t, "inspect", c)
				for _, n := range ns {
					if strings.Contains(ins, n) {
						t.Errorf("%s: docker inspect %s holds a needle", when, c)
					}
				}
				if l, _ := exec.Command("docker", "logs", c).CombinedOutput(); containsAny(string(l), ns) {
					t.Errorf("%s: docker logs %s holds a needle", when, c)
				}
			}
			if hit := fx.procSweep(t, ns); hit != "" {
				t.Errorf("%s: dind's processes hold a needle: %s", when, hit)
			}
			if hit := fx.grepIn(t, ns, "/var/lib/docker", "/var/lib/containerd", "/run/containerd", "/run/docker"); hit != "" {
				t.Errorf("%s: the daemon's files hold a needle: %s", when, hit)
			}
			if containsAny(logs.String(), ns) || containsAny(strings.Join(acks, " "), ns) {
				t.Errorf("%s: the agent's log or an ack holds a needle", when)
			}
			if hit := hostGrep(e.storeDir, ns); hit != "" {
				t.Errorf("%s: the agent's state directory holds a needle: %s", when, hit)
			}
		}
		sweep("running")
		dind(t, "kill", "--", name)
		sweep("after exit")
		dind(t, "rm", "-f", "--", name)
		sweep("after docker rm")
	})

	// TC-1219-37: a worker that exits first, or never reports, is
	// start_failed; the CLI child is gone and no needle is in the logs.
	t.Run("TC-1219-37 start failures", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			jit   func(m string) proto.RunnerJIT
			bound time.Duration
		}{
			{"exits first", func(m string) proto.RunnerJIT {
				b, _ := json.Marshal(map[string]string{".credentials": base64.StdEncoding.EncodeToString([]byte(m))})
				return proto.RunnerJIT(base64.StdEncoding.EncodeToString(b))
			}, time.Minute},
			{"never ready", func(m string) proto.RunnerJIT { j, _ := ftRegistration(m, "noready"); return j }, 5 * time.Second},
		} {
			t.Run(c.name, func(t *testing.T) {
				_, _ = exec.Command("docker", "rm", "-f", "--", workerName(fnCmd(gen, tAttempt).Scope)).CombinedOutput() // the previous case's
				cmd := admit(t)
				marker := newMarker(t)
				ack := startBytes(t, svc, logs, proto.RunnerWorkerStartCmd{Version: 1, Admission: cmd, EncodedJITConfig: c.jit(marker)}, c.bound)
				if ack.Refusal != proto.RunnerWorkerStartFailed {
					t.Fatalf("ack %+v", ack)
				}
				if runtime.GOOS == "linux" {
					if out, _ := exec.Command("pgrep", "-f", "docker start --attach --interactive -- "+workerName(cmd.Scope)).CombinedOutput(); strings.TrimSpace(string(out)) != "" {
						t.Errorf("the docker CLI child is still running: %s", out)
					}
				}
				l, _ := exec.Command("docker", "logs", workerName(cmd.Scope)).CombinedOutput()
				if containsAny(string(l), needles(marker)) || containsAny(logs.String(), needles(marker)) || containsAny(fmt.Sprint(ack), needles(marker)) {
					t.Error("a needle is in the logs or the ack")
				}
			})
		}
	})
}

func containsAny(s string, ns []string) bool {
	for _, n := range ns {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// hostGrep is the first file under dir holding a needle.
func hostGrep(dir string, ns []string) string {
	var hit string
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || hit != "" {
			return nil
		}
		b, _ := os.ReadFile(p)
		if containsAny(string(b), ns) {
			hit = p
		}
		return nil
	})
	return hit
}

func slogTo(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }
