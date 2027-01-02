package runnerworker

// The real runner image's contract (geekdojo/geekdojo-brain#1219, TC-1219-41
// and TC-1219-51): the image runpool/test/functional.sh just built, started
// through the shipped buildSpec, createArgs and StartWithStdin, so no flag is
// restated in shell.
//
// What it proves: the worker the agent would create from the image passes
// verify; the shim reads a synthetic registration (its server is .invalid,
// so the listener stays in its connect-retry loop), prints the ready line,
// is PID 1 with the listener as its child, and leaves the registration only
// in /rrp/cred behind root-owned links; /opt/runner is root's and read only
// to the job; nothing is written to the image's layer; docker stop ends the
// worker with the listener's own code; and #1224's job-started hook, run
// against that real CMD under --read-only, admits and refuses #1224's
// fixtures. What it does not prove: that GitHub accepts the runner or runs a
// job (TC-1219-42, TC-1219-50).
//
// It runs only when RASPUTIN_RUNNER_IMAGE names the image (repo@digest of
// one platform) and RASPUTIN_RUNNER_ARCH its architecture; with
// RASPUTIN_RUNNER_IMAGE_FUNCTIONAL=required a missing image fails rather
// than skips. RASPUTIN_RUNNER_EVENTS is proto/testdata/events. functional.sh
// sets all four, once per platform in the image record.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

const (
	imageGateEnv   = "RASPUTIN_RUNNER_IMAGE_FUNCTIONAL"
	imageEnv       = "RASPUTIN_RUNNER_IMAGE"
	imageArchEnv   = "RASPUTIN_RUNNER_ARCH"
	imageEventsEnv = "RASPUTIN_RUNNER_EVENTS"
	gateDir        = "/usr/local/lib/rasputin-runner-pool"
)

func imageUnder(t *testing.T) proto.RunnerWorkerImage {
	t.Helper()
	ref, arch := os.Getenv(imageEnv), os.Getenv(imageArchEnv)
	if ref == "" || arch == "" {
		if os.Getenv(imageGateEnv) == "required" {
			t.Fatalf("%s=required, but %s or %s is not set", imageGateEnv, imageEnv, imageArchEnv)
		}
		t.Skipf("set %s and %s to run the real runner image's contract", imageEnv, imageArchEnv)
	}
	repo, digest, ok := strings.Cut(ref, "@")
	if !ok {
		t.Fatalf("%s=%q is not repo@digest", imageEnv, ref)
	}
	return proto.RunnerWorkerImage{Repository: repo, Arch: arch, Digest: digest}
}

func dk(t *testing.T, args ...string) (string, error) {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func dkMust(t *testing.T, args ...string) string {
	t.Helper()
	out, err := dk(t, args...)
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// synthRSAParams is .credentials_rsaparams as the runner writes it (its
// RSAParametersSerializable: each field base64 of the big-endian integer),
// for a fresh synthetic key. The listener parses it as it starts; anything
// else ends it before it reaches its connect-retry loop (F-1219-27). The
// needle rides in an extra field the runner ignores.
func synthRSAParams(t *testing.T, needle string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k.Precompute()
	b64 := func(i *big.Int) string { return base64.StdEncoding.EncodeToString(i.Bytes()) }
	out, err := json.Marshal(map[string]string{
		"d": b64(k.D), "dp": b64(k.Precomputed.Dp), "dq": b64(k.Precomputed.Dq),
		"exponent": b64(big.NewInt(int64(k.E))), "inverseQ": b64(k.Precomputed.Qinv),
		"modulus": b64(k.N), "p": b64(k.Primes[0]), "q": b64(k.Primes[1]), "needle": needle,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// synthRegistration is a registration whose server is .invalid, holding
// needle in all three files, and the decoded .runner.
func synthRegistration(t *testing.T, needle string) (proto.RunnerJIT, string) {
	runner := fmt.Sprintf(`{"AgentId":7,"AgentName":"rrp-%s","PoolId":1,"PoolName":"N","ServerUrl":"https://pipelines.%s.invalid/x","ServerUrlV2":"https://broker.%s.invalid/","GitHubUrl":"https://github.invalid/acme","WorkFolder":"_work","Ephemeral":true,"DisableUpdate":true}`,
		strings.ToLower(needle), strings.ToLower(needle), strings.ToLower(needle))
	files := map[string]string{
		".runner":                base64.StdEncoding.EncodeToString([]byte(runner)),
		".credentials":           base64.StdEncoding.EncodeToString([]byte(`{"Scheme":"OAuth","Data":{"clientId":"` + needle + `","authorizationUrl":"https://auth.invalid/` + needle + `","requireFipsCryptography":"False"}}`)),
		".credentials_rsaparams": base64.StdEncoding.EncodeToString([]byte(synthRSAParams(t, needle))),
	}
	b, _ := json.Marshal(files)
	return proto.RunnerJIT(base64.StdEncoding.EncodeToString(b)), runner
}

// imageWorker is one worker of the image, started with the registration.
type imageWorker struct {
	id, needle, runner string
}

func startImageWorker(t *testing.T, img proto.RunnerWorkerImage, net string, gen uint64) imageWorker {
	t.Helper()
	cmd := fnCmd(gen, fmt.Sprintf("01HZ%022d", gen))
	cmd.Image = img
	att := NetworkAttachment{Networks: []string{net}, Env: map[string]string{
		"HTTP_PROXY": "http://rrp-proxy.invalid:3128", "HTTPS_PROXY": "http://rrp-proxy.invalid:3128",
		"http_proxy": "http://rrp-proxy.invalid:3128", "https_proxy": "http://rrp-proxy.invalid:3128",
		"NO_PROXY": "", "no_proxy": "",
	}}
	spec, ref := specFor(tNode, cmd, att)
	if ref != nil {
		t.Fatalf("specFor refused: %+v", ref)
	}
	rt := docker.NewWorkerRuntime()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	id, err := rt.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _, _ = dk(t, "rm", "-f", id) }) // test residue only
	o, err := rt.Inspect(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if bad := verify(spec, o); len(bad) != 0 {
		t.Fatalf("verify(the image's worker) = %v", bad)
	}
	needle := fmt.Sprintf("RRPNEEDLE%d%d", gen, time.Now().UnixNano())
	jit, runner := synthRegistration(t, needle)
	if err := rt.StartWithStdin(ctx, id, []byte(jit.Reveal()), proto.RunnerWorkerShimReadyLine); err != nil {
		logs, _ := dk(t, "logs", id)
		t.Fatalf("StartWithStdin: %v\n%s", err, logs)
	}
	return imageWorker{id: id, needle: needle, runner: runner}
}

// awaitLog waits for line in the worker's docker logs, for at most bound.
func awaitLog(t *testing.T, id, line string, bound time.Duration) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for {
		logs, _ := dk(t, "logs", id)
		if strings.Contains(logs, line) {
			return
		}
		if time.Now().After(deadline) {
			state, _ := dk(t, "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", id)
			tail, _ := dk(t, "logs", "--tail", "60", id)
			t.Fatalf("the worker never logged %q within %v; state %s, its last log lines:\n%s", line, bound, state, tail)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// noNeedle fails if the needle is in the container's inspect or logs.
func (w imageWorker) noNeedle(t *testing.T) {
	t.Helper()
	ins, _ := dk(t, "inspect", w.id)
	logs, _ := dk(t, "logs", w.id)
	enc := base64.StdEncoding.EncodeToString([]byte(w.needle))
	for what, s := range map[string]string{"inspect": ins, "logs": logs} {
		if strings.Contains(s, w.needle) || strings.Contains(s, enc[:len(enc)-4]) {
			t.Errorf("the registration's needle is in docker %s", what)
		}
	}
}

func TestRunnerImageContract(t *testing.T) {
	img := imageUnder(t)
	net := fmt.Sprintf("rrp-img-%d", time.Now().UnixNano())
	dkMust(t, "network", "create", "--internal", net)
	t.Cleanup(func() { _, _ = dk(t, "network", "rm", net) }) // test residue only
	t.Logf("TC-1219-41 runs %s for %s with the agent's exact flags: --read-only and the image's real CMD", img.Ref(), img.Arch)

	w := startImageWorker(t, img, net, 1)
	ex := func(args ...string) string {
		t.Helper()
		out, err := dk(t, append([]string{"exec", w.id}, args...)...)
		if err != nil {
			state, _ := dk(t, "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}", w.id)
			logs, _ := dk(t, "logs", "--tail", "60", w.id)
			t.Fatalf("docker exec %s: %v\n%s\nworker state %s, its last log lines:\n%s", strings.Join(args, " "), err, out, state, logs)
		}
		return out
	}

	if c := ex("cat", "/proc/1/cmdline"); !strings.Contains(c, "rrp-shim") {
		t.Errorf("PID 1 is %q, not rrp-shim", c)
	}
	children := ex("sh", "-c", `for p in /proc/[0-9]*; do [ "$(awk '{print $4}' "$p/stat" 2>/dev/null)" = 1 ] && cat "$p/comm"; done; true`)
	if !strings.Contains(children, "Runner.Listener") {
		t.Errorf("PID 1's children are %q, not the listener", children)
	}
	if out, err := dk(t, "exec", w.id, "sh", "-c", "ls /opt/runner/run.sh /opt/runner/run-helper.sh /opt/runner/run-helper.sh.template 2>/dev/null"); err == nil || out != "" {
		t.Errorf("run.sh or its helper is in /opt/runner: %q", out)
	}
	if st := ex("stat", "-c", "%U %G %a", "/opt/runner"); st != "root root 755" {
		t.Errorf("/opt/runner is %q", st)
	}
	if _, err := dk(t, "exec", "-u", "1001", w.id, "sh", "-c", "touch /opt/runner/x"); err == nil {
		t.Error("uid 1001 wrote to /opt/runner")
	}
	for _, f := range []string{".runner", ".credentials", ".credentials_rsaparams"} {
		if l := ex("stat", "-c", "%U %N", "/opt/runner/"+f); l != fmt.Sprintf("root '/opt/runner/%s' -> '/rrp/cred/%s'", f, f) {
			t.Errorf("/opt/runner/%s is %q", f, l)
		}
	}
	if got := ex("cat", "/opt/runner/.runner"); got != w.runner {
		t.Errorf(".runner = %q, want the decoded registration", got)
	}
	if left := ex("sh", "-c", "ls -A /home/runner | grep -E '^(\\.runner|\\.credentials.*|bin|externals|config\\.sh)$' || true"); left != "" {
		t.Errorf("/home/runner holds runner files: %q", left)
	}
	if diff := dkMust(t, "diff", w.id); diff != "" {
		t.Errorf("docker diff: %s", diff)
	}
	// docker stop sends TERM to rrp-shim, which passes it on as INT to the
	// listener's process group (F-1219-19). The listener logs that it is
	// cancelled at once, but with an unreachable server it finishes its
	// current connect retries before it exits: measured 196 s on Docker
	// 29.9.2 (arm64), its own code 0. The stop bound is well past that, so a
	// 137 here means the INT never arrived, not a slow exit.
	//
	// The INT must find the listener running: until its Runner has hooked
	// CtrlCHandler and left its config stage, .NET's default action ends it
	// with 130 (seen on the emulated arm64 leg, 112 ms after the stop). The
	// image sets ACTIONS_RUNNER_PRINT_LOG_TO_STDOUT, and the listener traces
	// RunAsync once both are done, so the stop waits for that line.
	awaitLog(t, w.id, "INFO Runner] RunAsync", 5*time.Minute)
	const stopBound = 540 * time.Second
	start := time.Now()
	dkMust(t, "stop", "-t", fmt.Sprint(int(stopBound/time.Second)), w.id)
	took := time.Since(start)
	state := dkMust(t, "inspect", "-f", "{{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}", w.id)
	logs, _ := dk(t, "logs", w.id)
	if took >= stopBound || strings.HasPrefix(state, "137 ") || !strings.HasSuffix(state, " false 0") {
		t.Errorf("docker stop: %s after %v, want the listener's own code within the timeout", state, took)
	}
	if !strings.Contains(logs, "Runner will be shutdown for UserCancelled") {
		t.Error("docker stop: the listener never logged that it was cancelled, so the INT did not reach it")
	}
	t.Logf("docker stop: exit code, OOMKilled, RestartCount = %s after %v", state, took)
	w.noNeedle(t)

	t.Run("TC-1219-51 the board check under the real CMD", func(t *testing.T) {
		events := os.Getenv(imageEventsEnv)
		if events == "" {
			if os.Getenv(imageGateEnv) == "required" {
				t.Fatalf("%s is not set", imageEventsEnv)
			}
			t.Skipf("set %s to proto/testdata/events", imageEventsEnv)
		}
		dir := t.TempDir()
		private := func(name string) string {
			b, err := os.ReadFile(filepath.Join(events, name))
			if err != nil {
				t.Fatal(err)
			}
			var v any
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			var walk func(any)
			walk = func(o any) {
				switch x := o.(type) {
				case map[string]any:
					if _, ok := x["private"]; ok {
						x["private"] = true
					}
					for _, e := range x {
						walk(e)
					}
				case []any:
					for _, e := range x {
						walk(e)
					}
				}
			}
			walk(v)
			out, _ := json.Marshal(v)
			p := filepath.Join(dir, "private-"+name)
			if err := os.WriteFile(p, out, 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		}
		unreadable := filepath.Join(dir, "unreadable.json")
		if err := os.WriteFile(unreadable, []byte("not json"), 0o644); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			event, ref, file, refusal string
		}{
			{"push", "refs/heads/develop", filepath.Join(events, "push.json"), ""},
			{"schedule", "refs/heads/develop", filepath.Join(events, "schedule.json"), ""},
			{"pull_request", "refs/pull/4/merge", private("pull_request.json"), ""},
			{"pull_request", "refs/pull/5/merge", private("pull_request-fork.json"), ""},
			{"pull_request", "refs/pull/4/merge", filepath.Join(events, "pull_request.json"), "event_refused"},
			{"issue_comment", "refs/heads/develop", filepath.Join(events, "issue_comment.json"), "event_refused"},
			{"push", "refs/heads/develop", unreadable, "event_unreadable"},
		}
		for i, c := range cases {
			w := startImageWorker(t, img, net, uint64(10+i))
			hookOut, running, hookErr := runHook(t, w, c.event, c.ref, c.file)
			state := dkMust(t, "inspect", "-f", "{{.State.ExitCode}} {{.State.OOMKilled}}", w.id)
			logs, _ := dk(t, "logs", w.id)
			name := c.event + " " + filepath.Base(c.file)
			if c.refusal == "" {
				pid1 := dkMust(t, "exec", w.id, "cat", "/proc/1/cmdline")
				if hookErr != nil || running != "true" || !strings.Contains(pid1, "rrp-shim") || strings.Contains(logs, "rasputin-jobgate") {
					t.Errorf("%s: hook %v %s, running %s, log %s", name, hookErr, hookOut, running, logs)
				}
				continue
			}
			line := fmt.Sprintf("rasputin-jobgate: refused reason=%s event=%s", c.refusal, c.event)
			exact := false
			for _, l := range strings.Split(logs, "\n") {
				exact = exact || l == line
			}
			if running != "false" || state != "137 false" || !exact {
				t.Errorf("%s: running %s, state %s, exact line %v; log %s", name, running, state, exact, logs)
			}
		}
	})

	// TC-1220-36: the facts the remove verb reads, on the real image: the
	// refused event's jobgate line through WorkerRuntime.Logs (the tail the
	// service reads) and proto.LastJobRefusal, and none for an admitted run.
	t.Run("TC-1220-36 the refusal line through Logs", func(t *testing.T) {
		events := os.Getenv(imageEventsEnv)
		if events == "" {
			if os.Getenv(imageGateEnv) == "required" {
				t.Fatalf("%s is not set", imageEventsEnv)
			}
			t.Skipf("set %s to proto/testdata/events", imageEventsEnv)
		}
		rt := docker.NewWorkerRuntime()
		for i, c := range []struct {
			event, ref, file string
			want             proto.JobRefusalReason
		}{
			{"issue_comment", "refs/heads/develop", filepath.Join(events, "issue_comment.json"), proto.JobEventRefused},
			{"push", "refs/heads/develop", filepath.Join(events, "push.json"), ""},
		} {
			w := startImageWorker(t, img, net, uint64(40+i))
			_, running, _ := runHook(t, w, c.event, c.ref, c.file)
			tail, err := rt.Logs(context.Background(), w.id, workerLogTail)
			if err != nil {
				t.Fatalf("%s: Logs: %v", c.event, err)
			}
			r, ok := proto.LastJobRefusal(tail)
			if c.want == "" {
				if ok || running != "true" {
					t.Errorf("%s: a refusal %+v on an admitted run (running %s)", c.event, r, running)
				}
				continue
			}
			if !ok || r.Reason != c.want || r.Event != c.event || running != "false" {
				t.Errorf("%s: refusal %+v %v, running %s; tail %s", c.event, r, ok, running, tail)
			}
		}
	})
}

// runHook copies the event file into w and runs #1224's job-started hook
// on it as the runner would, then reports whether the worker still runs
// after it (the hook ends a refused one within 5 s).
func runHook(t *testing.T, w imageWorker, event, ref, file string) ([]byte, string, error) {
	t.Helper()
	payload, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	put := exec.Command("docker", "exec", "-i", "-u", "1001", w.id, "sh", "-c", "cat > /tmp/e.json")
	put.Stdin = bytes.NewReader(payload)
	if out, err := put.CombinedOutput(); err != nil {
		t.Fatalf("copy the event: %v %s", err, out)
	}
	hook := exec.Command("docker", "exec", "-u", "1001", "-e", "GITHUB_EVENT_NAME="+event, "-e", "GITHUB_REF="+ref,
		"-e", "GITHUB_EVENT_PATH=/tmp/e.json", w.id, gateDir+"/job-started.sh")
	hookOut, hookErr := hook.CombinedOutput()
	start := time.Now()
	running := "true"
	for time.Since(start) < 5*time.Second {
		if running = dkMust(t, "inspect", "-f", "{{.State.Running}}", w.id); running != "true" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return hookOut, running, hookErr
}
