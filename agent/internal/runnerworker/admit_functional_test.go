package runnerworker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/shirou/gopsutil/v4/disk"
)

// The functional half of geekdojo/geekdojo-brain#1217 (TC-1217-25 to -33):
// the real Service, WorkerRuntime, ComposeBackend.Pull and
// FileGenerationStore against a real Docker daemon of the version Rasputin OS
// ships, 28.5.2. The daemon is a docker:28.5.2-dind container of the test's
// own, so the exclusivity checks see only the containers this test makes: the
// host daemon carries other suites' rasp_ projects in the same run. Only the
// network policy is a fake (it answers "none"; the real one is #1218's), and
// DiskFree reads the test's temp dir rather than the fixture's Docker root.
//
// It skips where Docker is absent, and RASPUTIN_RUNNERWORKER_FUNCTIONAL=
// required turns the skip into a failure: CI's `test (remaining modules)`
// step sets it, so on every PR this test must run and pass. See
// docs/testing-runner-worker.md.

const runnerWorkerFunctionalEnv = "RASPUTIN_RUNNERWORKER_FUNCTIONAL"

// dindImage is Docker 28.5.2, the version Rasputin OS ships, pinned by digest.
const dindImage = "docker:28.5.2-dind@sha256:2a232a42256f70d78e3cc5d2b5d6b3276710a0de0596c145f627ecfae90282ac"

// fnRepo is the repository the functional Service accepts in place of the
// runner image's: busybox 1.36.1, by its per-arch digest.
const fnRepo = "busybox"

var fnDigests = map[string]string{
	"arm64": "sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05",
	"amd64": "sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f",
}

// registryImage is the registry the fixture pushes its worker image to, so
// the image has a repository digest: registry 3.0.0's index, by digest. It
// is also the functional Service's egress proxy image, the second image the
// preload pulls and verifies (geekdojo/geekdojo-brain#1230).
const registryImage = "registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"

// fnWorkerRepo is the fixture's worker image repository: busybox with the
// runner image's hook environment (verify requires it,
// geekdojo/geekdojo-brain#1219) and fnShim as its CMD.
const fnWorkerRepo = "localhost:5000/rrp-fn-worker"

// fnShim stands in for rrp-shim: it reads one line from stdin, refuses one
// that is not base64, decodes the registration's .runner into /rrp/cred,
// prints the ready line and waits. A registration carrying "noready" is
// decoded but never reported, for the start's bound. Once ready it waits on
// the FIFO /rrp/cred/ctl and exits with the code written to it, so a test
// ends a worker with the code it chooses (geekdojo/geekdojo-brain#1220).
// Every value moves through builtins and stdin, never argv.
const fnShim = `IFS= read -r line || exit 3
case "$line" in ''|*[!A-Za-z0-9+/=]*) exit 4 ;; esac
json="$(printf '%s' "$line" | base64 -d)" || exit 5
r="$(printf '%s' "$json" | sed -n 's/.*"\.runner":"\([^"]*\)".*/\1/p')"
[ -n "$r" ] || exit 6
printf '%s' "$r" | base64 -d >/rrp/cred/.runner || exit 7
case "$json" in *noready*) unset line json r; exec sleep 86400 ;; esac
unset line json r
mkfifo /rrp/cred/ctl || exit 8
echo "` + proto.RunnerWorkerShimReadyLine + `"
IFS= read -r code </rrp/cred/ctl
exit "$code"`

// fnImage is the image the fixture's commands name: busybox until
// buildWorkerImage has pushed the worker image, then that image.
var fnImage = proto.RunnerWorkerImage{Repository: fnRepo, Arch: runtime.GOARCH, Digest: fnDigests[runtime.GOARCH]}

// buildWorkerImage derives the worker image from the busybox the preload
// pulled, pushes it to a registry inside the fixture so it has a repository
// digest, removes the registry and the build container, and returns the
// image. The images stay; no container is left.
func buildWorkerImage(t *testing.T) proto.RunnerWorkerImage {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	reg := "rrp-fn-registry-" + hex.EncodeToString(b)
	var pulled bool
	for attempt := 1; attempt <= 3 && !pulled; attempt++ {
		if out, err := exec.Command("docker", "pull", "--quiet", registryImage).CombinedOutput(); err == nil {
			pulled = true
		} else {
			t.Logf("pull %s (attempt %d of 3): %v %s", registryImage, attempt, err, out)
		}
	}
	if !pulled {
		t.Fatalf("docker pull %s failed 3 times", registryImage)
	}
	dind(t, "run", "-d", "--name", reg, "-p", "127.0.0.1:5000:5000", registryImage)
	defer dind(t, "rm", "-f", "--", reg)
	// The registry answers /v2/ once it serves; the bound only marks one that
	// never does as dead.
	deadline := time.Now().Add(time.Minute)
	for {
		if exec.Command("docker", "exec", reg, "wget", "-q", "-O-", "http://127.0.0.1:5000/v2/").Run() == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the fixture's registry never served /v2/")
		}
		time.Sleep(200 * time.Millisecond)
	}
	src := dind(t, "create", fnRepo+"@"+fnDigests[runtime.GOARCH])
	defer dind(t, "rm", "-f", "--", src)
	cmd, err := json.Marshal([]string{"/bin/sh", "-c", fnShim})
	if err != nil {
		t.Fatal(err)
	}
	tag := fnWorkerRepo + ":1"
	dind(t, "commit",
		"--change", "ENV ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/lib/rasputin-runner-pool/job-started.sh",
		"--change", "ENV RASPUTIN_JOBGATE_CONTAINER=1",
		"--change", "CMD "+string(cmd),
		src, tag)
	dind(t, "push", "--quiet", tag)
	repoDigest := dind(t, "image", "inspect", "--format", "{{index .RepoDigests 0}}", "--", tag)
	_, digest, ok := strings.Cut(repoDigest, "@")
	if !ok {
		t.Fatalf("the pushed image has no repository digest: %q", repoDigest)
	}
	return proto.RunnerWorkerImage{Repository: fnWorkerRepo, Arch: runtime.GOARCH, Digest: digest}
}

// fixture is the dind daemon: hostEnv reaches the host's daemon, and the
// process environment (set by startDind) reaches the fixture.
type fixture struct {
	hostEnv []string
	// name is the dind container's name on the host.
	name string
}

func requireDocker(t *testing.T) {
	t.Helper()
	required := os.Getenv(runnerWorkerFunctionalEnv) == "required"
	skip := func(why string) {
		t.Helper()
		if required {
			t.Fatalf("%s=required but %s", runnerWorkerFunctionalEnv, why)
		}
		t.Skip(why)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		skip("docker not on PATH: " + err.Error())
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		skip("docker daemon unreachable: " + err.Error() + " " + strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("docker", "compose", "version").CombinedOutput(); err != nil {
		skip("docker compose plugin unavailable: " + err.Error() + " " + strings.TrimSpace(string(out)))
	}
	if _, ok := fnDigests[runtime.GOARCH]; !ok {
		skip("no busybox digest for " + runtime.GOARCH)
	}
}

func (f *fixture) host(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", args...)
	cmd.Env = f.hostEnv
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("host docker %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// startDind starts the fixture daemon and points this process's docker CLI
// at it; extra are further host `docker run` flags for the fixture's
// container (TC-1230-30 bounds its memory). Only the container it started is
// stopped, by name; --rm removes it and everything inside it.
func startDind(t *testing.T, extra ...string) *fixture {
	t.Helper()
	f := &fixture{hostEnv: os.Environ()}
	var pulled bool
	for attempt := 1; attempt <= 3 && !pulled; attempt++ {
		cmd := exec.Command("docker", "pull", "--quiet", dindImage)
		cmd.Env = f.hostEnv
		out, err := cmd.CombinedOutput()
		if err == nil {
			pulled = true
			break
		}
		t.Logf("docker pull %s failed (attempt %d of 3): %v %s", dindImage, attempt, err, out)
	}
	if !pulled {
		t.Fatalf("docker pull %s failed 3 times", dindImage)
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	name := "rasputin-rw1217-" + hex.EncodeToString(b)
	f.name = name
	run := append([]string{"run", "-d", "--privileged", "--rm", "--name", name, "-e", "DOCKER_TLS_CERTDIR=/certs",
		"-p", "127.0.0.1::2376"}, extra...)
	f.host(t, append(run, dindImage)...)
	t.Cleanup(func() {
		cmd := exec.Command("docker", "stop", name)
		cmd.Env = f.hostEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("stop the fixture %s: %v %s", name, err, out)
		}
	})
	waitForAPI(t, f.hostEnv, name)
	var addr string
	for _, l := range strings.Split(f.host(t, "port", name, "2376"), "\n") {
		if strings.HasPrefix(l, "127.0.0.1:") {
			addr = strings.TrimSpace(l)
		}
	}
	if addr == "" {
		t.Fatal("the fixture publishes no 127.0.0.1 port")
	}
	// The certs stay in the container; the client half is copied out, so no
	// root-owned file lands in the temp dir.
	certs := filepath.Join(t.TempDir(), "client")
	f.host(t, "cp", name+":/certs/client", certs)
	t.Setenv("DOCKER_HOST", "tcp://"+addr)
	t.Setenv("DOCKER_TLS_VERIFY", "1")
	t.Setenv("DOCKER_CERT_PATH", certs)
	t.Setenv("DOCKER_CONTEXT", "")
	_ = os.Unsetenv("DOCKER_CONTEXT") // restored by the Setenv above
	if v := dind(t, "version", "--format", "{{.Server.Version}}"); v != "28.5.2" {
		t.Fatalf("fixture server version %q, want 28.5.2", v)
	}
	return f
}

// waitForAPI follows the fixture's log until the daemon says its TCP API is
// listening. The bound only marks a fixture that never starts as dead.
func waitForAPI(t *testing.T, env []string, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "logs", "-f", name)
	cmd.Env = env
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "API listen on [::]:2376") {
			return
		}
	}
	t.Fatalf("the fixture's daemon never listened: %v", sc.Err())
}

// dind runs the docker CLI against the fixture.
func dind(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func psAll(t *testing.T) []string {
	t.Helper()
	ids := strings.Fields(dind(t, "ps", "-aq", "--no-trunc"))
	slices.Sort(ids)
	return ids
}

// imageList is the fixture's images by repository, tag, digest, ID and
// size. Never the default table: its CREATED column is an age ("5 seconds
// ago"), so two listings of an unchanged store differ once a second passes
// after buildWorkerImage commits a fresh image.
func imageList(t *testing.T) string {
	t.Helper()
	return dind(t, "image", "ls", "--digests", "--no-trunc", "--format", "{{.Repository}} {{.Tag}} {{.Digest}} {{.ID}} {{.Size}}")
}

// nonePolicy is the fake network policy: every worker is on "none". It
// counts Lookup, so a replay is shown to have asked it.
type nonePolicy struct {
	mu        sync.Mutex
	network   string
	lookups   int
	verifyErr error
}

func (p *nonePolicy) Prepare(context.Context, WorkerRef) (NetworkAttachment, error) {
	return NetworkAttachment{Networks: []string{"none"}}, nil
}

func (p *nonePolicy) Lookup(context.Context, WorkerRef) (NetworkAttachment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lookups++
	if p.network != "" {
		return NetworkAttachment{Networks: []string{p.network}}, nil
	}
	return NetworkAttachment{Networks: []string{"none"}}, nil
}

func (p *nonePolicy) Verify(context.Context, WorkerRef) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifyErr
}

func (p *nonePolicy) Release(context.Context, WorkerRef) error { return nil }

type fnEnv struct {
	// repo is the repository the Service accepts.
	repo     string
	storeDir string
	tmpDir   string
	policy   *nonePolicy
	puller   *docker.ComposeBackend
	ncpu     int
	// log is where the Service logs: stderr, or FT-A's buffer.
	log io.Writer
	// pub records the exit events every Service publishes.
	pub *fakePublisher
	// netMem, when set, is the worker network's memory the Service keeps
	// out of the budget in place of the proxy's 96 MiB.
	netMem uint64
}

// networkMemory is the NetworkMemoryBytes the fixture's Service is built
// with.
func (e *fnEnv) networkMemory() uint64 {
	if e.netMem != 0 {
		return e.netMem
	}
	return 96 << 20
}

// publisher is the recording publisher every Service of the run shares.
func (e *fnEnv) publisher() *fakePublisher {
	if e.pub == nil {
		e.pub = &fakePublisher{}
	}
	return e.pub
}

// lockedBuffer is a log sink the test reads while the Service writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (e *fnEnv) service(t *testing.T) *Service {
	t.Helper()
	svc, err := NewService(Options{
		NodeID: tNode, Arch: runtime.GOARCH, Repository: e.repo,
		Runtime: docker.NewWorkerRuntime(), Puller: e.puller, Store: NewFileGenerationStore(e.storeDir),
		Network: e.policy, Publisher: e.publisher(), NetworkMemoryBytes: e.networkMemory(), ProxyImage: registryImage,
		DiskFree: func(string) (uint64, error) {
			u, err := disk.Usage(e.tmpDir)
			if err != nil {
				return 0, err
			}
			return u.Free, nil
		},
		Log: slog.New(slog.NewTextHandler(e.logTo(), nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func (e *fnEnv) logTo() io.Writer {
	if e.log != nil {
		return e.log
	}
	return os.Stderr
}

func fnCmd(gen uint64, attempt string) proto.RunnerWorkerAdmitCmd {
	return proto.RunnerWorkerAdmitCmd{
		Version: 1, NodeID: tNode, CorrelationID: fmt.Sprintf("fn-%d", gen),
		Scope: proto.RunnerWorkerScope{PoolID: tPool, Generation: gen, AttemptID: attempt},
		Image: fnImage,
		Reach: proto.RunnerWorkerReach{EgressMode: "github"},
	}
}

func fnPreload(floor uint64) proto.RunnerWorkerPreloadCmd {
	return proto.RunnerWorkerPreloadCmd{
		Version: 1, NodeID: tNode, CorrelationID: "fn-preload",
		Image:            proto.RunnerWorkerImage{Repository: fnRepo, Arch: runtime.GOARCH, Digest: fnDigests[runtime.GOARCH]},
		MinFreeDiskBytes: floor,
	}
}

func admitBytes(t *testing.T, svc *Service, body []byte) proto.RunnerWorkerAdmitAck {
	t.Helper()
	return handleAdmit(context.Background(), tNode, svc, slog.New(slog.DiscardHandler), body)
}

func admitCmd(t *testing.T, svc *Service, cmd proto.RunnerWorkerAdmitCmd) proto.RunnerWorkerAdmitAck {
	t.Helper()
	b, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	return admitBytes(t, svc, b)
}

// refusedLeavingNothing asserts ack is refusal want and the node's
// containers are what they were.
func refusedLeavingNothing(t *testing.T, ack proto.RunnerWorkerAdmitAck, want proto.RunnerWorkerRefusal, before []string) {
	t.Helper()
	if ack.OK || ack.Refusal != want {
		t.Fatalf("ack %+v, want %s", ack, want)
	}
	if after := psAll(t); !slices.Equal(after, before) {
		t.Fatalf("containers changed: %v -> %v", before, after)
	}
}

func TestRunnerWorkerFunctional(t *testing.T) {
	requireDocker(t)
	fx := startDind(t)
	ncpu := 0
	if _, err := fmt.Sscan(dind(t, "info", "--format", "{{.NCPU}}"), &ncpu); err != nil || ncpu < 1 {
		t.Fatalf("NCPU %d, %v", ncpu, err)
	}
	var memTotal int64
	if _, err := fmt.Sscan(dind(t, "info", "--format", "{{.MemTotal}}"), &memTotal); err != nil || memTotal < 1 {
		t.Fatalf("MemTotal %d, %v", memTotal, err)
	}
	cb, err := docker.NewComposeBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &fnEnv{repo: fnRepo, storeDir: filepath.Join(t.TempDir(), "runner-worker"), tmpDir: t.TempDir(), policy: &nonePolicy{}, puller: cb, ncpu: ncpu}
	svc := e.service(t)
	ref := fnRepo + "@" + fnDigests[runtime.GOARCH]
	t.Cleanup(func() {
		fnImage = proto.RunnerWorkerImage{Repository: fnRepo, Arch: runtime.GOARCH, Digest: fnDigests[runtime.GOARCH]}
	})
	pre := func(c proto.RunnerWorkerPreloadCmd) proto.RunnerWorkerPreloadAck {
		b, _ := json.Marshal(c)
		return handlePreload(context.Background(), tNode, svc, slog.New(slog.DiscardHandler), b)
	}

	// TC-1217-25, rewritten for geekdojo/geekdojo-brain#1230 (F-1230-15):
	// the preload pulls the runner image and the proxy image, and checks
	// free disk only when a pull is needed. The low-disk refusal runs with
	// an image absent, first both and then the proxy alone; with both
	// present the same low floor answers OK and changes nothing.
	t.Run("TC-1217-25 preload", func(t *testing.T) {
		u, err := disk.Usage(e.tmpDir)
		if err != nil {
			t.Fatal(err)
		}
		low := fnPreload(u.Free + 1<<40)
		lowDisk := func(t *testing.T) {
			t.Helper()
			before := imageList(t)
			if ack := pre(low); ack.Refusal != proto.RunnerWorkerInsufficientDisk {
				t.Fatalf("low-disk preload %+v", ack)
			}
			if after := imageList(t); after != before {
				t.Fatalf("images changed on a refused preload:\n%s\n%s", before, after)
			}
		}
		lowDisk(t)
		if ack := pre(fnPreload(1 << 20)); !ack.OK {
			t.Fatalf("preload %+v", ack)
		}
		for _, r := range []string{ref, registryImage} {
			dind(t, "image", "inspect", "--format", "{{.Id}}", "--", r)
		}
		id := dind(t, "image", "inspect", "--format", "{{.Id}}", "--", ref)
		listed := imageList(t)
		if ack := pre(low); !ack.OK {
			t.Fatalf("repeat preload with both images present and a low floor %+v", ack)
		}
		if again := dind(t, "image", "inspect", "--format", "{{.Id}}", "--", ref); again != id || imageList(t) != listed {
			t.Fatal("the repeat preload changed the image store")
		}
		dind(t, "image", "rm", "--", registryImage)
		lowDisk(t)
		if ack := pre(fnPreload(1 << 20)); !ack.OK {
			t.Fatalf("preload of the missing proxy image %+v", ack)
		}
		dind(t, "image", "inspect", "--format", "{{.Id}}", "--", registryImage)
	})

	// From here the commands name the worker image, which carries the hook
	// environment verify requires.
	fnImage = buildWorkerImage(t)
	e.repo = fnImage.Repository
	svc = e.service(t)

	var worker string
	// TC-1217-26: a worker within enforced limits.
	t.Run("TC-1217-26 admit", func(t *testing.T) {
		ack := admitCmd(t, svc, fnCmd(1, tAttempt))
		if !ack.OK || ack.ContainerID == "" {
			t.Fatalf("ack %+v", ack)
		}
		worker = ack.ContainerID
		var ci map[string]any
		if err := json.Unmarshal([]byte(dind(t, "container", "inspect", "--format", "{{json .}}", "--", worker)), &ci); err != nil {
			t.Fatal(err)
		}
		get := func(path string) any {
			var v any = ci
			for _, p := range strings.Split(path, ".") {
				v = v.(map[string]any)[p]
			}
			return v
		}
		eq := func(path string, want any) {
			t.Helper()
			got, _ := json.Marshal(get(path))
			w, _ := json.Marshal(want)
			if string(got) != string(w) {
				t.Errorf("%s = %s, want %s", path, got, w)
			}
		}
		empty := func(path string) {
			t.Helper()
			switch v := get(path).(type) {
			case nil:
			case []any:
				if len(v) > 0 {
					t.Errorf("%s = %v, want empty", path, v)
				}
			default:
				t.Errorf("%s = %v, want empty", path, v)
			}
		}
		c := fnCmd(1, tAttempt)
		// The limits come from the daemon's own totals (#1230).
		b, r := budgetFor(docker.WorkerInfo{NCPU: ncpu, MemTotal: memTotal}, e.networkMemory())
		if r != nil {
			t.Fatalf("the fixture daemon's totals give no budget: %v", r)
		}
		sc := b.Scratch
		eq("State.Status", "created")
		eq("State.Running", false)
		eq("Config.User", "1001:1001")
		eq("Config.Image", fnImage.Ref())
		eq("Config.OpenStdin", true)
		eq("HostConfig.Memory", b.MemoryBytes)
		eq("HostConfig.MemorySwap", b.MemoryBytes)
		eq("HostConfig.NanoCpus", b.CPUMillis*1_000_000)
		eq("HostConfig.PidsLimit", b.Pids)
		eq("HostConfig.OomScoreAdj", docker.WorkerOOMScoreAdj)
		eq("HostConfig.Tmpfs", map[string]string{
			"/home/runner":      fmt.Sprintf("exec,size=%d,uid=1001", sc.HomeBytes),
			"/opt/runner/_work": fmt.Sprintf("exec,size=%d,uid=1001", sc.WorkBytes),
			"/tmp":              fmt.Sprintf("exec,size=%d", sc.TmpBytes),
			"/opt/runner/_diag": fmt.Sprintf("noexec,size=%d,uid=1001", sc.DiagBytes),
			"/rrp/cred":         "noexec,size=1048576,mode=0700,uid=1001",
		})
		eq("HostConfig.CapDrop", []string{"ALL"})
		eq("HostConfig.SecurityOpt", []string{"no-new-privileges"})
		eq("HostConfig.ReadonlyRootfs", true)
		eq("HostConfig.Privileged", false)
		eq("HostConfig.Ulimits", []map[string]any{{"Name": "core", "Hard": 0, "Soft": 0}})
		eq("HostConfig.Sysctls", map[string]string{"net.ipv6.conf.all.disable_ipv6": "1"})
		eq("HostConfig.RestartPolicy.Name", "no")
		eq("HostConfig.NetworkMode", "none")
		eq("HostConfig.LogConfig.Config", map[string]string{"max-size": "10m"})
		empty("HostConfig.Binds")
		empty("HostConfig.Mounts")
		empty("HostConfig.Devices")
		empty("Mounts")
		labels, _ := get("Config.Labels").(map[string]any)
		for k, v := range workerLabels(tNode, c.Scope) {
			if labels[k] != v {
				t.Errorf("Config.Labels[%s] = %v, want %s", k, labels[k], v)
			}
		}
	})

	// TC-1217-27: versions and unknown fields leave no container.
	t.Run("TC-1217-27 version and unknown fields", func(t *testing.T) {
		before := psAll(t)
		base, _ := json.Marshal(fnCmd(2, tAttempt))
		with := func(extra string) []byte {
			return []byte(strings.TrimSuffix(string(base), "}") + "," + extra + "}")
		}
		v2 := strings.Replace(string(base), `"version":1`, `"version":2`, 1)
		refusedLeavingNothing(t, admitBytes(t, svc, []byte(v2)), proto.RunnerWorkerUnsupportedVersion, before)
		refusedLeavingNothing(t, admitBytes(t, svc, with(`"binds":["/:/host"]`)), proto.RunnerWorkerMalformed, before)
		refusedLeavingNothing(t, admitBytes(t, svc, with(`"privileged":true`)), proto.RunnerWorkerMalformed, before)
	})

	// TC-1217-29: the replay re-verifies, against the policy's network.
	t.Run("TC-1217-29 replay", func(t *testing.T) {
		before := psAll(t)
		ack := admitCmd(t, svc, fnCmd(1, tAttempt))
		if !ack.OK || !ack.Replayed || ack.ContainerID != worker {
			t.Fatalf("ack %+v", ack)
		}
		if after := psAll(t); !slices.Equal(after, before) {
			t.Fatalf("containers changed: %v -> %v", before, after)
		}
		if e.policy.lookups == 0 {
			t.Fatal("the replay never asked the policy for the network")
		}
		// A policy that expects another network refuses the same worker.
		e.policy.network = "bridge"
		refusedLeavingNothing(t, admitCmd(t, svc, fnCmd(1, tAttempt)), proto.RunnerWorkerLimitNotEnforced, before)
		e.policy.network = ""
		fnRemove(t, svc, fnCmd(1, tAttempt).Scope)
	})

	// TC-1217-28: a stale generation, including across a restart.
	t.Run("TC-1217-28 stale generation", func(t *testing.T) {
		ack := admitCmd(t, svc, fnCmd(7, tAttempt))
		if !ack.OK {
			t.Fatalf("generation 7: %+v", ack)
		}
		fnRemove(t, svc, fnCmd(7, tAttempt).Scope)
		before := psAll(t)
		for _, c := range []proto.RunnerWorkerAdmitCmd{fnCmd(6, tAttempt), fnCmd(7, tOther)} {
			a := admitCmd(t, svc, c)
			refusedLeavingNothing(t, a, proto.RunnerWorkerStaleGeneration, before)
			if a.CurrentGeneration != 7 {
				t.Errorf("CurrentGeneration %d", a.CurrentGeneration)
			}
		}
		restarted := e.service(t)
		a := admitCmd(t, restarted, fnCmd(6, tAttempt))
		refusedLeavingNothing(t, a, proto.RunnerWorkerStaleGeneration, before)
		if a.CurrentGeneration != 7 {
			t.Errorf("after a restart CurrentGeneration %d", a.CurrentGeneration)
		}
	})

	// TC-1217-30, rewritten for geekdojo/geekdojo-brain#1230 (F-1230-15):
	// the budget left the command, so a command can no longer ask for more
	// than the node has. The agent reads the real daemon's totals: a node
	// whose memory total leaves under 256 MiB once the reserves are kept is
	// refused insufficient_capacity, leaving nothing. (A worker's limits
	// equal budgetFor of the real totals: TC-1217-26. The disk floor is
	// TC-1230-24's.)
	t.Run("TC-1217-30 capacity", func(t *testing.T) {
		before := psAll(t)
		tight := *e
		tight.netMem = uint64(memTotal) // the reserve takes every byte the daemon reports
		refusedLeavingNothing(t, admitCmd(t, tight.service(t), fnCmd(10, tAttempt)), proto.RunnerWorkerInsufficientCapacity, before)
	})

	// TC-1230-29 (replaces TC-1217-31's app branch and its "another worker"
	// subtest; Epic grant condition 2027-01-01, F-1230-13): on the real
	// daemon, an app beside a job passes, and another job's worker or its
	// leftover proxy alone is refused conflict, naming it; a record still
	// owning an attempt is refused cleanup_unresolved. No refusal leaves a
	// container.
	t.Run("TC-1230-29 only another job blocks", func(t *testing.T) {
		logs := &lockedBuffer{}
		ce := *e
		ce.log = logs
		csvc := ce.service(t)
		gen := uint64(20)
		scopeArgs := func(labels map[string]string) []string {
			var out []string
			for _, k := range slices.Sorted(maps.Keys(labels)) {
				out = append(out, "--label", k+"="+labels[k])
			}
			return out
		}
		otherScope := proto.RunnerWorkerScope{PoolID: tPool, Generation: 3, AttemptID: tOther}

		t.Run("(a) beside an app's running container", func(t *testing.T) {
			app := dind(t, "run", "-d", "--label", "com.docker.compose.project=rasp_01hzzzzzzzzzzzzzzzzzzzzzzz", ref, "sleep", "86400")
			defer dind(t, "rm", "-f", "--", app)
			gen++
			ack := admitCmd(t, csvc, fnCmd(gen, tAttempt))
			if !ack.OK {
				t.Fatalf("beside an app: %+v", ack)
			}
			if adj := dind(t, "container", "inspect", "--format", "{{.HostConfig.OomScoreAdj}}", "--", ack.ContainerID); adj != "900" {
				t.Errorf("the worker's HostConfig.OomScoreAdj is %s, want 900", adj)
			}
			fnRemove(t, csvc, fnCmd(gen, tAttempt).Scope)
		})
		for name, labels := range map[string]map[string]string{
			"(b) another attempt's worker": workerLabels(tNode, otherScope),
			// The label set TC-1219-39 proves real runnernet gives its proxy.
			"(c) another attempt's leftover proxy alone": func() map[string]string {
				l := proto.RunnerWorkerScopeLabels(tNode, otherScope)
				l["rasputin.runnernet"] = "rrp-leftover"
				return l
			}(),
		} {
			t.Run(name, func(t *testing.T) {
				id := dind(t, append(append([]string{"create"}, scopeArgs(labels)...), ref)...)
				id = id[strings.LastIndex(id, "\n")+1:]
				defer dind(t, "rm", "-f", "--", id)
				before := psAll(t)
				gen++
				refusedLeavingNothing(t, admitCmd(t, csvc, fnCmd(gen, tAttempt)), proto.RunnerWorkerConflict, before)
				if !strings.Contains(logs.String(), id) {
					t.Fatalf("the refusal's conflicts do not name %s:\n%s", id, logs.String())
				}
			})
		}
		t.Run("(d) a record still owning an attempt", func(t *testing.T) {
			gen++
			a := fnCmd(gen, tAttempt)
			ack := admitCmd(t, csvc, a)
			if !ack.OK {
				t.Fatalf("attempt A: %+v", ack)
			}
			dind(t, "rm", "-f", "--", ack.ContainerID)
			before := psAll(t)
			gen++
			refusedLeavingNothing(t, admitCmd(t, csvc, fnCmd(gen, tOther)), proto.RunnerWorkerCleanupUnresolved, before)
			fnRemove(t, csvc, a.Scope)
		})
	})

	// TC-1217-32: an arbitrary image is refused on a real daemon.
	t.Run("TC-1217-32 arbitrary image", func(t *testing.T) {
		before, images := psAll(t), imageList(t)
		alpine := fnCmd(40, tAttempt)
		alpine.Image.Repository = "docker.io/library/alpine"
		refusedLeavingNothing(t, admitCmd(t, svc, alpine), proto.RunnerWorkerImageNotAllowed, before)
		tagged := fnCmd(41, tAttempt)
		tagged.Image.Repository = fnImage.Repository + ":1"
		refusedLeavingNothing(t, admitCmd(t, svc, tagged), proto.RunnerWorkerMalformed, before)
		if imageList(t) != images {
			t.Fatal("the image store changed")
		}
	})

	startFT(t, fx, e)
	teardownFT(t, fx, e)
}
