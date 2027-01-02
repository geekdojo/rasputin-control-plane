//go:build linux

package runnernet

// The CI functional test of geekdojo/geekdojo-brain#1218: TC-1218-21 to
// TC-1218-29 and TC-1218-34, as root, against the real Docker, Compose, Squid
// and iptables of the machine it runs on.
//
// What it proves: a unit runs as a Compose project and a worker with every
// switch off reaches GitHub through its proxy and nothing else; with Home
// network on, the host, docker0, another app's bridge, a sibling unit and
// the metadata address stay denied while a LAN stand-in is reachable through
// the default environment (NO_PROXY); IPv6 is dropped by the ip6 mangle rule
// on every bridge, not by the sysctl; a missing policy or roster changes
// nothing; Teardown leaves an app's networking as it was and keeps the rules
// while a container stays attached; a failed proxy refuses; the real watcher
// follows roster rewrites with no probe ever getting through.
//
// What it does not prove: the Rasputin kernel and its legacy iptables
// backend (CI's runner uses the nft backend), Tailscale, the real roster, or
// daemon restarts. Those are bench cases RPT-06 to RPT-09 in the
// rasputin-runner-pool-test skill.
//
// A network namespace on a veth pair stands in for a LAN device and a
// cluster address (10.231.0.2 in the injected LAN prefix 10.231.0.0/24),
// listening on 22 and 443 with plain HTTP.
//
// How to run it: as root on Linux with Docker, Compose, iproute2, ping and
// iptables,
//
//	go test -c -o /tmp/runnernet.test ./agent/internal/runnernet
//	sudo RASPUTIN_RUNNERNET_FUNCTIONAL=required /tmp/runnernet.test -test.v -test.run '^TestRunnernetFunctional'
//
// Without root or a tool it skips, and with the switch set to required the
// skip is a failure. CI's backend job runs it that way. It pulls three
// digest-pinned images.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnerworker"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

const fnSwitch = "RASPUTIN_RUNNERNET_FUNCTIONAL"

// The pinned images: the spike's Squid, and two probes.
const (
	fnSquidImage = "ubuntu/squid:7.2-26.04_stable@sha256:804e006966ccaf619cc08a95f1a87a4baad89bf653c0b4737311d3d33e25b6e3"
	fnCurlImage  = "curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c"
	fnNginxImage = "nginx:1.31.11-alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8"
)

// The stand-in LAN and its device.
const (
	fnLAN       = "10.231.0.0/24"
	fnHostAddr  = "10.231.0.1"
	fnStandIn   = "10.231.0.2"
	fnNetns     = "rnfstand"
	fnHostVeth  = "rnfh0"
	fnNsVeth    = "rnfs0"
	fnHostPort  = "18222"
	fnAppProj   = "rnfapp1218"
	fnAppPort   = "18080"
	fnDocker0Ct = "rnf-docker0"
)

// fnStep is each step's one long bound: far past what a step takes, it only
// marks a step dead.
const fnStep = 60 * time.Second

func fnSkipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv(fnSwitch) == "required" {
		t.Fatalf(format+" ("+fnSwitch+"=required)", args...)
	}
	t.Skipf(format, args...)
}

// fnEngine is the real DockerEngine with a hook before Up, for TC-1218-27.
type fnEngine struct {
	*DockerEngine
	mu       sync.Mutex
	beforeUp func(composePath string) error
}

func (e *fnEngine) Up(ctx context.Context, project, composePath string) error {
	e.mu.Lock()
	h := e.beforeUp
	e.mu.Unlock()
	if h != nil {
		if err := h(composePath); err != nil {
			return err
		}
	}
	return e.DockerEngine.Up(ctx, project, composePath)
}

type fnEnv struct {
	t          *testing.T
	dir        string
	rosterPath string
	runDir     string
	svc        *Service
	ipt        *IPTables
	eng        *fnEngine
	rec        *logkittest.Recorder
	mu         sync.Mutex
	lan        string
}

func fnRun(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*fnStep)
	defer cancel()
	out, err := ExecRun(ctx, nil, name, args...)
	return string(out), err
}

func fnMust(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := fnRun(t, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func fnRoster(t *testing.T, extra ...string) []byte {
	t.Helper()
	lines := []string{
		"c-1 compute 10.231.0.21",
		"c-3 compute 10.231.0.23",
		"cp-1 controlplane 10.231.0.10",
		"cp-1 controlplane 100.64.0.1",
	}
	lines = append(lines, extra...)
	sort.Strings(lines)
	return []byte("rasputin-cluster-nodes 1\n" + strings.Join(lines, "\n") + "\n")
}

func (e *fnEnv) writeRoster(b []byte) {
	e.t.Helper()
	tmp := e.rosterPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Rename(tmp, e.rosterPath); err != nil {
		e.t.Fatal(err)
	}
}

func (e *fnEnv) setLAN(s string) {
	e.mu.Lock()
	e.lan = s
	e.mu.Unlock()
}

// inNetns runs fn with the calling thread in the namespace at path.
func inNetns(path string, fn func() error) error {
	runtime.LockOSThread()
	self, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer func() { _ = self.Close() }() // read-only namespace handle
	target, err := os.Open(path)
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer func() { _ = target.Close() }() // read-only namespace handle
	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		return err
	}
	ferr := fn()
	if err := unix.Setns(int(self.Fd()), unix.CLONE_NEWNET); err != nil {
		// The thread stays locked and ends with the goroutine, never reused
		// in the wrong namespace.
		return errors.Join(ferr, err)
	}
	runtime.UnlockOSThread()
	return ferr
}

// standIn makes the LAN stand-in: a namespace on a veth pair, serving plain
// HTTP on 22 and 443.
func standIn(t *testing.T) {
	t.Helper()
	_, _ = fnRun(t, "ip", "netns", "del", fnNetns)   // a previous run's, if any
	_, _ = fnRun(t, "ip", "link", "del", fnHostVeth) // a previous run's, if any
	fnMust(t, "ip", "netns", "add", fnNetns)
	t.Cleanup(func() {
		_, _ = fnRun(t, "ip", "netns", "del", fnNetns)   // cleanup; logged by the next run's preamble if it fails
		_, _ = fnRun(t, "ip", "link", "del", fnHostVeth) // cleanup, as above
	})
	fnMust(t, "ip", "link", "add", fnHostVeth, "type", "veth", "peer", "name", fnNsVeth)
	fnMust(t, "ip", "link", "set", fnNsVeth, "netns", fnNetns)
	fnMust(t, "ip", "addr", "add", fnHostAddr+"/24", "dev", fnHostVeth)
	fnMust(t, "ip", "link", "set", fnHostVeth, "up")
	fnMust(t, "ip", "netns", "exec", fnNetns, "ip", "addr", "add", fnStandIn+"/24", "dev", fnNsVeth)
	fnMust(t, "ip", "netns", "exec", fnNetns, "ip", "link", "set", fnNsVeth, "up")
	fnMust(t, "ip", "netns", "exec", fnNetns, "ip", "link", "set", "lo", "up")
	fnMust(t, "ip", "netns", "exec", fnNetns, "ip", "route", "add", "default", "via", fnHostAddr)
	for _, port := range []string{"22", "443"} {
		var ln net.Listener
		err := inNetns("/run/netns/"+fnNetns, func() error {
			var err error
			ln, err = net.Listen("tcp4", fnStandIn+":"+port)
			return err
		})
		if err != nil {
			t.Fatalf("stand-in listener %s: %v", port, err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "stand-in "+port+"\n") // a probe reply; the probe reads it
		}), ReadHeaderTimeout: fnStep}
		go func() { _ = srv.Serve(ln) }() // ends when the listener closes at cleanup
		t.Cleanup(func() { _ = srv.Close() })
	}
}

func newFnEnv(t *testing.T) *fnEnv {
	t.Helper()
	if os.Geteuid() != 0 {
		fnSkipOrFail(t, "the runner network functional test needs root")
	}
	for _, tool := range []string{"docker", "ip", "iptables", "ip6tables", "iptables-save", "ip6tables-save", "iptables-restore", "ip6tables-restore", "ping", "sysctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			fnSkipOrFail(t, "the runner network functional test needs %s: %v", tool, err)
		}
	}
	if _, err := fnRun(t, "docker", "compose", "version"); err != nil {
		fnSkipOrFail(t, "the runner network functional test needs docker compose: %v", err)
	}
	for _, img := range []string{fnSquidImage, fnCurlImage, fnNginxImage} {
		fnMust(t, "docker", "pull", "-q", img)
	}
	standIn(t)

	e := &fnEnv{t: t, dir: t.TempDir(), lan: fnLAN}
	e.rosterPath = filepath.Join(e.dir, "cluster-nodes")
	e.runDir = filepath.Join(e.dir, "run")
	e.writeRoster(fnRoster(t))
	ipt, err := NewIPTables(ExecRun)
	if err != nil {
		t.Fatal(err)
	}
	de, err := NewDockerEngine(ExecRun, ExecLogs)
	if err != nil {
		t.Fatal(err)
	}
	e.ipt, e.eng = ipt, &fnEngine{DockerEngine: de}
	logger, rec := logkittest.New()
	e.rec = rec
	svc, err := New(Options{
		NodeID: "c-1", RosterPath: e.rosterPath, ReadFile: os.ReadFile,
		LANPrefix: func() string { e.mu.Lock(); defer e.mu.Unlock(); return e.lan },
		RunDir:    e.runDir, ProxyImage: fnSquidImage,
		Netfilter: ipt, Engine: e.eng, Logger: logger, Now: time.Now,
		UpBound: DefaultUpBound, ReadyBound: DefaultReadyBound,
		OnBroken: func(id UnitID, err error) { t.Logf("OnBroken %s: %v", id, err) },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx, WatchFile(e.rosterPath)) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	deadline := time.Now().Add(fnStep)
	for {
		svc.mu.Lock()
		w := svc.watching
		svc.mu.Unlock()
		if w {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Run never started watching")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// An app: two services on a user bridge with a published port, and a
	// container on docker0. They run for the whole test.
	app := filepath.Join(e.dir, "app.json")
	appJSON := fmt.Sprintf(`{"name":%q,"services":{
		"web":{"image":%q,"ports":["127.0.0.1:%s:80"],"networks":["appnet"]},
		"client":{"image":%q,"command":["sleep","3600"],"networks":["appnet"]}},
		"networks":{"appnet":{}}}`, fnAppProj, fnNginxImage, fnAppPort, fnCurlImage)
	if err := os.WriteFile(app, []byte(appJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	fnMust(t, "docker", "compose", "-p", fnAppProj, "-f", app, "up", "-d")
	t.Cleanup(func() { _, _ = fnRun(t, "docker", "compose", "-p", fnAppProj, "down") }) // test residue only
	_, _ = fnRun(t, "docker", "rm", "-f", fnDocker0Ct)                                  // a previous run's, if any
	fnMust(t, "docker", "run", "-d", "--name", fnDocker0Ct, "--network", "bridge", fnNginxImage)
	t.Cleanup(func() { _, _ = fnRun(t, "docker", "rm", "-f", fnDocker0Ct) }) // test residue only
	e.appProbes()
	return e
}

// appProbes checks the app's service-to-peer and host-port paths.
func (e *fnEnv) appProbes() {
	e.t.Helper()
	deadline := time.Now().Add(fnStep)
	for {
		_, err1 := fnRun(e.t, "docker", "exec", fnAppProj+"-client-1", "curl", "-sf", "-m", "5", "-o", "/dev/null", "http://web/")
		resp, err2 := http.Get("http://127.0.0.1:" + fnAppPort + "/")
		if err2 == nil {
			_ = resp.Body.Close() // only the status is read
			if resp.StatusCode != 200 {
				err2 = fmt.Errorf("status %d", resp.StatusCode)
			}
		}
		if err1 == nil && err2 == nil {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("app probes: peer %v, host port %v", err1, err2)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

var counterRE = regexp.MustCompile(`\[\d+:\d+\]`)

// state is what must match the baseline: containers, networks, and both save
// outputs with counters and comments stripped.
func (e *fnEnv) state() string {
	e.t.Helper()
	ps := strings.Fields(fnMust(e.t, "docker", "ps", "-a", "--format", "{{.Names}}"))
	nets := strings.Fields(fnMust(e.t, "docker", "network", "ls", "--format", "{{.Name}}"))
	sort.Strings(ps)
	sort.Strings(nets)
	var b strings.Builder
	b.WriteString("containers: " + strings.Join(ps, " ") + "\nnetworks: " + strings.Join(nets, " ") + "\n")
	for _, tool := range []string{"iptables-save", "ip6tables-save"} {
		b.WriteString(stripEmptyTables(fnMust(e.t, tool)))
	}
	return b.String()
}

// stripEmptyTables drops comments, counters, and every table that holds no
// rule and no user chain: the nft backend keeps a table once it has been
// used, and an empty table passes and blocks nothing. The package never
// deletes a shared table.
func stripEmptyTables(save string) string {
	var out, table []string
	keep := false
	for _, l := range strings.Split(save, "\n") {
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "*"):
			table, keep = []string{l}, false
		case l == "COMMIT":
			if keep {
				out = append(out, append(table, l)...)
			}
			table = nil
		default:
			l = counterRE.ReplaceAllString(l, "[]")
			if strings.HasPrefix(l, "-A ") || (strings.HasPrefix(l, ":") && !strings.HasSuffix(l, " ACCEPT []")) {
				keep = true
			}
			table = append(table, l)
		}
	}
	return strings.Join(out, "\n") + "\n"
}

func diffLines(a, b string) string {
	in := func(s string) map[string]int {
		m := map[string]int{}
		for _, l := range strings.Split(s, "\n") {
			m[l]++
		}
		return m
	}
	ma, mb := in(a), in(b)
	var out []string
	for l, n := range ma {
		if mb[l] != n {
			out = append(out, fmt.Sprintf("- %s (%d vs %d)", l, n, mb[l]))
		}
	}
	for l, n := range mb {
		if ma[l] == 0 {
			out = append(out, fmt.Sprintf("+ %s (%d)", l, n))
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func (e *fnEnv) assertBaseline(base, what string) {
	e.t.Helper()
	// Docker removes its own rules for a network as it goes; give it the
	// step's bound to settle, then compare.
	deadline := time.Now().Add(fnStep)
	for {
		now := e.state()
		if now == base {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("%s: state differs from the baseline:\n%s", what, diffLines(base, now))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (e *fnEnv) prepare(id UnitID, spec Spec) Attachment {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*fnStep)
	defer cancel()
	a, err := e.svc.Prepare(ctx, id, &spec, fnScopeLabels)
	if err != nil {
		e.t.Fatalf("Prepare %s: %v\n%s", id, err, e.rec.Text())
	}
	e.t.Cleanup(func() { _ = e.teardown(id) }) // idempotent; the test asserts its own teardowns
	return a
}

// teardown removes the unit's worker, as the agent does before it releases
// the network (geekdojo/geekdojo-brain#1219), then tears the unit down.
func (e *fnEnv) teardown(id UnitID) error {
	_, _ = fnRun(e.t, "docker", "rm", "-f", "rrp-"+string(id)+"-worker") // absent when the case started none
	ctx, cancel := context.WithTimeout(context.Background(), 5*fnStep)
	defer cancel()
	return e.svc.Teardown(ctx, id)
}

// fnScopeLabels are a worker's scope labels, which the agent passes to
// Prepare for the proxy (geekdojo/geekdojo-brain#1219).
var fnScopeLabels = map[string]string{
	"io.rasputin.runner.pool": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "io.rasputin.runner.generation": "7",
	"io.rasputin.runner.attempt": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "io.rasputin.runner.node": "c-1",
}

// startWorker starts a worker on the unit as #1219's agent does: a plain
// container, not a Compose service, created on the Attachment's networks in
// order with its env and sysctls.
func (e *fnEnv) startWorker(id UnitID, a Attachment, image string, cmd []string) string {
	e.t.Helper()
	name := "rrp-" + string(id) + "-worker"
	args := []string{"create", "--name", name}
	for _, n := range a.Networks {
		args = append(args, "--network", n)
	}
	for _, k := range sortedKeys(a.Env) {
		args = append(args, "--env", k+"="+a.Env[k])
	}
	for _, k := range sortedKeys(a.Sysctls) {
		args = append(args, "--sysctl", k+"="+a.Sysctls[k])
	}
	args = append(append(args, "--", image), cmd...)
	fnMust(e.t, "docker", args...)
	fnMust(e.t, "docker", "start", name)
	return name
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// probe runs curl in a container and returns its output and exit code.
func probe(t *testing.T, container string, args ...string) (string, int) {
	t.Helper()
	out, err := fnRun(t, "docker", append([]string{"exec", container, "curl", "-s"}, args...)...)
	if err == nil {
		return out, 0
	}
	return out, exitCode(err)
}

// counters is each rule's packet count: "table|-A ..." -> packets.
func counters(t *testing.T, f Family) map[string]uint64 {
	t.Helper()
	out := fnMust(t, tool(f, "-save"), "-c")
	m := map[string]uint64{}
	table := ""
	re := regexp.MustCompile(`^\[(\d+):\d+\] (-A .*)$`)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "*") {
			table = l[1:]
		}
		if mm := re.FindStringSubmatch(l); mm != nil {
			n, _ := strconv.ParseUint(mm[1], 10, 64)
			m[table+"|"+strings.Join(strings.Fields(mm[2]), " ")] += n
		}
	}
	return m
}

func moved(before, after map[string]uint64, keys ...string) bool {
	for _, k := range keys {
		if after[k] > before[k] {
			return true
		}
	}
	return false
}

// dropKeys is every DROP rule in raw PREROUTING and in chain, for the cases
// where Docker's own raw drop for a container address fires before ours.
func dropKeys(m map[string]uint64, chain string) []string {
	var out []string
	for k := range m {
		if strings.HasSuffix(k, "-j DROP") && (strings.HasPrefix(k, "raw|-A PREROUTING ") || strings.HasPrefix(k, "mangle|-A "+chain+" ")) {
			out = append(out, k)
		}
	}
	return out
}

func containerIP(t *testing.T, container, network string) string {
	t.Helper()
	out := fnMust(t, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "`+network+`").IPAddress}}`, container)
	return strings.TrimSpace(out)
}

func gatewayIP(t *testing.T, network string) string {
	t.Helper()
	out := fnMust(t, "docker", "network", "inspect", "-f", `{{range .IPAM.Config}}{{.Gateway}} {{end}}`, network)
	for _, f := range strings.Fields(out) {
		if a := net.ParseIP(f); a != nil && a.To4() != nil {
			return f
		}
	}
	t.Fatalf("network %s has no IPv4 gateway: %q", network, out)
	return ""
}

func unitLines(t *testing.T, id UnitID) string {
	t.Helper()
	var lines []string
	for _, tool := range []string{"iptables-save", "ip6tables-save"} {
		lines = append(lines, residueIn([]byte(fnMust(t, tool)), id)...)
	}
	return strings.Join(lines, "\n")
}

func TestRunnernetFunctional(t *testing.T) {
	e := newFnEnv(t)
	base := e.state()

	// TC-1218-21: all off reaches GitHub only.
	t.Run("TC-1218-21 all off reaches GitHub only", func(t *testing.T) {
		e.t = t
		a := e.prepare("t21", specAllOff)
		if out := fnMust(t, "docker", "compose", "-p", "rrp-t21", "ps", "--format", "{{.Name}}"); !strings.Contains(out, "rrp-t21-proxy") {
			t.Fatalf("the proxy is not in project rrp-t21: %q", out)
		}
		w := e.startWorker("t21", a, fnCurlImage, []string{"sleep", "3600"})
		if code, rc := probe(t, w, "-o", "/dev/null", "-w", "%{http_code}", "-m", "30", "https://api.github.com/"); rc != 0 || code == "000" {
			t.Errorf("api.github.com: exit %d code %s", rc, code)
		}
		if code, _ := probe(t, w, "-o", "/dev/null", "-w", "%{http_connect}", "-m", "30", "https://example.com/"); code != "403" {
			t.Errorf("example.com through the proxy: CONNECT %s, want 403", code)
		}
		if _, rc := probe(t, w, "--noproxy", "*", "--connect-timeout", "5", "https://1.1.1.1/"); rc == 0 {
			t.Errorf("1.1.1.1:443 directly was reachable")
		}
		// A fully qualified name, so no search domain is tried: no answer
		// may carry an address.
		if out, err := fnRun(t, "docker", "exec", w, "nslookup", "-type=a", "example.com."); err == nil || !strings.Contains(out, "Server:") || regexp.MustCompile(`(?m)^Name:`).MatchString(out) {
			t.Errorf("outside DNS resolved: %v\n%s", err, out)
		}
		if _, rc := probe(t, w, "--noproxy", "*", "--connect-timeout", "5", "-o", "/dev/null", "http://"+ProxyAlias+":3128/"); rc != 0 {
			t.Errorf("rrp-proxy: curl exit %d, want the proxy to resolve and answer", rc)
		}
		route := fnMust(t, "docker", "exec", w, "cat", "/proc/net/route")
		for _, l := range strings.Split(route, "\n")[1:] {
			if f := strings.Fields(l); len(f) > 1 && f[1] == "00000000" {
				t.Errorf("the worker has a default route: %s", l)
			}
		}
		if internal := strings.TrimSpace(fnMust(t, "docker", "network", "inspect", "-f", "{{.Internal}}", "rrpit21")); internal != "true" {
			t.Errorf("rrpit21 internal=%s", internal)
		}
		logs := fnMust(t, "docker", "logs", "rrp-t21-proxy")
		if !strings.Contains(logs, "TCP_TUNNEL/200") || !strings.Contains(logs, "TCP_DENIED") {
			t.Errorf("proxy log lacks TCP_TUNNEL/200 or TCP_DENIED:\n%s", logs)
		}
		if err := e.teardown("t21"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
	})

	// TC-1218-22: with Home on, the host, docker0, another app, a sibling and
	// the metadata address are denied with a counter moving; unit 1 (all
	// off) is byte-identical before and after unit e1 (Home on).
	t.Run("TC-1218-22 denials and no cross-unit effect", func(t *testing.T) {
		e.t = t
		aA := e.prepare("1", specAllOff)
		wA := e.startWorker("1", aA, fnNginxImage, nil)
		beforeA := unitLines(t, "1")

		aB := e.prepare("e1", specHome)
		wB := e.startWorker("e1", aB, fnCurlImage, []string{"sleep", "3600"})

		ln, err := net.Listen("tcp4", "0.0.0.0:"+fnHostPort)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }() // test listener
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close() // a connection is all the probe needs
			}
		}()
		hostDeny := "raw|-A PREROUTING -i rrpse1 -m addrtype --dst-type LOCAL -j DROP"
		targets := []struct {
			name string
			url  string
			keys func(m map[string]uint64) []string
		}{
			{"host gateway", "http://" + gatewayIP(t, "rrpse1") + ":" + fnHostPort + "/", func(map[string]uint64) []string { return []string{hostDeny} }},
			{"host listener", "http://" + fnHostAddr + ":" + fnHostPort + "/", func(map[string]uint64) []string { return []string{hostDeny} }},
			{"docker0 container", "http://" + containerIP(t, fnDocker0Ct, "bridge") + "/", func(m map[string]uint64) []string { return dropKeys(m, "RRP-we1") }},
			{"another app's bridge", "http://" + containerIP(t, fnAppProj+"-web-1", fnAppProj+"_appnet") + "/", func(m map[string]uint64) []string { return dropKeys(m, "RRP-we1") }},
			{"sibling worker", "http://" + containerIP(t, wA, "rrpi1") + "/", func(m map[string]uint64) []string { return dropKeys(m, "RRP-we1") }},
			{"sibling proxy", "http://" + containerIP(t, "rrp-1-proxy", "rrpe1") + ":3128/", func(m map[string]uint64) []string { return dropKeys(m, "RRP-we1") }},
			{"metadata", "http://169.254.169.254/", func(map[string]uint64) []string { return []string{"mangle|-A RRP-we1 -d 169.254.0.0/16 -j DROP"} }},
		}
		for _, tg := range targets {
			before := counters(t, IPv4)
			if _, rc := probe(t, wB, "--noproxy", "*", "--connect-timeout", "3", "-o", "/dev/null", tg.url); rc != 28 {
				t.Errorf("%s (%s): curl exit %d, want 28 (no connection)", tg.name, tg.url, rc)
			}
			after := counters(t, IPv4)
			if !moved(before, after, tg.keys(after)...) {
				t.Errorf("%s: no drop counter moved", tg.name)
			}
		}
		// Positive controls: the same targets answer from docker0.
		if out, rc := probe(t, fnDocker0Ct, "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "5", "-H", "Metadata: true",
			"http://169.254.169.254/metadata/instance?api-version=2021-02-01"); rc != 0 || out == "000" {
			t.Errorf("metadata positive control from docker0: exit %d code %s", rc, out)
		}
		if _, rc := probe(t, fnDocker0Ct, "-o", "/dev/null", "--connect-timeout", "5", "http://"+fnHostAddr+":"+fnHostPort+"/"); rc != 0 && rc != 52 && rc != 56 {
			t.Errorf("host listener positive control from docker0: exit %d", rc)
		}

		if err := e.teardown("e1"); err != nil {
			t.Fatalf("Teardown e1: %v", err)
		}
		if after := unitLines(t, "1"); after != beforeA {
			t.Errorf("unit 1's rules changed:\n%s", diffLines(beforeA, after))
		}
		if err := e.svc.Verify(context.Background(), "1"); err != nil {
			t.Errorf("Verify 1 after e1's teardown: %v", err)
		}
		if err := e.teardown("1"); err != nil {
			t.Fatalf("Teardown 1: %v", err)
		}
	})

	// TC-1218-23: IPv6 is denied by the rule on each bridge, with the bridge's
	// disable_ipv6 forced to 0; deleting only that rule lets it answer.
	t.Run("TC-1218-23 IPv6 denied by the rule", func(t *testing.T) {
		e.t = t
		a := e.prepare("t23", specHome)
		e.startWorker("t23", a, fnCurlImage, []string{"sleep", "3600"})
		for k, br := range []string{"rrpit23", "rrpet23", "rrpst23"} {
			ns, hv, nv := fmt.Sprintf("rnf6n%d", k), fmt.Sprintf("rnf6h%d", k), fmt.Sprintf("rnf6p%d", k)
			ula, peer, ll := fmt.Sprintf("fd00:1218:%d::1", k+1), fmt.Sprintf("fd00:1218:%d::2", k+1), fmt.Sprintf("fe80::1218:%d", k+1)
			_, _ = fnRun(t, "ip", "netns", "del", ns) // a previous run's, if any
			fnMust(t, "ip", "netns", "add", ns)
			cleanup := func() {
				_, _ = fnRun(t, "ip", "link", "del", hv)  // test residue only
				_, _ = fnRun(t, "ip", "netns", "del", ns) // test residue only
			}
			fnMust(t, "ip", "link", "add", hv, "type", "veth", "peer", "name", nv)
			fnMust(t, "ip", "link", "set", nv, "netns", ns)
			fnMust(t, "ip", "link", "set", hv, "master", br)
			fnMust(t, "ip", "link", "set", hv, "up")
			fnMust(t, "sysctl", "-w", "net.ipv6.conf."+br+".disable_ipv6=0")
			fnMust(t, "ip", "-6", "addr", "add", ula+"/64", "dev", br, "nodad")
			fnMust(t, "ip", "-6", "addr", "add", ll+"/64", "dev", br, "nodad")
			fnMust(t, "ip", "netns", "exec", ns, "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=0")
			fnMust(t, "ip", "netns", "exec", ns, "ip", "link", "set", nv, "up")
			fnMust(t, "ip", "netns", "exec", ns, "ip", "-6", "addr", "add", peer+"/64", "dev", nv, "nodad")
			ping := func(dst string) error {
				_, err := fnRun(t, "ip", "netns", "exec", ns, "ping", "-6", "-c", "2", "-W", "2", dst)
				return err
			}
			rule := Rule{Family: IPv6, Table: tableMangle, Chain: chainPre, Args: []string{"-i", br, "-j", "DROP"}}
			key := "mangle|" + rule.saveLine()
			before := counters(t, IPv6)
			for _, dst := range []string{ula, ll + "%" + nv} {
				if err := ping(dst); err == nil {
					t.Errorf("%s: %s answered with the rule in place", br, dst)
				}
			}
			if after := counters(t, IPv6); after[key] <= before[key] {
				t.Errorf("%s: the ip6 mangle DROP counter did not move (%d -> %d)", br, before[key], after[key])
			}
			fnMust(t, "ip6tables", "-w", "-t", "mangle", "-D", "PREROUTING", "-i", br, "-j", "DROP")
			for _, dst := range []string{ula, ll + "%" + nv} {
				if err := ping(dst); err != nil {
					t.Errorf("%s: positive control %s got no answer without the rule: %v", br, dst, err)
				}
			}
			fnMust(t, "ip6tables", "-w", "-t", "mangle", "-I", "PREROUTING", "1", "-i", br, "-j", "DROP")
			_, _ = fnRun(t, "ip", "-6", "addr", "del", ula+"/64", "dev", br) // test residue only
			_, _ = fnRun(t, "ip", "-6", "addr", "del", ll+"/64", "dev", br)  // test residue only
			cleanup()
			if err := e.svc.Verify(context.Background(), "t23"); err != nil {
				t.Errorf("%s: Verify after restoring the rule: %v", br, err)
			}
		}
		if err := e.teardown("t23"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
	})

	// TC-1218-24: a missing policy or roster refuses and changes nothing.
	t.Run("TC-1218-24 missing policy blocks startup", func(t *testing.T) {
		e.t = t
		e.assertBaseline(base, "before")
		ctx := context.Background()
		if _, err := e.svc.Prepare(ctx, "t24", nil, fnScopeLabels); ReasonOf(err) != ReasonNoPolicy {
			t.Errorf("nil spec: %v", err)
		}
		e.assertBaseline(base, "nil spec")
		good := fnRoster(t)
		if err := os.Remove(e.rosterPath); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Prepare(ctx, "t24", &specAllOff, fnScopeLabels); ReasonOf(err) != ReasonNoInventory {
			t.Errorf("missing roster: %v", err)
		}
		e.assertBaseline(base, "missing roster")
		e.writeRoster([]byte("rasputin-cluster-nodes 1\nnot a line\n"))
		if _, err := e.svc.Prepare(ctx, "t24", &specAllOff, fnScopeLabels); ReasonOf(err) != ReasonNoInventory {
			t.Errorf("malformed roster: %v", err)
		}
		e.assertBaseline(base, "malformed roster")
		e.writeRoster(good)
		e.setLAN("")
		if _, err := e.svc.Prepare(ctx, "t24", &specHome, fnScopeLabels); ReasonOf(err) != ReasonNoLAN {
			t.Errorf("no LAN: %v", err)
		}
		e.setLAN(fnLAN)
		e.assertBaseline(base, "no LAN")
	})

	// TC-1218-25: Prepare then Teardown leaves the app's networking as it was,
	// also when the run directory was deleted first.
	t.Run("TC-1218-25 cleanup leaves app networking unchanged", func(t *testing.T) {
		e.t = t
		e.appProbes()
		a := e.prepare("t25", specHome)
		e.startWorker("t25", a, fnCurlImage, []string{"sleep", "3600"})
		if err := e.teardown("t25"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		e.assertBaseline(base, "after Teardown")
		e.appProbes()
		e.prepare("t25", specAllOff)
		if err := os.RemoveAll(filepath.Join(e.runDir, "rrp-t25")); err != nil {
			t.Fatal(err)
		}
		if err := e.teardown("t25"); err != nil {
			t.Fatalf("Teardown with no run directory: %v", err)
		}
		e.assertBaseline(base, "after Teardown with no run directory")
		e.appProbes()
	})

	// TC-1218-26: the real watcher follows ten atomic rewrites; a probe loop
	// to the cluster stand-in on 22 never gets through.
	t.Run("TC-1218-26 roster followed atomically", func(t *testing.T) {
		e.t = t
		standInLine := "c-2 compute " + fnStandIn
		e.writeRoster(fnRoster(t, standInLine, "c-9 compute 10.231.0.100"))
		a := e.prepare("t26", specHome)
		w := e.startWorker("t26", a, fnCurlImage, []string{"sleep", "3600"})
		loop := `ok=0; n=0; while [ ! -f /tmp/stop ]; do n=$((n+1)); if curl -s -o /dev/null --noproxy '*' --connect-timeout 1 -m 2 http://` + fnStandIn + `:22/; then ok=$((ok+1)); fi; done; echo "$n $ok"`
		res := make(chan string, 1)
		go func() {
			out, _ := fnRun(t, "docker", "exec", w, "sh", "-c", loop) // the result line is checked below
			res <- out
		}()
		chainDrops := func() string {
			var ds []string
			for _, l := range strings.Split(fnMust(t, "iptables", "-w", "-t", "mangle", "-S", "RRP-wt26"), "\n") {
				f := strings.Fields(l)
				if len(f) == 6 && f[2] == "-d" && strings.HasSuffix(f[3], "/32") && f[5] == "DROP" && f[3] != "100.100.100.100/32" {
					ds = append(ds, strings.TrimSuffix(f[3], "/32"))
				}
			}
			sort.Strings(ds)
			return strings.Join(ds, " ")
		}
		for k := 1; k <= 10; k++ {
			// Add A, remove B: each rewrite holds 10.231.0.(100+k), not 100+k-1.
			roster := fnRoster(t, standInLine, fmt.Sprintf("c-9 compute 10.231.0.%d", 100+k))
			inv, err := NewInventory(roster, "c-1")
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, ad := range inv.Cluster {
				want = append(want, ad.String())
			}
			sort.Strings(want)
			marks := len(e.rec.Matching(slog.LevelInfo, "re-rendered"))
			e.writeRoster(roster)
			deadline := time.Now().Add(fnStep)
			for len(e.rec.Matching(slog.LevelInfo, "re-rendered")) <= marks {
				if time.Now().After(deadline) {
					t.Fatalf("rewrite %d: no re-render\n%s", k, e.rec.Text())
				}
				time.Sleep(20 * time.Millisecond)
			}
			if got := chainDrops(); got != strings.Join(want, " ") {
				t.Errorf("rewrite %d: chain drops %q, want %q", k, got, strings.Join(want, " "))
			}
			s := fnMust(t, "iptables", "-w", "-t", "mangle", "-S", "RRP-wt26")
			if !strings.Contains(s, "-A RRP-wt26 -d "+fnLAN+" -j ACCEPT") || strings.Contains(s, "tailscale0 -p tcp") ||
				strings.Contains(s, "-d 10.231.0.10/32 -p tcp") {
				t.Errorf("rewrite %d: the switches changed:\n%s", k, s)
			}
			if err := e.svc.Verify(context.Background(), "t26"); err != nil {
				t.Errorf("rewrite %d: Verify: %v", k, err)
			}
		}
		fnMust(t, "docker", "exec", w, "touch", "/tmp/stop")
		var out string
		select {
		case out = <-res:
		case <-time.After(fnStep):
			t.Fatalf("the probe loop did not stop")
		}
		f := strings.Fields(out)
		if len(f) != 2 || f[0] == "0" || f[1] != "0" {
			t.Errorf("probe loop (tries successes) = %q, want successes 0", out)
		}
		if err := e.teardown("t26"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		e.writeRoster(fnRoster(t))
	})

	// TC-1218-27: a proxy that exits at once refuses (proxy) and leaves the
	// baseline.
	t.Run("TC-1218-27 a proxy failure refuses", func(t *testing.T) {
		e.t = t
		e.eng.mu.Lock()
		e.eng.beforeUp = func(path string) error {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var doc map[string]any
			if err := json.Unmarshal(b, &doc); err != nil {
				return err
			}
			// The proxy prints its version and exits, never logging ready.
			doc["services"].(map[string]any)["proxy"].(map[string]any)["entrypoint"] = []string{"/usr/sbin/squid-gnutls", "-v"}
			if b, err = json.Marshal(doc); err != nil {
				return err
			}
			return os.WriteFile(path, b, 0o600)
		}
		e.eng.mu.Unlock()
		defer func() { e.eng.mu.Lock(); e.eng.beforeUp = nil; e.eng.mu.Unlock() }()
		_, err := e.svc.Prepare(context.Background(), "t27", &specAllOff, fnScopeLabels)
		if ReasonOf(err) != ReasonProxy {
			t.Fatalf("Prepare = %v, want proxy", err)
		}
		if !strings.Contains(err.Error(), "exited before") {
			t.Errorf("not the stream end: %v", err)
		}
		e.assertBaseline(base, "after a failed proxy")
	})

	// TC-1218-28: a container outside Compose on rrpi<id> keeps every rule.
	t.Run("TC-1218-28 teardown keeps rules while the unit remains", func(t *testing.T) {
		e.t = t
		e.prepare("t28", specAllOff)
		const outsider = "rnf-outsider"
		_, _ = fnRun(t, "docker", "rm", "-f", outsider) // a previous run's, if any
		fnMust(t, "docker", "run", "-d", "--name", outsider, "--network", "rrpit28", fnCurlImage, "sleep", "3600")
		err := e.teardown("t28")
		if ReasonOf(err) != ReasonResidue || !strings.Contains(err.Error(), "container "+outsider) {
			t.Fatalf("Teardown = %v", err)
		}
		inv, ierr := NewInventory(fnRoster(t), "c-1")
		if ierr != nil {
			t.Fatal(ierr)
		}
		for _, r := range RenderRules("t28", mustPolicy(t, specAllOff), inv).Checks {
			if ok, cerr := e.ipt.Check(context.Background(), r); !ok || cerr != nil {
				t.Errorf("rule %s %s not kept: %v", r.Table, r.saveLine(), cerr)
			}
		}
		fnMust(t, "docker", "rm", "-f", outsider)
		if err := e.teardown("t28"); err != nil {
			t.Fatalf("Teardown after the container went: %v", err)
		}
		e.assertBaseline(base, "after Teardown")
	})

	// TC-1218-34: a switch's opened path works through the default env.
	t.Run("TC-1218-34 opened path through the default env", func(t *testing.T) {
		e.t = t
		get := func(w, port string, extra ...string) (string, int) {
			return probe(t, w, append(extra, "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "3", "-m", "10", "http://"+fnStandIn+":"+port+"/")...)
		}
		a := e.prepare("t34a", specHome)
		w := e.startWorker("t34a", a, fnCurlImage, []string{"sleep", "3600"})
		for _, port := range []string{"443", "22"} {
			if code, rc := get(w, port); rc != 0 || code != "200" {
				t.Errorf("Home default, port %s: exit %d code %s", port, rc, code)
			}
		}
		if logs := fnMust(t, "docker", "logs", "rrp-t34a-proxy"); strings.Contains(logs, fnStandIn) {
			t.Errorf("the stand-in request went through the proxy:\n%s", logs)
		}
		if err := e.teardown("t34a"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}

		a = e.prepare("t34b", Spec{Home: true, HomeEntries: []string{fnStandIn + ":443"}, EgressMode: ModeGitHub})
		w = e.startWorker("t34b", a, fnCurlImage, []string{"sleep", "3600"})
		if code, rc := get(w, "443"); rc != 0 || code != "200" {
			t.Errorf("Home narrowed, 443: exit %d code %s", rc, code)
		}
		if _, rc := get(w, "22"); rc != 28 {
			t.Errorf("Home narrowed, 22: exit %d, want 28 (no connection)", rc)
		}
		if err := e.teardown("t34b"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}

		a = e.prepare("t34c", specAllOff)
		w = e.startWorker("t34c", a, fnCurlImage, []string{"sleep", "3600"})
		if code, _ := get(w, "443"); code != "403" {
			t.Errorf("all off: code %s, want 403 from the proxy", code)
		}
		if err := e.teardown("t34c"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		e.assertBaseline(base, "after TC-1218-34")
	})

	// TC-1218-29 (geekdojo/geekdojo-brain#1300, TC-1300-21): an address the
	// roster marks bmc is denied on every port with Home on at its default
	// range and with every switch on; the proxy refuses it; no ACCEPT rule
	// names it; and a rewrite that adds the bmc line under a running unit
	// denies it from the re-render on.
	t.Run("TC-1218-29 a BMC address is denied on every port", func(t *testing.T) {
		e.t = t
		// The stand-in serves 22 and 443; port 80 is added for this case.
		var ln80 net.Listener
		if err := inNetns("/run/netns/"+fnNetns, func() error {
			var err error
			ln80, err = net.Listen("tcp4", fnStandIn+":80")
			return err
		}); err != nil {
			t.Fatalf("stand-in listener 80: %v", err)
		}
		srv80 := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "stand-in 80\n") // a probe reply; the probe reads it
		}), ReadHeaderTimeout: fnStep}
		go func() { _ = srv80.Serve(ln80) }() // ends when the listener closes below
		defer func() { _ = srv80.Close() }()  // test listener

		bmcLine := "c-3 bmc " + fnStandIn
		ports := []string{"22", "80", "443"}
		url := func(port string) string { return "http://" + fnStandIn + ":" + port + "/" }
		denied := func(what, w string) {
			t.Helper()
			for _, port := range ports {
				if _, rc := probe(t, w, "--noproxy", "*", "-o", "/dev/null", "--connect-timeout", "3", "-m", "10", url(port)); rc != 28 {
					t.Errorf("%s, direct to %s: curl exit %d, want 28 (no connection)", what, port, rc)
				}
				// --noproxy "": with Home on, the worker's NO_PROXY holds the
				// LAN prefix, and curl honours it over -x, so without this the
				// probe goes direct and never reaches the proxy.
				if code, _ := probe(t, w, "--noproxy", "", "-x", ProxyURL, "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", url(port)); code != "403" {
					t.Errorf("%s, through the proxy to %s: code %s, want 403", what, port, code)
				}
			}
			for _, l := range strings.Split(fnMust(t, "iptables-save"), "\n") {
				if strings.Contains(l, "-d "+fnStandIn+"/32") && strings.HasSuffix(l, "-j ACCEPT") {
					t.Errorf("%s: an ACCEPT rule names the BMC: %s", what, l)
				}
			}
		}

		e.writeRoster(fnRoster(t, bmcLine))
		for _, c := range []struct {
			id   UnitID
			spec Spec
		}{
			{"t29a", specHome},
			{"t29b", Spec{Home: true, Mesh: true, Console: true, EgressMode: ModeGitHub}},
		} {
			a := e.prepare(c.id, c.spec)
			w := e.startWorker(c.id, a, fnCurlImage, []string{"sleep", "3600"})
			if s := fnMust(t, "iptables", "-w", "-t", "mangle", "-S", "RRP-w"+string(c.id)); !strings.Contains(s, "-A RRP-w"+string(c.id)+" -d "+fnStandIn+"/32 -j DROP") {
				t.Errorf("%s: no BMC drop in the worker chain:\n%s", c.id, s)
			}
			denied(string(c.id), w)
			if err := e.teardown(c.id); err != nil {
				t.Fatalf("Teardown %s: %v", c.id, err)
			}
		}

		// A running unit, then the bmc line is added.
		e.writeRoster(fnRoster(t))
		a := e.prepare("t29c", specHome)
		w := e.startWorker("t29c", a, fnCurlImage, []string{"sleep", "3600"})
		if code, rc := probe(t, w, "--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "3", "-m", "10", url("443")); rc != 0 || code != "200" {
			t.Fatalf("positive control before the bmc line: exit %d code %s", rc, code)
		}
		marks := len(e.rec.Matching(slog.LevelInfo, "re-rendered"))
		e.writeRoster(fnRoster(t, bmcLine))
		deadline := time.Now().Add(fnStep)
		for len(e.rec.Matching(slog.LevelInfo, "re-rendered")) <= marks {
			if time.Now().After(deadline) {
				t.Fatalf("no re-render after the bmc line was added\n%s", e.rec.Text())
			}
			time.Sleep(20 * time.Millisecond)
		}
		denied("after the re-render", w)
		if err := e.svc.Verify(context.Background(), "t29c"); err != nil {
			t.Errorf("Verify t29c: %v", err)
		}
		if err := e.teardown("t29c"); err != nil {
			t.Fatalf("Teardown t29c: %v", err)
		}
		e.writeRoster(fnRoster(t))
		e.assertBaseline(base, "after TC-1218-29")
	})

	// TC-1219-39: the proxy carries the scope labels, rrps is the agent's
	// network (not Compose's), a plain worker on rrpi and rrps reaches the
	// LAN stand-in directly and the internet only through the proxy, and
	// Teardown removes rrps, keeping every rule while a container is on it.
	t.Run("TC-1219-39 proxy labels and the switch network", func(t *testing.T) {
		e.t = t
		a := e.prepare("t39", specHome)
		var labels map[string]string
		if err := json.Unmarshal([]byte(fnMust(t, "docker", "inspect", "-f", "{{json .Config.Labels}}", "rrp-t39-proxy")), &labels); err != nil {
			t.Fatal(err)
		}
		for k, v := range fnScopeLabels {
			if labels[k] != v {
				t.Errorf("proxy label %s = %q, want %q", k, labels[k], v)
			}
		}
		for k := range labels {
			if strings.HasPrefix(k, "io.rasputin.") && fnScopeLabels[k] == "" {
				t.Errorf("the proxy carries %s", k)
			}
		}
		if labels[LabelUnit] != "t39" {
			t.Errorf("proxy %s = %q", LabelUnit, labels[LabelUnit])
		}
		var netLabels map[string]string
		if err := json.Unmarshal([]byte(fnMust(t, "docker", "network", "inspect", "-f", "{{json .Labels}}", "rrpst39")), &netLabels); err != nil {
			t.Fatal(err)
		}
		if netLabels[LabelUnit] != "t39" || netLabels["com.docker.compose.project"] != "" {
			t.Errorf("rrpst39 labels %v", netLabels)
		}
		if a.Networks[0] != "rrpit39" || len(a.Networks) != 2 || a.Networks[1] != "rrpst39" {
			t.Fatalf("Networks %v", a.Networks)
		}
		w := e.startWorker("t39", a, fnCurlImage, []string{"sleep", "3600"})
		if code, rc := probe(t, w, "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "3", "-m", "10", "http://"+fnStandIn+":443/"); rc != 0 || code != "200" {
			t.Errorf("LAN stand-in through NO_PROXY: exit %d code %s", rc, code)
		}
		if code, rc := probe(t, w, "-o", "/dev/null", "-w", "%{http_code}", "-m", "30", "https://api.github.com/"); rc != 0 || code == "000" {
			t.Errorf("api.github.com through the proxy: exit %d code %s", rc, code)
		}
		if _, rc := probe(t, w, "--noproxy", "*", "--connect-timeout", "5", "https://1.1.1.1/"); rc == 0 {
			t.Errorf("the internet was reachable without the proxy")
		}
		// A container left on rrps is residue, and every runnernet rule
		// stays: each rule the unit renders on this node still answers -C,
		// and Teardown adds no line for the unit. Docker's own rules for the
		// egress and internal networks and the proxy go with them, as
		// compose removes those, so the unit's iptables-save lines are not
		// compared whole. The rules are rendered from what the Service
		// itself used: this node's LAN (fnLAN) and the roster on disk, never
		// the unit tests' testLAN (F-1219-28: a check rendered with testLAN
		// looked for a rule the Service never created).
		const outsider = "rnf-outsider-39"
		_, _ = fnRun(t, "docker", "rm", "-f", outsider) // a previous run's, if any
		fnMust(t, "docker", "run", "-d", "--name", outsider, "--network", "rrpst39", fnCurlImage, "sleep", "3600")
		counters := regexp.MustCompile(`\s*\[\d+:\d+\]`)
		unitLines := func() []string {
			var l []string
			for _, fam := range []Family{IPv4, IPv6} {
				out, err := e.ipt.Save(context.Background(), fam)
				if err != nil {
					t.Fatal(err)
				}
				for _, line := range residueIn(out, "t39") {
					l = append(l, counters.ReplaceAllString(line, ""))
				}
			}
			sort.Strings(l)
			return l
		}
		before := unitLines()
		err := e.teardown("t39")
		if ReasonOf(err) != ReasonResidue || !strings.Contains(err.Error(), "rrpst39") {
			t.Fatalf("Teardown with a container on rrps = %v", err)
		}
		for _, l := range unitLines() {
			if !slices.Contains(before, l) {
				t.Errorf("Teardown under residue added %q", l)
			}
		}
		roster, rerr := os.ReadFile(e.rosterPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		inv, ierr := NewInventory(roster, "c-1")
		if ierr != nil {
			t.Fatal(ierr)
		}
		pol, perr := ParsePolicy(&specHome, netip.MustParsePrefix(fnLAN))
		if perr != nil {
			t.Fatal(perr)
		}
		checks := RenderRules("t39", pol, inv).Checks
		if len(checks) == 0 {
			t.Fatal("the unit renders no rule to check")
		}
		for _, r := range checks {
			if ok, cerr := e.ipt.Check(context.Background(), r); !ok || cerr != nil {
				t.Errorf("rule %s %s not kept: %v", r.Table, r.saveLine(), cerr)
			}
		}
		fnMust(t, "docker", "rm", "-f", outsider)
		if err := e.teardown("t39"); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
		if _, err := fnRun(t, "docker", "network", "inspect", "rrpst39"); err == nil {
			t.Errorf("rrpst39 survived Teardown")
		}
		e.assertBaseline(base, "after TC-1219-39")
	})

	// TC-1219-40: a worker is admitted beside its own real proxy, and a
	// Recheck passes: the proxy carries the worker's scope labels, so the
	// exclusivity scans count it as the worker's own (F-1218-21). Admission
	// refuses while any other workload runs on the node, and this daemon
	// also runs whatever else the host does, so the scans read the real
	// Docker list narrowed to this case's unit (fnUnitRuntime): the real
	// proxy, with the labels real runnernet gave it, and the worker. A proxy
	// without the scope labels is still in that list, and still a conflict.
	t.Run("TC-1219-40 admission with real runnernet", func(t *testing.T) {
		e.t = t
		img := fnWorkerImage(t)
		mem := func() (uint64, error) { return 8 << 30, nil }
		cb, err := docker.NewComposeBackend(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		const gen = 40
		svc, err := runnerworker.NewService(runnerworker.Options{
			NodeID: "c-1", Arch: runtime.GOARCH, Repository: img.Repository, Runtime: fnUnitRuntime{docker.NewWorkerRuntime(), fnUnit(gen)}, Puller: cb,
			Store: runnerworker.NewFileGenerationStore(filepath.Join(t.TempDir(), "rw")), Network: &fnWorkerNet{s: e.svc, node: "c-1"},
			MemAvailable: mem, DiskFree: func(string) (uint64, error) { return 1 << 40, nil }, NetworkMemoryBytes: ProxyMemoryBytes,
			Publisher: fnNoPublish{}, Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		cmd := proto.RunnerWorkerAdmitCmd{
			Version: 1, NodeID: "c-1", CorrelationID: "tc-1219-40",
			Scope: proto.RunnerWorkerScope{PoolID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", Generation: gen, AttemptID: "01BX5ZZKBKACTAV9WEVGEMMVRZ"},
			Image: img,
			Budget: proto.RunnerWorkerBudget{CPUMillis: 500, MemoryBytes: 256 << 20, Pids: 256, MinFreeDiskBytes: 1 << 20,
				Scratch: proto.RunnerWorkerScratch{HomeBytes: 16 << 20, WorkBytes: 32 << 20, TmpBytes: 16 << 20, DiagBytes: 4 << 20, CredBytes: 1 << 20}},
			Reach: proto.RunnerWorkerReach{Home: true, EgressMode: ModeGitHub},
		}
		ack := svc.Admit(context.Background(), cmd)
		if ack.ContainerID != "" {
			t.Cleanup(func() { _, _ = fnRun(t, "docker", "rm", "-f", ack.ContainerID) }) // test residue only
		}
		if !ack.OK {
			t.Fatalf("admission beside its own proxy: %+v", ack)
		}
		if err := svc.Recheck(context.Background(), cmd); err != nil {
			t.Fatalf("Recheck: %v", err)
		}
		fnMust(t, "docker", "rm", "-f", ack.ContainerID)
		if err := e.teardown(UnitID(strconv.FormatUint(cmd.Scope.Generation, 36))); err != nil {
			t.Fatalf("Teardown: %v", err)
		}
	})
}

// fnUnitRuntime is the real worker runtime, with its container list narrowed
// to one unit: the containers real runnernet labelled with that unit (its
// proxy) and the runner workers of that generation. Everything else on the
// daemon is left out, so the admission scans judge only what TC-1219-40
// created, on the labels real Docker reports for it.
type fnUnitRuntime struct {
	*docker.WorkerRuntime
	unit UnitID
}

func (r fnUnitRuntime) Containers(ctx context.Context) ([]docker.WorkerContainer, error) {
	cs, err := r.WorkerRuntime.Containers(ctx)
	if err != nil {
		return nil, err
	}
	var out []docker.WorkerContainer
	for _, c := range cs {
		worker := c.Labels[proto.RunnerWorkerLabel] == proto.RunnerWorkerLabelValue &&
			fnUnit(mustUint(c.Labels[proto.RunnerWorkerGenerationLabel])) == r.unit
		if c.Labels[LabelUnit] == string(r.unit) || worker {
			out = append(out, c)
		}
	}
	return out, nil
}

// fnNoPublish is the exit-event publisher TC-1219-40 needs to build a
// Service: the case admits and rechecks, and never starts a worker, so no
// exit event is published.
type fnNoPublish struct{}

func (fnNoPublish) Publish(string, []byte) error { return nil }

func mustUint(s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// fnWorkerNet is the agent's adapter (agent/cmd/rasputin-agent,
// runnernet_wiring.go) in brief: one unit per generation, base 36, with the
// worker's scope labels on the proxy.
type fnWorkerNet struct {
	s    *Service
	node string
}

func fnUnit(gen uint64) UnitID { return UnitID(strconv.FormatUint(gen, 36)) }

func (w *fnWorkerNet) Prepare(ctx context.Context, ref runnerworker.WorkerRef) (runnerworker.NetworkAttachment, error) {
	r := ref.Reach
	a, err := w.s.Prepare(ctx, fnUnit(ref.Scope.Generation), &Spec{Home: r.Home, Mesh: r.Mesh, Console: r.Console,
		HomeEntries: r.HomeEntries, MeshEntries: r.MeshEntries, EgressEntries: r.EgressEntries, EgressMode: r.EgressMode},
		proto.RunnerWorkerScopeLabels(w.node, ref.Scope))
	return runnerworker.NetworkAttachment{Networks: a.Networks, Env: a.Env}, err
}

func (w *fnWorkerNet) Lookup(_ context.Context, ref runnerworker.WorkerRef) (runnerworker.NetworkAttachment, error) {
	a, err := w.s.Attachment(fnUnit(ref.Scope.Generation))
	return runnerworker.NetworkAttachment{Networks: a.Networks, Env: a.Env}, err
}

func (w *fnWorkerNet) Verify(ctx context.Context, ref runnerworker.WorkerRef) error {
	return w.s.Verify(ctx, fnUnit(ref.Scope.Generation))
}

func (w *fnWorkerNet) Release(ctx context.Context, ref runnerworker.WorkerRef) error {
	return w.s.Teardown(ctx, fnUnit(ref.Scope.Generation))
}

// fnRegistryImage is registry 3.0.0's index, by digest.
const fnRegistryImage = "registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"

// fnWorkerImage derives a worker image from the curl probe: the runner
// image's hook environment (which verify requires) and a sleep as its
// command. It is pushed to a registry of the test's own so it has a
// repository digest; the registry is removed, the image stays.
func fnWorkerImage(t *testing.T) proto.RunnerWorkerImage {
	t.Helper()
	fnMust(t, "docker", "pull", "-q", fnRegistryImage)
	reg := fnMust(t, "docker", "run", "-d", "-p", "127.0.0.1::5000", fnRegistryImage)
	defer func() { _, _ = fnRun(t, "docker", "rm", "-f", reg) }() // test residue only
	var port string
	for _, l := range strings.Split(fnMust(t, "docker", "port", reg, "5000"), "\n") {
		if strings.HasPrefix(l, "127.0.0.1:") {
			port = strings.TrimPrefix(strings.TrimSpace(l), "127.0.0.1:")
		}
	}
	deadline := time.Now().Add(fnStep)
	for {
		resp, err := http.Get("http://127.0.0.1:" + port + "/v2/")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the registry never served /v2/: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	src := fnMust(t, "docker", "create", fnCurlImage)
	defer func() { _, _ = fnRun(t, "docker", "rm", "-f", src) }() // test residue only
	repo := "localhost:" + port + "/rrp-fn-worker"
	fnMust(t, "docker", "commit",
		"--change", "ENV ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/lib/rasputin-runner-pool/job-started.sh",
		"--change", "ENV RASPUTIN_JOBGATE_CONTAINER=1",
		"--change", `CMD ["sleep","3600"]`, src, repo+":1")
	fnMust(t, "docker", "push", "-q", repo+":1")
	// The CLI ends its answer with a newline; left on, the digest is 65
	// characters after "sha256:" and admission refuses it as malformed
	// (F-1219-29).
	_, digest, ok := strings.Cut(strings.TrimSpace(fnMust(t, "docker", "image", "inspect", "-f", "{{index .RepoDigests 0}}", repo+":1")), "@")
	if !ok {
		t.Fatal("the pushed image has no repository digest")
	}
	return proto.RunnerWorkerImage{Repository: repo, Arch: runtime.GOARCH, Digest: digest}
}
