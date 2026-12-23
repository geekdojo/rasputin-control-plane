package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh/meshstable"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
)

// ============================================================================
// fakeDocker — programmable CmdRunner that models container state
// ============================================================================

// fakeDocker is a state machine that mimics enough of the docker CLI for
// supervisor tests:
//
//   - Tracks container existence + running/stopped
//   - Tracks whether the image is locally present
//   - Records every CLI invocation (name + args) for assertion
//   - Allows per-command error injection
//
// Tests own the post-condition state explicitly (e.g. "Start should leave
// the container in state=running") which keeps assertions black-box.
type fakeDocker struct {
	mu              sync.Mutex
	imagePresent    bool
	containerExists bool
	containerState  string // "running" | "exited" | "created"
	calls           []dockerCall
	errOnCmd        map[string]error // keyed by first arg (e.g. "pull")
	mintCount       int              // # of `docker exec ... apikeys create`
	// apiKeys is Headscale's api key table as the fake CLI sees it:
	// prefix -> expired. Seed it to model keys minted before the test.
	apiKeys   map[string]bool
	expireErr error // injected failure for `apikeys expire`
	// label is the container's rasputin.spec label, "" for none; imageID is
	// what `image inspect --format {{.Id}}` answers, "sha256:abc" when unset.
	label   string
	imageID string
	// onRestart, when set, runs inside `restart` after the container is
	// running again: a write landing during the restart window.
	onRestart func()
	// beforeCmd, when set, runs before each call takes the fake's lock, so a
	// test can hold one caller between two docker calls.
	beforeCmd func(args []string)
	// starts counts the container's process starts (run, start, restart):
	// the start time the sign-in's inspect answers is derived from it
	// (geekdojo/geekdojo-brain#1035).
	starts int
}

// startedAt is the container's State.StartedAt as the fake answers it.
func (f *fakeDocker) startedAt() string {
	return fmt.Sprintf("2026-12-22T10:00:%02d.000000000Z", f.starts)
}

func (f *fakeDocker) imageIDValue() string {
	if f.imageID == "" {
		return "sha256:abc"
	}
	return f.imageID
}

type dockerCall struct {
	Name string
	Args []string
}

func newFakeDocker() *fakeDocker {
	return &fakeDocker{errOnCmd: map[string]error{}, apiKeys: map[string]bool{}}
}

func (f *fakeDocker) record(args []string) {
	f.calls = append(f.calls, dockerCall{Name: "docker", Args: append([]string(nil), args...)})
}

func (f *fakeDocker) snapshot() []dockerCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]dockerCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeDocker) cmdNames() []string {
	out := []string{}
	for _, c := range f.snapshot() {
		if len(c.Args) > 0 {
			out = append(out, c.Args[0])
		}
	}
	return out
}

func (f *fakeDocker) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if f.beforeCmd != nil {
		f.beforeCmd(args)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(args)
	if len(args) == 0 {
		return nil, errors.New("fakeDocker: empty args")
	}
	if injected, ok := f.errOnCmd[args[0]+"/"+sub(args)]; ok {
		return []byte("injected error"), injected
	}
	if injected, ok := f.errOnCmd[args[0]]; ok {
		return []byte("injected error"), injected
	}
	switch args[0] {
	case "inspect":
		// args: inspect --type container [--format ...] <name>
		if !f.containerExists {
			return []byte("Error: No such object: rasputin-headscale"),
				errors.New("exit status 1")
		}
		// If --format is present, return the formatted value; otherwise
		// return a minimal JSON array shaped like docker inspect.
		for i := 0; i < len(args); i++ {
			if args[i] == "--format" && i+1 < len(args) {
				if args[i+1] == "{{.State.Status}}" {
					return []byte(f.containerState + "\n"), nil
				}
				if args[i+1] == "{{.State.Running}}|{{.State.StartedAt}}" {
					return []byte(fmt.Sprintf("%t|%s\n", f.containerState == "running", f.startedAt())), nil
				}
				if strings.Contains(args[i+1], "rasputin.spec") {
					if f.label == "" {
						return []byte("<no value>\n"), nil
					}
					return []byte(f.label + "\n"), nil
				}
			}
		}
		// Plain inspect (used by ContainerInfo).
		body := fmt.Sprintf(`[{"Name":"/rasputin-headscale","State":{"Status":%q,"StartedAt":"2026-06-01T18:00:00Z"},"Config":{"Image":%q},"NetworkSettings":{"Ports":{"8080/tcp":[{"HostPort":"18080"}]}}}]`,
			f.containerState, defaultImage)
		return []byte(body), nil
	case "image":
		// args: image inspect <ref>
		if len(args) >= 2 && args[1] == "inspect" {
			if f.imagePresent {
				return []byte(f.imageIDValue() + "\n"), nil
			}
			return []byte("Error: No such image"), errors.New("exit status 1")
		}
	case "pull":
		f.imagePresent = true
		return []byte("Status: Downloaded newer image\n"), nil
	case "run":
		f.containerExists = true
		f.containerState = "running"
		f.starts++
		f.label = ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--label" {
				f.label = strings.TrimPrefix(args[i+1], "rasputin.spec=")
			}
		}
		return []byte("0123abc\n"), nil
	case "rm":
		if !f.containerExists || f.containerState == "running" {
			return nil, errors.New("cannot remove")
		}
		f.containerExists = false
		f.label = ""
		return []byte("rasputin-headscale\n"), nil
	case "start":
		if !f.containerExists {
			return nil, errors.New("no such container")
		}
		f.containerState = "running"
		f.starts++
		return []byte("rasputin-headscale\n"), nil
	case "stop":
		if !f.containerExists {
			return nil, errors.New("no such container")
		}
		f.containerState = "exited"
		return []byte("rasputin-headscale\n"), nil
	case "restart":
		if !f.containerExists {
			return nil, errors.New("no such container")
		}
		f.containerState = "running"
		f.starts++
		if f.onRestart != nil {
			f.onRestart()
		}
		return []byte("rasputin-headscale\n"), nil
	case "exec":
		// args: exec <container> headscale apikeys create --expiration <dur>
		//       exec <container> headscale apikeys expire --prefix <p>
		if !f.containerExists || f.containerState != "running" {
			return nil, errors.New("container not running")
		}
		if len(args) >= 5 && args[3] == "apikeys" && args[4] == "expire" {
			if f.expireErr != nil {
				return []byte("Cannot expire Api Key: injected"), f.expireErr
			}
			prefix := args[len(args)-1]
			if _, ok := f.apiKeys[prefix]; !ok {
				return []byte("Cannot expire Api Key: record not found\n"), errors.New("exit status 1")
			}
			f.apiKeys[prefix] = true
			return []byte("Key expired\n"), nil
		}
		f.mintCount++
		// Mimic the 0.28 CLI: the key alone, "hskey-api-<12-char prefix>-<secret>".
		prefix := fmt.Sprintf("pfx%09d", f.mintCount)
		f.apiKeys[prefix] = false
		key := "hskey-api-" + prefix + "-" + strings.Repeat("s", 64)
		return []byte(key + "\n"), nil
	}
	return nil, fmt.Errorf("fakeDocker: unhandled command: %v", args)
}

// sub returns "<second-arg>" for compound commands ("image inspect", etc.)
// so error-injection keys can target sub-commands like "image/inspect".
func sub(args []string) string {
	if len(args) >= 2 {
		return args[1]
	}
	return ""
}

// alwaysHealthy is a probe that passes at once — short-circuits the
// supervisor's waitHealthy poll when the test doesn't care about /health.
func alwaysHealthy() func(context.Context) error {
	return func(context.Context) error { return nil }
}

// alwaysUnhealthy fails every probe — drives waitHealthy through its
// time-out branch.
func alwaysUnhealthy() func(context.Context) error {
	return func(context.Context) error { return errors.New("connection refused") }
}

func newTestSupervisor(t *testing.T, fd *fakeDocker, opts ...func(*DockerSupervisorConfig)) *DockerSupervisor {
	t.Helper()
	cfg := DockerSupervisorConfig{
		StateDir:      t.TempDir(),
		ListenAddr:    "127.0.0.1:18080", // a real port: Start renders the relay map at it
		Runner:        fd.run,
		HealthTimeout: 2 * time.Second,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	s, err := newSup(cfg)
	if err != nil {
		t.Fatalf("NewDockerSupervisor: %v", err)
	}
	s.probe = alwaysHealthy()
	return s
}

// ============================================================================
// Constructor + defaults
// ============================================================================

func TestDockerSupervisor_Constructor_RequiresStateDir(t *testing.T) {
	if _, err := newSup(DockerSupervisorConfig{}); err == nil {
		t.Fatal("expected error for missing StateDir")
	}
}

func TestDockerSupervisor_Constructor_AppliesDefaults(t *testing.T) {
	s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewDockerSupervisor: %v", err)
	}
	if s.cfg.ContainerName != defaultContainerName {
		t.Errorf("ContainerName: %q", s.cfg.ContainerName)
	}
	if s.cfg.Image != defaultImage {
		t.Errorf("Image: %q", s.cfg.Image)
	}
	if s.cfg.ListenAddr != defaultListenAddr {
		t.Errorf("ListenAddr: %q", s.cfg.ListenAddr)
	}
	// ServerURL is derived from the resolved server host, not a literal
	// "http://0.0.0.0:18080" — the wildcard wouldn't be navigable. Just
	// assert it's non-empty + parses; the exact value depends on the
	// host's network (and may differ in CI vs dev).
	if s.cfg.ServerURL == "" {
		t.Error("ServerURL: empty")
	}
	if !strings.HasPrefix(s.cfg.ServerURL, "http://") {
		t.Errorf("ServerURL: want http:// prefix, got %q", s.cfg.ServerURL)
	}
	if strings.Contains(s.cfg.ServerURL, "0.0.0.0") {
		t.Errorf("ServerURL: 0.0.0.0 leaked into URL: %q", s.cfg.ServerURL)
	}
	if s.cfg.DockerBin != "docker" {
		t.Errorf("DockerBin: %q", s.cfg.DockerBin)
	}
	if s.cfg.HealthTimeout != defaultHealthTimeout || s.cfg.PullTimeout != defaultPullTimeout {
		t.Errorf("timeouts: health=%v pull=%v", s.cfg.HealthTimeout, s.cfg.PullTimeout)
	}
}

func TestBaseDomainFor(t *testing.T) {
	cases := map[string]string{
		"home1":     "home1.internal",
		"":          "rasputin.internal", // dev / unnamed cluster
		"  home2  ": "home2.internal",    // trimmed
	}
	for in, want := range cases {
		if got := baseDomainFor(in); got != want {
			t.Errorf("baseDomainFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRenderConfig_MagicDNSAndBaseDomain(t *testing.T) {
	s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir(), ClusterID: "home1"})
	if err != nil {
		t.Fatalf("NewDockerSupervisor: %v", err)
	}
	body, err := s.renderConfig()
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	got := string(body)
	for _, want := range []string{"magic_dns: true", "base_domain: home1.internal"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered config missing %q:\n%s", want, got)
		}
	}
	// Must not regress to the old disabled defaults.
	if strings.Contains(got, "magic_dns: false") || strings.Contains(got, "rasputin.invalid") {
		t.Errorf("rendered config still carries disabled-MagicDNS defaults:\n%s", got)
	}
}

func TestResolveServerHost(t *testing.T) {
	// Explicit IP passes through unchanged — operator's choice wins.
	if got := resolveServerHost("127.0.0.1:18080"); got != "127.0.0.1" {
		t.Errorf("loopback should pass through; got %q", got)
	}
	if got := resolveServerHost("192.168.1.10:18080"); got != "192.168.1.10" {
		t.Errorf("specific IP should pass through; got %q", got)
	}
	// Wildcards resolve to something else — exact value depends on host
	// network state, but it must NOT be "0.0.0.0" / "::" / "" (any of
	// those would produce an unnavigable URL).
	for _, listen := range []string{"0.0.0.0:18080", "[::]:18080"} {
		got := resolveServerHost(listen)
		if got == "" || got == "0.0.0.0" || got == "::" {
			t.Errorf("resolveServerHost(%q) must not return wildcard / empty; got %q", listen, got)
		}
	}
}

func TestPortOf(t *testing.T) {
	if got := portOf("127.0.0.1:18080"); got != "18080" {
		t.Errorf("got %q", got)
	}
	if got := portOf("0.0.0.0:9999"); got != "9999" {
		t.Errorf("got %q", got)
	}
	// Malformed → safe default; never blank, never panic.
	if got := portOf("garbage"); got != "18080" {
		t.Errorf("malformed addr should fall back to 18080; got %q", got)
	}
}

// ============================================================================
// Lifecycle
// ============================================================================

func TestDockerSupervisor_Start_NoPullWhenImagePresent(t *testing.T) {
	fd := newFakeDocker()
	fd.imagePresent = true
	s := newTestSupervisor(t, fd)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	for _, c := range fd.snapshot() {
		if len(c.Args) > 0 && c.Args[0] == "pull" {
			t.Errorf("unexpected pull call when image present: %v", c.Args)
		}
	}
}

// The container lifecycle by state (stopped → gate, rm, run; running with a
// matching label → left alone) is TC-1037-04, in container_spec_test.go.

func TestDockerSupervisor_Start_RunArgsIncludePortAndMounts(t *testing.T) {
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
		c.ListenAddr = "127.0.0.1:19999"
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	var runCall *dockerCall
	for _, c := range fd.snapshot() {
		if len(c.Args) > 0 && c.Args[0] == "run" {
			runCall = &c
			break
		}
	}
	if runCall == nil {
		t.Fatal("no docker run call recorded")
	}
	joined := strings.Join(runCall.Args, " ")
	for _, want := range []string{
		"--name " + defaultContainerName,
		"--restart unless-stopped",
		"-p 127.0.0.1:19999:8080",
		"/etc/headscale:ro",
		"/var/lib/headscale",
		defaultImage,
		"serve",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("run args missing %q: %v", want, runCall.Args)
		}
	}
}

func TestDockerSupervisor_Start_FailsWhenHealthTimesOut(t *testing.T) {
	fd := newFakeDocker()
	fd.imagePresent = true
	fd.containerExists = true
	fd.containerState = "running"
	s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
		c.HealthTimeout = 300 * time.Millisecond
	})
	s.probe = alwaysUnhealthy()
	start := time.Now()
	err := s.Start(context.Background())
	if err == nil {
		t.Fatal("expected timeout error from Start")
	}
	if !strings.Contains(err.Error(), "not healthy") {
		t.Errorf("error should mention health timeout; got %v", err)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
		t.Errorf("waitHealthy returned too quickly: %v", elapsed)
	}
}

func TestDockerSupervisor_Stop_RunningContainer(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists = true
	fd.containerState = "running"
	s := newTestSupervisor(t, fd)
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	got := fd.cmdNames()
	want := []string{"inspect", "stop"}
	if !equalStringSlices(got, want) {
		t.Errorf("docker calls: got %v want %v", got, want)
	}
}

func TestDockerSupervisor_Stop_NoopWhenStopped(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists = true
	fd.containerState = "exited"
	s := newTestSupervisor(t, fd)
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, c := range fd.snapshot() {
		if len(c.Args) > 0 && c.Args[0] == "stop" {
			t.Errorf("unexpected stop call: %v", c.Args)
		}
	}
}

func TestDockerSupervisor_Stop_MissingContainerIsNoop(t *testing.T) {
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd)
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("Stop on missing container should be a no-op, got %v", err)
	}
}

// ============================================================================
// Healthy
// ============================================================================

func TestDockerSupervisor_Healthy_RunningAndPortOpen(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists = true
	fd.containerState = "running"
	s := newTestSupervisor(t, fd)
	ok, err := s.Healthy(context.Background())
	if err != nil {
		t.Fatalf("Healthy: %v", err)
	}
	if !ok {
		t.Error("expected healthy=true")
	}
}

func TestDockerSupervisor_Healthy_RunningButPortClosed(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists = true
	fd.containerState = "running"
	s := newTestSupervisor(t, fd)
	s.probe = alwaysUnhealthy()
	ok, err := s.Healthy(context.Background())
	if err != nil {
		t.Fatalf("Healthy: %v", err)
	}
	if ok {
		t.Error("expected healthy=false when port refuses connections")
	}
}

func TestDockerSupervisor_Healthy_NotRunning(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists = true
	fd.containerState = "exited"
	s := newTestSupervisor(t, fd)
	ok, err := s.Healthy(context.Background())
	if err != nil {
		t.Fatalf("Healthy: %v", err)
	}
	if ok {
		t.Error("expected healthy=false when container is exited")
	}
}

func TestDockerSupervisor_Healthy_MissingContainer(t *testing.T) {
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd)
	ok, err := s.Healthy(context.Background())
	if err != nil {
		t.Fatalf("Healthy: %v", err)
	}
	if ok {
		t.Error("expected healthy=false when container is missing")
	}
}

// ============================================================================
// Config rendering
// ============================================================================

// ============================================================================
// TLS / HTTPS mode
// ============================================================================

func TestDockerSupervisor_TLSMode_DefaultsServerURLToHTTPS(t *testing.T) {
	ca, err := tlsca.Ensure(tlsca.ControlplaneConfig(), t.TempDir(), "x", tlscatest.Deps())
	if err != nil {
		t.Fatalf("tlsca.Ensure: %v", err)
	}
	s, err := newSup(DockerSupervisorConfig{
		StateDir: t.TempDir(),
		MeshCA:   ca,
	})
	if err != nil {
		t.Fatalf("NewDockerSupervisor: %v", err)
	}
	if !strings.HasPrefix(s.cfg.ServerURL, "https://") {
		t.Errorf("ServerURL should be https:// in TLS mode; got %q", s.cfg.ServerURL)
	}
}

func TestDockerSupervisor_TLSMode_RenderedConfigPointsAtLeaf(t *testing.T) {
	ca, err := tlsca.Ensure(tlsca.ControlplaneConfig(), t.TempDir(), "x", tlscatest.Deps())
	if err != nil {
		t.Fatalf("tlsca.Ensure: %v", err)
	}
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
		c.MeshCA = ca
		c.ListenAddr = "127.0.0.1:18080" // pinned so leaf SAN check is deterministic
	})
	body, err := s.renderConfig()
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	rendered := string(body)
	if !strings.Contains(rendered, `tls_cert_path: "/etc/headscale-certs/leaf.pem"`) {
		t.Errorf("config missing tls_cert_path; got:\n%s", rendered)
	}
	if !strings.Contains(rendered, `tls_key_path: "/etc/headscale-certs/leaf.key"`) {
		t.Errorf("config missing tls_key_path; got:\n%s", rendered)
	}
}

func TestDockerSupervisor_TLSMode_StartMintsLeafAndMountsIt(t *testing.T) {
	ca, err := tlsca.Ensure(tlsca.ControlplaneConfig(), t.TempDir(), "x", tlscatest.Deps())
	if err != nil {
		t.Fatalf("tlsca.Ensure: %v", err)
	}
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
		c.MeshCA = ca
		c.ListenAddr = "127.0.0.1:18080"
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Leaf files written under <state>/certs.
	certPath := filepath.Join(s.cfg.StateDir, "certs", "leaf.pem")
	keyPath := filepath.Join(s.cfg.StateDir, "certs", "leaf.key")
	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("leaf cert not minted: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("leaf key not minted: %v", err)
	}
	// docker run args include the certs bind mount.
	var runCall *dockerCall
	for _, c := range fd.snapshot() {
		if len(c.Args) > 0 && c.Args[0] == "run" {
			rc := c
			runCall = &rc
			break
		}
	}
	if runCall == nil {
		t.Fatal("no docker run call")
	}
	if !strings.Contains(strings.Join(runCall.Args, " "), "/etc/headscale-certs:ro") {
		t.Errorf("run args missing certs mount: %v", runCall.Args)
	}
}

// HTTP mode (no MeshCA) must NOT touch the certs dir or render TLS
// paths — keeps the bring-up / test path lightweight.
func TestDockerSupervisor_HTTPMode_NoLeafNoMount(t *testing.T) {
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd) // MeshCA nil by default
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.StateDir, "certs")); err == nil {
		t.Error("certs dir was created in HTTP mode (should be skipped)")
	}
	for _, c := range fd.snapshot() {
		if len(c.Args) > 0 && c.Args[0] == "run" {
			joined := strings.Join(c.Args, " ")
			if strings.Contains(joined, "headscale-certs") {
				t.Errorf("HTTP-mode run args leaked TLS mount: %v", c.Args)
			}
		}
	}
	body, err := s.renderConfig()
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	if !strings.Contains(string(body), `tls_cert_path: ""`) {
		t.Errorf("HTTP-mode config should have empty tls_cert_path; got:\n%s", body)
	}
}

func TestDockerSupervisor_RenderConfig_IncludesKeyFields(t *testing.T) {
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
		c.ServerURL = "http://mesh.rasputin.local:18080"
		c.ListenAddr = "127.0.0.1:18080"
	})
	body, err := s.renderConfig()
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	got := string(body)
	for _, want := range []string{
		"server_url: http://mesh.rasputin.local:18080",
		"listen_addr: 0.0.0.0:8080", // bound inside the container
		"/var/lib/headscale/noise_private.key",
		"/var/lib/headscale/db.sqlite",
		"magic_dns: true",
		"base_domain: rasputin.internal", // no ClusterID set → dev default
		"disable_check_updates: true",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered config missing %q\n---\n%s", want, got)
		}
	}
}

// Surprise-net: if the operator stops and restarts Rasputin while the
// container is still running externally, Start must NOT touch it
// destructively. We rely on writeConfig being safe to re-execute (atomic
// replace) and on the data living outside the container.
func TestDockerSupervisor_Start_DoesNotDestroyExistingState(t *testing.T) {
	fd := newFakeDocker()
	fd.imagePresent = true
	fd.containerExists = true
	fd.containerState = "running"
	s := newTestSupervisor(t, fd)
	// Seed an existing config.yaml that's "newer" than the template
	// would produce; Start should still overwrite (idempotent), but it
	// MUST NOT touch the data dir.
	if err := os.MkdirAll(filepath.Join(s.cfg.StateDir, "data"), 0o755); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	canary := filepath.Join(s.cfg.StateDir, "data", "db.sqlite")
	if err := os.WriteFile(canary, []byte("DO NOT DELETE"), 0o644); err != nil {
		t.Fatalf("seed canary: %v", err)
	}

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got, err := os.ReadFile(canary)
	if err != nil {
		t.Fatalf("read canary: %v", err)
	}
	if string(got) != "DO NOT DELETE" {
		t.Errorf("supervisor touched data dir: %q", got)
	}
}

// ============================================================================
// inspect parsing
// ============================================================================

func TestDockerSupervisor_Inspect_DistinguishesMissing(t *testing.T) {
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd)
	state, err := s.inspect(context.Background())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if state != containerMissing {
		t.Errorf("state: got %v want containerMissing", state)
	}
}

func TestDockerSupervisor_Inspect_ExitedTreatedAsStopped(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists = true
	fd.containerState = "exited"
	s := newTestSupervisor(t, fd)
	state, err := s.inspect(context.Background())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if state != containerStopped {
		t.Errorf("state: got %v want containerStopped", state)
	}
}

// ============================================================================
// ContainerInfo
// ============================================================================

func TestDockerSupervisor_ContainerInfo(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists = true
	fd.containerState = "running"
	s := newTestSupervisor(t, fd)
	info, err := s.ContainerInfo(context.Background())
	if err != nil {
		t.Fatalf("ContainerInfo: %v", err)
	}
	if info.Name != "rasputin-headscale" {
		t.Errorf("Name: %q", info.Name)
	}
	if info.Status != "running" {
		t.Errorf("Status: %q", info.Status)
	}
	if !strings.Contains(info.Ports, "18080→8080/tcp") {
		t.Errorf("Ports: %q", info.Ports)
	}
	if info.Image != defaultImage {
		t.Errorf("Image: %q", info.Image)
	}
}

// ============================================================================
// Concurrency sanity — Start under context cancel returns the ctx error
// ============================================================================

func TestDockerSupervisor_Start_RespectsContextCancellation(t *testing.T) {
	fd := newFakeDocker()
	fd.imagePresent = true
	fd.containerExists = true
	fd.containerState = "running"
	s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
		c.HealthTimeout = 10 * time.Second
	})
	s.probe = alwaysUnhealthy()
	ctx, cancel := context.WithCancel(context.Background())
	var got atomic.Pointer[error]
	done := make(chan struct{})
	go func() {
		err := s.Start(ctx)
		got.Store(&err)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after ctx cancel")
	}
	if got.Load() == nil || !errors.Is(*got.Load(), context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", got.Load())
	}
}

// ============================================================================
// helpers
// ============================================================================

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// renderTestConfig renders the Headscale config the supervisor would write, so
// the DERP assertions below read the real template rather than a copy of it.
func renderTestConfig(t *testing.T) string {
	t.Helper()
	s := newTestSupervisor(t, newFakeDocker())
	// Start() normally creates this; we call writeConfig directly.
	if err := os.MkdirAll(filepath.Join(s.cfg.StateDir, "config"), 0o755); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if _, err := s.writeConfig(); err != nil {
		t.Fatalf("writeConfig: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(s.cfg.StateDir, "config", "config.yaml"))
	if err != nil {
		t.Fatalf("read rendered config: %v", err)
	}
	return string(b)
}

// The startup DERP fetch is what makes a controlplane require internet: with a
// url listed, Headscale GETs the map at boot and treats failure as FATAL. On
// the 2026-08-03 bench that crash-looped the container forever on a standalone
// segment (lookup controlplane.tailscale.com … server misbehaving), so the
// mesh never formed — despite the OS baking the container image specifically
// so first boot works offline.
func TestConfig_NoStartupDERPFetch(t *testing.T) {
	cfg := renderTestConfig(t)
	if strings.Contains(cfg, "controlplane.tailscale.com") {
		t.Error("config still lists a remote DERP url — Headscale will fetch it at startup and die without internet")
	}
	if !strings.Contains(cfg, "urls: []") {
		t.Error("derp.urls must be empty so no fetch happens at startup")
	}
}

// With no remote map, the cluster needs its own relay or clients have nothing
// to bootstrap against. Its region comes from the rendered relay file, not
// the automatic region (geekdojo/geekdojo-brain#1039, H-DERPFILE).
func TestConfig_EmbeddedDERPEnabled(t *testing.T) {
	cfg := renderTestConfig(t)
	for _, want := range []string{
		"enabled: true",
		"region_id: 999",
		"stun_listen_addr",
		"automatically_add_embedded_derp_region: false",
		"paths: [/etc/headscale/derp.yaml]",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("embedded DERP config missing %q", want)
		}
	}
}

// STUN must follow the HTTP bind. An operator who narrows ListenAddr to
// loopback for dev must not silently get a LAN-facing STUN listener.
func TestStunPublish(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"0.0.0.0:18080", "0.0.0.0:3478"},
		{"127.0.0.1:18080", "127.0.0.1:3478"},
		{"192.168.1.181:18080", "192.168.1.181:3478"},
	} {
		if got := stunPublish(tc.in); got != tc.want {
			t.Errorf("stunPublish(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Headscale's metrics/debug listener is off (an empty address disables it
// in headscale 0.28.0) and the embedded DERP relay's client verification is
// written explicitly rather than left to Headscale's default.
func TestRenderConfig_MetricsOffAndDERPVerifiesClients(t *testing.T) {
	s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewDockerSupervisor: %v", err)
	}
	body, err := s.renderConfig()
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	var cfg struct {
		MetricsListenAddr *string `yaml:"metrics_listen_addr"`
		DERP              struct {
			Server struct {
				VerifyClients *bool `yaml:"verify_clients"`
			} `yaml:"server"`
		} `yaml:"derp"`
	}
	if err := yaml.Unmarshal(body, &cfg); err != nil {
		t.Fatalf("rendered config is not YAML: %v", err)
	}
	if cfg.MetricsListenAddr == nil || *cfg.MetricsListenAddr != "" {
		t.Errorf("metrics_listen_addr must be present and empty, got %v", cfg.MetricsListenAddr)
	}
	if strings.Contains(string(body), "9090") {
		t.Errorf("config still names :9090:\n%s", body)
	}
	if v := cfg.DERP.Server.VerifyClients; v == nil || !*v {
		t.Errorf("derp.server.verify_clients must be written as true, got %v", v)
	}
}

// ============================================================================
// Configuration reconcile (geekdojo/geekdojo-brain#369)
// ============================================================================

// rcRig is a supervisor over fakeDocker in TC-369-01's state: a running
// container whose spec label matches, config.yaml and derp.yaml equal to the
// render, and a record equal to their digest. Its logger keeps every record,
// and its cleanup checks that no record and no error it was handed carries a
// digest (TC-369-16).
type rcRig struct {
	t       *testing.T
	fd      *fakeDocker
	s       *DockerSupervisor
	logs    *captureHandler
	gate    *recordingGate
	errs    []error
	digests []string
}

func newRCRig(t *testing.T) *rcRig {
	t.Helper()
	r := &rcRig{t: t, fd: newFakeDocker(), logs: &captureHandler{}, gate: &recordingGate{}}
	r.fd.imagePresent = true
	r.s = newTestSupervisor(t, r.fd, func(c *DockerSupervisorConfig) {
		c.Log, c.DataGate = slog.New(r.logs), r.gate
	})
	spec := wantSpec(t, r.s, r.fd)
	r.s.runImage, r.s.imageID = "", ""
	r.fd.containerExists, r.fd.containerState, r.fd.label = true, "running", spec
	markApplied(t, r.s)
	t.Cleanup(r.leakCheck)
	return r
}

// markApplied writes the supervisor's render and records it as applied.
func markApplied(t *testing.T, s *DockerSupervisor) {
	t.Helper()
	if err := s.prepareHostDirs(); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.reconcileConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.writeApplied(d); err != nil {
		t.Fatal(err)
	}
}

// other is a second supervisor over the rig's state directory and docker,
// rendering a different server_url: a changed render.
func (r *rcRig) other(opts ...func(*DockerSupervisorConfig)) *DockerSupervisor {
	r.t.Helper()
	return newTestSupervisor(r.t, r.fd, append([]func(*DockerSupervisorConfig){func(c *DockerSupervisorConfig) {
		c.StateDir, c.ServerURL = r.s.cfg.StateDir, "http://other.example:18080"
		c.Log, c.DataGate = slog.New(r.logs), r.gate
	}}, opts...)...)
}

func (r *rcRig) configPath() string { return filepath.Join(r.s.cfg.StateDir, "config", "config.yaml") }
func (r *rcRig) relayPath() string  { return filepath.Join(r.s.cfg.StateDir, "config", "derp.yaml") }
func (r *rcRig) recordPath() string { return filepath.Join(r.s.cfg.StateDir, "config.applied") }

// digest is the sha256 over config.yaml then derp.yaml as they are on disk,
// computed here from the record format's description rather than by the
// supervisor: each path, a NUL, then 0x00 for an absent file or 0x01, the
// length as eight big-endian bytes and the bytes.
func (r *rcRig) digest() string {
	r.t.Helper()
	h := sha256.New()
	for _, p := range []string{r.configPath(), r.relayPath()} {
		h.Write([]byte(p))
		h.Write([]byte{0})
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			h.Write([]byte{0})
			continue
		}
		if err != nil {
			r.t.Fatal(err)
		}
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write([]byte{1})
		h.Write(n[:])
		h.Write(b)
	}
	d := hex.EncodeToString(h.Sum(nil))
	r.digests = append(r.digests, d)
	return d
}

// record is the record file's content; "" when absent.
func (r *rcRig) record() string {
	r.t.Helper()
	b, err := os.ReadFile(r.recordPath())
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		r.t.Fatal(err)
	}
	if d := strings.TrimSpace(string(b)); len(d) == 64 {
		r.digests = append(r.digests, d)
	}
	return string(b)
}

// recordIsDigest fails unless the record holds the inputs' current digest.
func (r *rcRig) recordIsDigest() {
	r.t.Helper()
	if got, want := r.record(), r.digest()+"\n"; got != want {
		r.t.Errorf("record %q, want the inputs' digest %q", got, want)
	}
}

// keep notes err for the leak check and returns it.
func (r *rcRig) keep(err error) error {
	if err != nil {
		r.errs = append(r.errs, err)
	}
	return err
}

// count is how many calls with verb the fake saw since the last reset.
func (r *rcRig) count(verb string) int {
	n := 0
	for _, v := range r.fd.cmdNames() {
		if v == verb {
			n++
		}
	}
	return n
}

func (r *rcRig) reset() {
	r.fd.mu.Lock()
	r.fd.calls = nil
	r.fd.mu.Unlock()
}

// noLifecycle fails on any restart, stop, rm or run since the last reset.
func (r *rcRig) noLifecycle() {
	r.t.Helper()
	for _, v := range []string{"restart", "stop", "rm", "run"} {
		if n := r.count(v); n != 0 {
			r.t.Errorf("%d %s calls, want none; calls %v", n, v, r.fd.cmdNames())
		}
	}
}

// leakCheck is TC-369-16's second half: no log record and no returned error
// carries a digest the test saw.
func (r *rcRig) leakCheck() {
	if b, err := os.ReadFile(r.recordPath()); err == nil && len(strings.TrimSpace(string(b))) == 64 {
		r.digests = append(r.digests, strings.TrimSpace(string(b)))
	}
	r.logs.mu.Lock()
	defer r.logs.mu.Unlock()
	for _, d := range r.digests {
		for _, rec := range r.logs.recs {
			for k, v := range rec {
				if strings.Contains(v, d) {
					r.t.Errorf("log record field %s carries the digest: %v", k, rec)
				}
			}
		}
		for _, err := range r.errs {
			if strings.Contains(err.Error(), d) {
				r.t.Errorf("an error carries the digest: %v", err)
			}
		}
	}
}

// mtimes sets the files' times an hour back and returns a check that they
// were not written since.
func mtimes(t *testing.T, paths ...string) func() {
	t.Helper()
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, p := range paths {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		for _, p := range paths {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if !fi.ModTime().Equal(old) {
				t.Errorf("%s was written (mtime %v, want %v)", p, fi.ModTime(), old)
			}
		}
	}
}

// TC-369-01: an unchanged render with a matching record is a no-op for
// ReconcileConfig and for Start: no lifecycle call, no file written.
func TestReconcileConfig_TC369_01_UnchangedIsNoop(t *testing.T) {
	r := newRCRig(t)
	before := r.record()
	unchanged := mtimes(t, r.configPath(), r.relayPath(), r.recordPath())
	if err := r.keep(r.s.ReconcileConfig(t.Context())); err != nil {
		t.Fatalf("ReconcileConfig: %v", err)
	}
	if err := r.keep(r.s.Start(t.Context())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	for _, v := range r.fd.cmdNames() {
		if v != "inspect" && v != "image" {
			t.Errorf("a %s call; want only inspect and image inspect: %v", v, r.fd.cmdNames())
		}
	}
	unchanged()
	if r.record() != before {
		t.Error("the record changed")
	}
}

// tc02 is TC-369-02's scenario: a supervisor with a different server_url
// calls ReconcileConfig on TC-369-01's state.
func tc02(t *testing.T) (*rcRig, *DockerSupervisor) {
	t.Helper()
	r := newRCRig(t)
	b := r.other()
	r.reset()
	if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
		t.Fatalf("ReconcileConfig: %v", err)
	}
	return r, b
}

// TC-369-02: a changed render via ReconcileConfig is applied by exactly one
// in-place restart; the files hold the new render and the record its digest;
// a second call restarts nothing.
func TestReconcileConfig_TC369_02_ChangedRestartsInPlace(t *testing.T) {
	r, b := tc02(t)
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1; calls %v", n, r.fd.cmdNames())
	}
	for _, v := range []string{"stop", "rm", "run"} {
		if r.count(v) != 0 {
			t.Errorf("a %s call: %v", v, r.fd.cmdNames())
		}
	}
	wantConfig, err := b.renderConfig()
	if err != nil {
		t.Fatal(err)
	}
	wantRelay, err := renderRelayFile("other.example", 18080, relaySTUNPort)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, r.configPath()); got != string(wantConfig) {
		t.Errorf("config.yaml is not the new render:\n%s", got)
	}
	if got := readFile(t, r.relayPath()); got != string(wantRelay) {
		t.Errorf("derp.yaml is not the new render:\n%s", got)
	}
	r.recordIsDigest()
	r.reset()
	if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if r.count("restart") != 0 {
		t.Errorf("a second ReconcileConfig restarted: %v", r.fd.cmdNames())
	}
}

// TC-369-03: Start's new row, running with a matching label and a changed
// render: one restart, no stop, rm or run, no data gate, the health probe
// consulted; the next Start restarts nothing.
func TestStart_TC369_03_ChangedRestartsInPlace(t *testing.T) {
	r := newRCRig(t)
	var probes atomic.Int32
	b := r.other()
	b.probe = func(context.Context) error { probes.Add(1); return nil }
	r.reset()
	if err := r.keep(b.Start(t.Context())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1; calls %v", n, r.fd.cmdNames())
	}
	for _, v := range []string{"stop", "rm", "run"} {
		if r.count(v) != 0 {
			t.Errorf("a %s call: %v", v, r.fd.cmdNames())
		}
	}
	if n := r.gate.calls(); n != 0 {
		t.Errorf("the data gate ran %d times for an in-place restart", n)
	}
	if probes.Load() == 0 {
		t.Error("the health probe was not consulted after the restart")
	}
	r.recordIsDigest()
	r.reset()
	if err := r.keep(b.Start(t.Context())); err != nil {
		t.Fatal(err)
	}
	if r.count("restart") != 0 {
		t.Errorf("the following Start restarted: %v", r.fd.cmdNames())
	}
}

// TC-369-04: a failed restart is never recorded as applied, and the next
// call, with the files already current, restarts once and records.
func TestReconcileConfig_TC369_04_FailedRestartIsRetried(t *testing.T) {
	r := newRCRig(t)
	before := r.record()
	injected := errors.New("daemon refused the restart")
	r.fd.errOnCmd["restart"] = injected
	b := r.other()
	err := r.keep(b.ReconcileConfig(t.Context()))
	if err == nil || !errors.Is(err, injected) || !strings.Contains(err.Error(), "docker restart rasputin-headscale") {
		t.Fatalf("ReconcileConfig = %v, want docker restart rasputin-headscale wrapping the cause", err)
	}
	if r.record() != before {
		t.Error("a failed restart changed the record")
	}
	if want, _ := b.renderConfig(); readFile(t, r.configPath()) != string(want) {
		t.Error("the new config is not on disk")
	}
	delete(r.fd.errOnCmd, "restart")
	r.reset()
	if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts on the retry, want 1", n)
	}
	r.recordIsDigest()
}

// TC-369-05: a stopped or missing container is not restarted and the record
// is unchanged; the next Start gates, re-creates and records, and a
// following ReconcileConfig restarts nothing.
func TestReconcileConfig_TC369_05_StoppedOrMissing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exists bool
		want   []string
	}{
		{"stopped", true, []string{"image", "inspect", "gate", "rm", "run"}},
		{"missing", false, []string{"image", "inspect", "gate", "run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRCRig(t)
			r.fd.containerExists, r.fd.containerState = tc.exists, "exited"
			before := r.record()
			b := r.other()
			r.gate.onCall = func() {
				r.fd.mu.Lock()
				r.fd.calls = append(r.fd.calls, dockerCall{Name: "gate", Args: []string{"gate"}})
				r.fd.mu.Unlock()
			}
			r.reset()
			if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
				t.Fatalf("ReconcileConfig: %v", err)
			}
			if r.count("restart") != 0 {
				t.Errorf("restarted a %s container", tc.name)
			}
			if want, _ := b.renderConfig(); readFile(t, r.configPath()) != string(want) {
				t.Error("the files were not written")
			}
			if r.record() != before {
				t.Error("the record changed with no restart")
			}
			r.reset()
			if err := r.keep(b.Start(t.Context())); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if got := verbs(r.fd); !slices.Equal(got, tc.want) {
				t.Errorf("Start calls %v, want %v", got, tc.want)
			}
			r.recordIsDigest()
			r.reset()
			if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
				t.Fatal(err)
			}
			if r.count("restart") != 0 {
				t.Errorf("ReconcileConfig after the Start restarted: %v", r.fd.cmdNames())
			}
		})
	}
}

// TC-369-06: a missing record counts as not applied (F-369-01): Start
// restarts once and writes it; a second Start restarts nothing.
func TestStart_TC369_06_MissingRecordRestartsOnce(t *testing.T) {
	r := newRCRig(t)
	if err := os.Remove(r.recordPath()); err != nil {
		t.Fatal(err)
	}
	r.reset()
	if err := r.keep(r.s.Start(t.Context())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1", n)
	}
	r.recordIsDigest()
	r.reset()
	if err := r.keep(r.s.Start(t.Context())); err != nil {
		t.Fatal(err)
	}
	if r.count("restart") != 0 {
		t.Errorf("the second Start restarted: %v", r.fd.cmdNames())
	}
}

// TC-369-07: after the fallback path an older release's config is on disk
// while the record names this render (F-369-02): Start rewrites it and
// restarts once, although the record equals the rewritten inputs' digest.
func TestStart_TC369_07_FallbackRewriteRestarts(t *testing.T) {
	r := newRCRig(t)
	before := r.record()
	if err := os.WriteFile(r.configPath(), meshstable.Config(r.s.cfg.ServerURL, false), 0o644); err != nil {
		t.Fatal(err)
	}
	r.reset()
	if err := r.keep(r.s.Start(t.Context())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1", n)
	}
	if want, _ := r.s.renderConfig(); readFile(t, r.configPath()) != string(want) {
		t.Error("config.yaml was not rewritten to the render")
	}
	if after := r.record(); after != before || after != r.digest()+"\n" {
		t.Errorf("record before %q after %q, want both the rewritten inputs' digest", before, after)
	}
}

// TC-369-08: an empty, truncated or non-hex record restarts once and is
// replaced by the digest; a record that cannot be read is an error naming
// it, with no restart.
func TestReconcileConfig_TC369_08_MalformedAndUnreadableRecords(t *testing.T) {
	r := newRCRig(t)
	d := r.digest()
	for name, body := range map[string]string{"empty": "", "truncated": d[:20], "non-hex": "not a digest at all\n"} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(r.recordPath(), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			r.reset()
			if err := r.keep(r.s.ReconcileConfig(t.Context())); err != nil {
				t.Fatalf("ReconcileConfig: %v", err)
			}
			if n := r.count("restart"); n != 1 {
				t.Errorf("%d restarts, want 1", n)
			}
			r.recordIsDigest()
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		if err := os.Remove(r.recordPath()); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(r.recordPath(), 0o700); err != nil {
			t.Fatal(err)
		}
		r.reset()
		err := r.keep(r.s.ReconcileConfig(t.Context()))
		if err == nil || !strings.Contains(err.Error(), r.recordPath()) {
			t.Fatalf("ReconcileConfig = %v, want an error naming %s", err, r.recordPath())
		}
		if r.count("restart") != 0 {
			t.Error("restarted on an unreadable record")
		}
	})
}

// TC-369-09: the record write fails after a successful restart while the
// record still reads as absent: the error names the record, and the next
// call restarts once more and records. The state directory is made
// read-only, which root ignores, so the case needs a non-root uid; CI's
// backend job runs the package unprivileged.
func TestReconcileConfig_TC369_09_RecordWriteFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root's write; the backend job runs this unprivileged")
	}
	r := newRCRig(t)
	if err := os.Remove(r.recordPath()); err != nil {
		t.Fatal(err)
	}
	b := r.other()
	state := r.s.cfg.StateDir
	if err := os.Chmod(state, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(state, 0o755) })
	r.reset()
	err := r.keep(b.ReconcileConfig(t.Context()))
	if err == nil || !strings.Contains(err.Error(), r.recordPath()) {
		t.Fatalf("ReconcileConfig = %v, want an error naming %s", err, r.recordPath())
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1", n)
	}
	if err := os.Chmod(state, 0o755); err != nil {
		t.Fatal(err)
	}
	r.reset()
	if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts once writable, want 1", n)
	}
	r.recordIsDigest()
}

// TC-369-10: a health failure after the restart is returned and the record
// stands, because the process did read the inputs; once healthy, the next
// call restarts nothing.
func TestReconcileConfig_TC369_10_HealthFailureKeepsRecord(t *testing.T) {
	r := newRCRig(t)
	b := r.other(func(c *DockerSupervisorConfig) { c.HealthTimeout = 200 * time.Millisecond })
	b.probe = alwaysUnhealthy()
	r.reset()
	err := r.keep(b.ReconcileConfig(t.Context()))
	if err == nil || !strings.Contains(err.Error(), "not healthy after 200ms") {
		t.Fatalf("ReconcileConfig = %v, want the health time-out", err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1", n)
	}
	r.recordIsDigest()
	b.probe = alwaysHealthy()
	r.reset()
	if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if r.count("restart") != 0 {
		t.Errorf("restarted again once healthy: %v", r.fd.cmdNames())
	}
}

// TC-369-11: a config.yaml that cannot be replaced is an error naming it, for
// ReconcileConfig and for Start, with no lifecycle call and the record
// unchanged.
func TestReconcileConfig_TC369_11_WriteFailureTouchesNoContainer(t *testing.T) {
	r := newRCRig(t)
	before := r.record()
	if err := os.Remove(r.configPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(r.configPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	r.reset()
	for name, call := range map[string]func(context.Context) error{"ReconcileConfig": r.s.ReconcileConfig, "Start": r.s.Start} {
		err := r.keep(call(t.Context()))
		if err == nil || !strings.Contains(err.Error(), r.configPath()) {
			t.Errorf("%s = %v, want an error naming %s", name, err, r.configPath())
		}
	}
	r.noLifecycle()
	if r.record() != before {
		t.Error("the record changed")
	}
}

// TC-369-12: with the docker daemon down, a changed render returns the
// inspect error, restarts nothing and leaves the record.
func TestReconcileConfig_TC369_12_DaemonDown(t *testing.T) {
	r := newRCRig(t)
	before := r.record()
	r.fd.errOnCmd["inspect"] = errors.New("Cannot connect to the Docker daemon")
	b := r.other()
	r.reset()
	err := r.keep(b.ReconcileConfig(t.Context()))
	if err == nil || !strings.Contains(err.Error(), "docker inspect rasputin-headscale") {
		t.Fatalf("ReconcileConfig = %v, want the docker inspect error", err)
	}
	if r.count("restart") != 0 {
		t.Error("restarted with the daemon down")
	}
	if r.record() != before {
		t.Error("the record changed")
	}
}

// TC-369-13: a new app-record projection, which Headscale watches, never
// restarts it.
func TestReconcileConfig_TC369_13_AppRecordsNeverRestart(t *testing.T) {
	r := newRCRig(t)
	before := r.record()
	if err := r.s.ReconcileAppRecords(map[string]string{"jellyfin.rasputin.internal": "100.64.0.7"}); err != nil {
		t.Fatal(err)
	}
	r.reset()
	if err := r.keep(r.s.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if r.count("restart") != 0 {
		t.Errorf("a new projection restarted Headscale: %v", r.fd.cmdNames())
	}
	if r.record() != before {
		t.Error("the record changed")
	}
	if !strings.Contains(readFile(t, r.s.extraRecordsHostPath()), "100.64.0.7") {
		t.Error("extra_records.json does not hold the new projection")
	}
}

// TC-369-14: derp.yaml is a start-read input: different bytes on disk with
// config.yaml unchanged are rewritten at 0600 and restart once.
func TestReconcileConfig_TC369_14_RelayFileIsAnInput(t *testing.T) {
	r := newRCRig(t)
	want := readFile(t, r.relayPath())
	if err := os.WriteFile(r.relayPath(), []byte("regions: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.relayPath(), 0o644); err != nil {
		t.Fatal(err)
	}
	r.reset()
	if err := r.keep(r.s.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, r.relayPath()); got != want {
		t.Errorf("derp.yaml was not rewritten to the render:\n%s", got)
	}
	if fi, err := os.Stat(r.relayPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("derp.yaml mode %v (%v), want 0600", fi.Mode().Perm(), err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1", n)
	}
}

// TC-369-16: the restart writes exactly one Info record through the injected
// logger, with its event fields; the rig's cleanup checks that no record or
// error in TC-369-02 to TC-369-12 carries a digest.
func TestReconcileConfig_TC369_16_RestartRecord(t *testing.T) {
	r, _ := tc02(t)
	r.logs.mu.Lock()
	defer r.logs.mu.Unlock()
	var got []map[string]string
	for _, rec := range r.logs.recs {
		if rec["event"] == "mesh.config_restart" {
			got = append(got, rec)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d mesh.config_restart records, want 1: %v", len(got), r.logs.recs)
	}
	want := map[string]string{
		"msg":       "restarting the private network's coordinator to read its changed configuration",
		"level":     "INFO",
		"component": "mesh",
		"event":     "mesh.config_restart",
		"container": "rasputin-headscale",
		"reason":    "configuration changed",
	}
	for k, v := range want {
		if got[0][k] != v {
			t.Errorf("record %s = %q, want %q", k, got[0][k], v)
		}
	}
	if len(got[0]) != len(want) {
		t.Errorf("record has fields beyond the named ones: %v", got[0])
	}
}

// TC-369-17: the record lives at <StateDir>/config.applied, outside the
// mounted config directory, at 0600, holding 64 lowercase hex characters and
// a newline.
func TestReconcileConfig_TC369_17_RecordLocationModeFormat(t *testing.T) {
	r, _ := tc02(t)
	p := filepath.Join(r.s.cfg.StateDir, "config.applied")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	if rel, _ := filepath.Rel(filepath.Join(r.s.cfg.StateDir, "config"), p); !strings.HasPrefix(rel, "..") {
		t.Errorf("the record %s is under the mounted config directory", p)
	}
	if b := r.record(); !regexp.MustCompile(`^[0-9a-f]{64}\n?$`).MatchString(b) {
		t.Errorf("record %q is not one lowercase sha256", b)
	}
}

// stopRunWindows fails when a restart falls between a stop and the run
// that follows it in calls.
func stopRunWindows(t *testing.T, calls []string) {
	t.Helper()
	inWindow := false
	for _, v := range calls {
		switch v {
		case "stop":
			inWindow = true
		case "run":
			inWindow = false
		case "restart":
			if inWindow {
				t.Errorf("a restart between a stop and its run: %v", calls)
				return
			}
		}
	}
}

// TC-369-18: Start and ReconcileConfig, run together many times under
// -race, both succeed and no restart falls between a stop and its run.
func TestReconcileConfig_TC369_18_SerialisedWithStart(t *testing.T) {
	r := newRCRig(t)
	for i := 0; i < 40; i++ {
		r.fd.mu.Lock()
		r.fd.calls, r.fd.containerExists, r.fd.containerState, r.fd.label = nil, true, "running", "0ld"
		r.fd.mu.Unlock()
		if err := os.Remove(r.recordPath()); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for j, call := range []func(context.Context) error{r.s.Start, r.s.ReconcileConfig} {
			wg.Add(1)
			go func() { defer wg.Done(); errs[j] = call(t.Context()) }()
		}
		wg.Wait()
		for _, err := range errs {
			if r.keep(err) != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
		}
		stopRunWindows(t, r.fd.cmdNames())
	}
}

// TC-369-19: Stop and ReconcileConfig, run together many times: once the
// stop is in the log no restart follows it, and the container ends stopped
// (F-369-03, the pre-update cold copy).
func TestReconcileConfig_TC369_19_NoRestartAfterStop(t *testing.T) {
	r := newRCRig(t)
	// First the interleaving the lock exists for: ReconcileConfig has seen
	// the container running and is about to restart it when Stop arrives.
	// Stop must wait for the restart, never slip in before it.
	if err := os.Remove(r.recordPath()); err != nil {
		t.Fatal(err)
	}
	paused := make(chan struct{})
	var once sync.Once
	r.fd.beforeCmd = func(args []string) {
		if args[0] == "restart" {
			once.Do(func() { close(paused); time.Sleep(50 * time.Millisecond) })
		}
	}
	r.reset()
	done := make(chan error, 1)
	go func() { done <- r.s.ReconcileConfig(t.Context()) }()
	<-paused
	if err := r.keep(r.s.Stop(t.Context())); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := r.keep(<-done); err != nil {
		t.Fatalf("ReconcileConfig: %v", err)
	}
	if calls := r.fd.cmdNames(); !slices.Equal(calls, []string{"inspect", "restart", "inspect", "stop"}) || r.fd.containerState != "exited" {
		t.Errorf("calls %v, container %s; want the restart before the stop and the container stopped", calls, r.fd.containerState)
	}
	r.fd.beforeCmd = nil
	for i := 0; i < 40; i++ {
		r.fd.mu.Lock()
		r.fd.calls, r.fd.containerExists, r.fd.containerState = nil, true, "running"
		r.fd.mu.Unlock()
		if err := os.Remove(r.recordPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for j, call := range []func(context.Context) error{r.s.Stop, r.s.ReconcileConfig} {
			wg.Add(1)
			go func() { defer wg.Done(); errs[j] = call(t.Context()) }()
		}
		wg.Wait()
		for _, err := range errs {
			if r.keep(err) != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
		}
		calls := r.fd.cmdNames()
		if k := slices.Index(calls, "stop"); k < 0 {
			t.Fatalf("iteration %d: no stop: %v", i, calls)
		} else if slices.Contains(calls[k:], "restart") {
			t.Errorf("iteration %d: a restart after the stop: %v", i, calls)
		}
		if r.fd.containerState != "exited" {
			t.Errorf("iteration %d: the container ends %s, want exited", i, r.fd.containerState)
		}
	}
}

// TC-369-20: the upgrade from v2026.12.0, an unlabelled running container
// and no record: stop, gate, rm and run once each, no restart, and the record
// written; a second Start restarts and re-creates nothing.
func TestStart_TC369_20_UnlabelledStableContainer(t *testing.T) {
	r := newRCRig(t)
	r.fd.label = ""
	if err := os.Remove(r.recordPath()); err != nil {
		t.Fatal(err)
	}
	r.gate.onCall = func() {
		r.fd.mu.Lock()
		r.fd.calls = append(r.fd.calls, dockerCall{Name: "gate", Args: []string{"gate"}})
		r.fd.mu.Unlock()
	}
	r.reset()
	if err := r.keep(r.s.Start(t.Context())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got, want := verbs(r.fd), []string{"image", "inspect", "label", "stop", "gate", "rm", "run"}; !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	r.recordIsDigest()
	r.reset()
	if err := r.keep(r.s.Start(t.Context())); err != nil {
		t.Fatal(err)
	}
	r.noLifecycle()
}

// TC-369-23: the digest recorded is the one taken before the restart
// (F-369-04): a write landing during the restart is not recorded as read,
// so the next call rewrites the file and restarts once more.
func TestReconcileConfig_TC369_23_DigestTakenBeforeRestart(t *testing.T) {
	r := newRCRig(t)
	b := r.other()
	var before string
	r.fd.onRestart = func() {
		before = r.digest()
		if err := os.WriteFile(r.relayPath(), []byte("regions: {}\n"), 0o600); err != nil {
			t.Error(err)
		}
	}
	r.reset()
	if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts, want 1", n)
	}
	if got := r.record(); got != before+"\n" {
		t.Errorf("record %q, want the digest before the restart %q", got, before)
	}
	r.fd.onRestart = nil
	r.reset()
	if err := r.keep(b.ReconcileConfig(t.Context())); err != nil {
		t.Fatal(err)
	}
	if want, _ := renderRelayFile("other.example", 18080, relaySTUNPort); readFile(t, r.relayPath()) != string(want) {
		t.Error("derp.yaml was not rewritten to the render")
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("%d restarts on the next call, want 1", n)
	}
}

// TC-369-22: the restart decision rests on capability row T360, which
// go test ./api/internal/gatereg/ holds to the pinned version; here, that the
// row says what the decision needs: Headscale at the pin, derp.paths read
// only at start while auto-update is off, and verified by TC-369-21.
func TestCapabilityRow_TC369_22_T360(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "third-party-capabilities.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, "\t")
		if f[0] != "T360" {
			continue
		}
		if len(f) != 7 {
			t.Fatalf("T360 has %d columns, want 7", len(f))
		}
		if f[1] != "Headscale" || f[2] != ImageVersion(defaultImage) || f[5] != "json-image:api/internal/mesh/mesh-images.json#headscale" {
			t.Errorf("T360 vendor %q version %q pin %q, want Headscale at the pin %s", f[1], f[2], f[5], ImageVersion(defaultImage))
		}
		for _, want := range []string{"config.yaml", "client_secret_path", "derp.paths only at start while derp.auto_update_enabled: false", "extra_records_path"} {
			if !strings.Contains(f[3], want) {
				t.Errorf("T360's capability does not say %q", want)
			}
		}
		for _, want := range []string{"v0.29.7", "TestMeshUpgrade_ConfigChangeRestartsInPlace", "TC-369-21"} {
			if !strings.Contains(f[4], want) {
				t.Errorf("T360's verified does not cite %q", want)
			}
		}
		return
	}
	t.Fatal("no row T360 in .github/third-party-capabilities.tsv")
}
