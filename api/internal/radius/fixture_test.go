package radius

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// testCtxTimeout bounds every store-reaching call a test makes. The store
// holds one connection (dbutil.Open), so a transaction a defect leaks would
// otherwise block the next call forever; with a deadline the test fails in
// seconds instead of hanging the suite.
const testCtxTimeout = 10 * time.Second

// testCtx is the context a test hands the code under test: the test's own,
// cancelled at its end, and bounded by testCtxTimeout.
func testCtx(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testCtxTimeout)
	t.Cleanup(cancel)
	return ctx
}

// fakeDocker is a containerRuntime that records its calls.
type fakeDocker struct {
	mu       sync.Mutex
	calls    []string
	state    ContainerState
	inspErr  error
	rmErr    error
	runErr   error
	readyErr error
	netErr   error
	lastArgs []string
	// onRemove runs inside Remove, before it returns (the lock test).
	onRemove func()
}

func (f *fakeDocker) record(c string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

func (f *fakeDocker) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeDocker) Inspect(context.Context) (ContainerState, error) {
	f.record("inspect")
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, f.inspErr
}

func (f *fakeDocker) EnsureNetwork(context.Context) error { f.record("network"); return f.netErr }

func (f *fakeDocker) Remove(context.Context) error {
	f.record("rm")
	if f.onRemove != nil {
		f.onRemove()
	}
	if f.rmErr != nil {
		return f.rmErr
	}
	f.mu.Lock()
	f.state = ContainerState{}
	f.mu.Unlock()
	return nil
}

func (f *fakeDocker) Start(_ context.Context, args []string) error {
	f.record("run")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastArgs = append([]string(nil), args...)
	if f.runErr != nil {
		return f.runErr
	}
	label := ""
	for i, a := range args {
		if a == "--label" && i+1 < len(args) {
			label = strings.TrimPrefix(args[i+1], GenerationLabel+"=")
		}
	}
	f.state = ContainerState{Exists: true, Running: true, Label: label}
	return nil
}

func (f *fakeDocker) AwaitReady(context.Context) error { f.record("await"); return f.readyErr }

// recLog captures slog records as text.
type recLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *recLog) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func (r *recLog) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(r, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// fakeDevices is a DeviceSource with fixed answers.
type fakeDevices struct {
	gen     int64
	clients []Client
	radsec  bool
	err     error
}

func (f fakeDevices) Devices(context.Context) (int64, []Client, bool, error) {
	return f.gen, f.clients, f.radsec, f.err
}

// chownRec records Chown calls and can fail on the nth.
type chownRec struct {
	mu     sync.Mutex
	calls  []string
	failAt int // 1-based; 0 never fails
}

func (c *chownRec) chown(p string, uid, gid int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, p)
	if c.failAt > 0 && len(c.calls) == c.failAt {
		return errors.New("chown refused")
	}
	return nil
}

// rig is a converger over a real store, a real controlplane CA, an
// optional network-access CA and fakes for docker and the devices.
type rig struct {
	t        *testing.T
	store    *Store
	docker   *fakeDocker
	cp       *tlsca.CA
	trustDir string
	leafDir  string
	runDir   string
	lan      lanaddr.Snapshot
	devices  fakeDevices
	chown    *chownRec
	log      *recLog
	resolve  ResolveImageFunc
	// register is RegisterBridgeKey; registered records each SPKI it was
	// given.
	register   func(ctx context.Context, spki string) error
	registered []string
	// noListener builds the converger with no node listener.
	noListener bool
	// source, when set, is the DeviceSource instead of devices: the real
	// registry (geekdojo/geekdojo-brain#1045).
	source DeviceSource
	conv   *Converger
}

func lanSnap(ips ...string) lanaddr.Snapshot {
	var addrs []lanaddr.Addr
	for _, s := range ips {
		addrs = append(addrs, lanaddr.Addr{IP: net.ParseIP(s), Link: "eth0", Index: 2, Bits: 24, Dynamic: true})
	}
	return lanaddr.Select(addrs)
}

func newStoreForTest(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(testCtx(t), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newRig(t *testing.T) *rig {
	t.Helper()
	base := t.TempDir()
	r := &rig{
		t: t, store: newStoreForTest(t), docker: &fakeDocker{},
		trustDir: filepath.Join(base, "trust"), leafDir: filepath.Join(base, "tls", "radius"), runDir: filepath.Join(base, "run"),
		lan: lanSnap("192.168.1.10"), chown: &chownRec{}, log: &recLog{},
		devices: fakeDevices{gen: 1, clients: []Client{{Device: Device{ID: "switch-1", Uses: Uses{Gear: true}},
			Addr: netip.MustParsePrefix("192.168.1.20/32"), Secret: secret.New([]byte("device-shared-secret-1"))}}},
	}
	r.register = func(context.Context, string) error { return nil }
	// A generation's dirs are 0500, which TempDir's own cleanup cannot
	// empty; this cleanup runs first (cleanups run last-in first-out).
	t.Cleanup(func() { _ = removeTree(r.runDir) })
	r.cp = tlscatest.Controlplane(t, filepath.Join(base, "cp"))
	r.resolve = func(context.Context) (string, string, error) { return "freeradius@sha256:abc", "sha256:img1", nil }
	r.build()
	return r
}

// build (re)makes the converger over the rig's current fields.
func (r *rig) build() {
	bridgeHost, bridgeURL := "home1.local", "https://home1.local:8443"
	if r.noListener {
		bridgeHost, bridgeURL = "", ""
	}
	r.t.Helper()
	var src DeviceSource = devicesFunc(func() fakeDevices { return r.devices })
	if r.source != nil {
		src = r.source
	}
	conv, err := NewConverger(ConvergerDeps{
		Store: r.store, Docker: r.docker,
		ResolveImage: func(ctx context.Context) (string, string, error) { return r.resolve(ctx) },
		NetworkCA: func() (*tlsca.CA, error) {
			return tlsca.Load(tlsca.NetworkAccessConfig(), r.trustDir, tlscatest.Deps())
		},
		ControlplaneCA: r.cp, LeafDir: r.leafDir,
		LAN:     func() lanaddr.Snapshot { return r.lan },
		Devices: src,
		RunDir:  r.runDir, ClusterID: "home1", Owner: Owner{UID: 1812, GID: 1812},
		Chown: r.chown.chown, Rand: rand.Reader, Log: r.log.logger(),
		BridgeKeyDir: filepath.Join(filepath.Dir(r.leafDir), "radius-bridge"),
		RegisterBridgeKey: func(ctx context.Context, spki string) error {
			r.registered = append(r.registered, spki)
			return r.register(ctx, spki)
		},
		BridgeHost: bridgeHost, BridgeURL: bridgeURL,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.conv = conv
}

// devicesFunc reads the rig's devices at call time.
type devicesFunc func() fakeDevices

func (f devicesFunc) Devices(ctx context.Context) (int64, []Client, bool, error) {
	return f().Devices(ctx)
}

// enable mints the network-access CA and sets enabled, as radius.enable does.
func (r *rig) enable() {
	r.t.Helper()
	if _, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), r.trustDir, "home1", tlscatest.Deps()); err != nil {
		r.t.Fatal(err)
	}
	if err := r.store.SetEnabled(testCtx(r.t), true); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) state() State {
	r.t.Helper()
	st, err := r.store.Get(testCtx(r.t))
	if err != nil {
		r.t.Fatal(err)
	}
	return st
}

// generations lists runDir's entries.
func (r *rig) generations() []string {
	r.t.Helper()
	es, err := os.ReadDir(r.runDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}
