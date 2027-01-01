package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnernet"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnerworker"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats.go"
)

// fakeUnits records what the adapter asks of runnernet.
type fakeUnits struct {
	calls  []string
	labels map[string]string
	spec   runnernet.Spec
	att    runnernet.Attachment
	err    error
}

func (f *fakeUnits) Prepare(_ context.Context, id runnernet.UnitID, spec *runnernet.Spec, labels map[string]string) (runnernet.Attachment, error) {
	f.calls = append(f.calls, "Prepare "+string(id))
	f.spec, f.labels = *spec, labels
	return f.att, f.err
}

func (f *fakeUnits) Attachment(id runnernet.UnitID) (runnernet.Attachment, error) {
	f.calls = append(f.calls, "Attachment "+string(id))
	return f.att, f.err
}

func (f *fakeUnits) Verify(_ context.Context, id runnernet.UnitID) error {
	f.calls = append(f.calls, "Verify "+string(id))
	return f.err
}

func (f *fakeUnits) Teardown(_ context.Context, id runnernet.UnitID) error {
	f.calls = append(f.calls, "Teardown "+string(id))
	return f.err
}

func testRef(gen uint64) runnerworker.WorkerRef {
	return runnerworker.WorkerRef{
		Scope: proto.RunnerWorkerScope{PoolID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", Generation: gen, AttemptID: "01BX5ZZKBKACTAV9WEVGEMMVRZ"},
		Reach: proto.RunnerWorkerReach{Home: true, Console: true, HomeEntries: []string{"192.168.1.5:443"}, EgressEntries: []string{"*.example.com"}, EgressMode: "registries"},
	}
}

// TC-1219-20: the adapter names the unit base36(generation), refuses an ID
// longer than 10 characters, and passes exactly the scope labels and the
// reach.
func TestWorkerNetworkAdapter(t *testing.T) {
	ctx := context.Background()
	f := &fakeUnits{att: runnernet.Attachment{Networks: []string{"rrpiz", "rrpsz"}, Env: map[string]string{"HTTP_PROXY": "http://rrp-proxy:3128"}}}
	w := &workerNetwork{net: f, nodeID: "c-1"}
	ref := testRef(35)
	a, err := w.Prepare(ctx, ref)
	if err != nil || !slices.Equal(a.Networks, f.att.Networks) || a.Env["HTTP_PROXY"] != "http://rrp-proxy:3128" {
		t.Fatalf("Prepare = %+v, %v", a, err)
	}
	wantLabels := proto.RunnerWorkerScopeLabels("c-1", ref.Scope)
	if len(f.labels) != len(wantLabels) {
		t.Errorf("labels %v, want %v", f.labels, wantLabels)
	}
	for k, v := range wantLabels {
		if f.labels[k] != v {
			t.Errorf("label %s = %q, want %q", k, f.labels[k], v)
		}
	}
	if _, worker := f.labels[proto.RunnerWorkerLabel]; worker {
		t.Error("the proxy would carry the worker label")
	}
	want := runnernet.Spec{Home: true, Console: true, HomeEntries: []string{"192.168.1.5:443"}, EgressEntries: []string{"*.example.com"}, EgressMode: "registries"}
	if f.spec.Home != want.Home || f.spec.Mesh || f.spec.Console != want.Console || !slices.Equal(f.spec.HomeEntries, want.HomeEntries) ||
		!slices.Equal(f.spec.EgressEntries, want.EgressEntries) || f.spec.EgressMode != want.EgressMode || f.spec.MeshEntries != nil {
		t.Errorf("spec %+v, want %+v", f.spec, want)
	}
	if _, err := w.Lookup(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := w.Verify(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := w.Release(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if wantCalls := []string{"Prepare z", "Attachment z", "Verify z", "Teardown z"}; !slices.Equal(f.calls, wantCalls) {
		t.Errorf("calls %v, want %v", f.calls, wantCalls)
	}
	f.err = errors.New("unknown unit")
	if _, err := w.Lookup(ctx, ref); err == nil {
		t.Error("a Lookup error was swallowed")
	}
	if _, err := w.Prepare(ctx, ref); err == nil {
		t.Error("a Prepare error was swallowed")
	}

	// 36^10 needs 11 base-36 characters; 36^10 - 1 is the largest that fits.
	big := uint64(1)
	for range 10 {
		big *= 36
	}
	if id, err := unitID(big - 1); err != nil || id != "zzzzzzzzzz" {
		t.Fatalf("unitID(36^10-1) = %q, %v", id, err)
	}
	f.calls = nil
	tooLong := testRef(big)
	if _, err := w.Prepare(ctx, tooLong); err == nil {
		t.Error("Prepare took an 11-character unit")
	}
	if _, err := w.Lookup(ctx, tooLong); err == nil {
		t.Error("Lookup took an 11-character unit")
	}
	if err := w.Verify(ctx, tooLong); err == nil {
		t.Error("Verify took an 11-character unit")
	}
	if err := w.Release(ctx, tooLong); err == nil {
		t.Error("Release took an 11-character unit")
	}
	if len(f.calls) != 0 {
		t.Errorf("runnernet was asked about an 11-character unit: %v", f.calls)
	}
}

type fakeKiller struct {
	mu      sync.Mutex
	cs      []docker.WorkerContainer
	listErr error
	killErr map[string]error
	killed  []string
}

func (f *fakeKiller) Containers(context.Context) ([]docker.WorkerContainer, error) {
	return f.cs, f.listErr
}

func (f *fakeKiller) Kill(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killed = append(f.killed, id)
	return f.killErr[id]
}

func workerOf(id string, gen uint64) docker.WorkerContainer {
	l := proto.RunnerWorkerScopeLabels("c-1", proto.RunnerWorkerScope{PoolID: "p", Generation: gen, AttemptID: "a"})
	l[proto.RunnerWorkerLabel] = proto.RunnerWorkerLabelValue
	return docker.WorkerContainer{ID: id, Labels: l}
}

// TC-1219-21: OnBroken kills only that generation's worker, never its proxy,
// and every outcome is an ERROR runnerworker.halted.
func TestHaltWorkers(t *testing.T) {
	const g1, g2 = 40, 41
	proxy := docker.WorkerContainer{ID: "proxy1", Labels: proto.RunnerWorkerScopeLabels("c-1", proto.RunnerWorkerScope{PoolID: "p", Generation: g1, AttemptID: "a"})}
	k := &fakeKiller{cs: []docker.WorkerContainer{workerOf("w1", g1), workerOf("w2", g2), proxy}, killErr: map[string]error{}}
	log, rec := logkittest.New()
	halt := haltWorkers(k, "c-1", log)
	halt(runnernet.UnitID(strconv.FormatUint(g1, 36)), errors.New("rule gone"))
	if !slices.Equal(k.killed, []string{"w1"}) {
		t.Fatalf("killed %v, want only w1", k.killed)
	}
	recs := rec.Matching(slog.LevelError, "halted")
	if len(recs) != 1 || !strings.Contains(rec.Text(), "generation=40") || !strings.Contains(rec.Text(), "unit=14") ||
		!strings.Contains(rec.Text(), "runnerworker.halted") {
		t.Fatalf("records: %s", rec.Text())
	}

	k = &fakeKiller{cs: []docker.WorkerContainer{workerOf("w1", g1)}, killErr: map[string]error{"w1": errors.New("daemon gone")}}
	log, rec = logkittest.New()
	haltWorkers(k, "c-1", log)(runnernet.UnitID(strconv.FormatUint(g1, 36)), errors.New("rule gone"))
	if len(rec.Matching(slog.LevelError, "could not be killed")) != 1 {
		t.Errorf("a failed kill: %s", rec.Text())
	}

	k = &fakeKiller{listErr: errors.New("daemon gone")}
	log, rec = logkittest.New()
	haltWorkers(k, "c-1", log)(runnernet.UnitID("14"), errors.New("rule gone"))
	if len(rec.Matching(slog.LevelError, "could not be listed")) != 1 || len(k.killed) != 0 {
		t.Errorf("a failed list: %s", rec.Text())
	}
	log, rec = logkittest.New()
	haltWorkers(k, "c-1", log)(runnernet.UnitID("!"), errors.New("rule gone"))
	if len(rec.AtLevel(slog.LevelError)) != 1 {
		t.Errorf("a unit with no generation: %s", rec.Text())
	}
}

// fakeCmd answers every command and runs none.
func fakeCmd(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }

func fakeLogs(context.Context, string) (io.ReadCloser, error) { return nil, errors.New("unused") }

func testNetDeps(t *testing.T, image string) runnerNetDeps {
	return runnerNetDeps{proxyImage: image, run: fakeCmd, logs: fakeLogs, lanPrefix: func() string { return "" },
		runDir: filepath.Join(t.TempDir(), "run"), rt: &fakeKiller{}, readFile: os.ReadFile, signals: runnerNetSignals}
}

// cmdLog records every command runnernet would run, and runs none.
type cmdLog struct {
	mu   sync.Mutex
	cmds []string
}

func (c *cmdLog) run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cmds = append(c.cmds, name+" "+strings.Join(args, " "))
	return nil, nil
}

func (c *cmdLog) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.cmds)
}

// countingPuller records every image pull.
type countingPuller struct {
	mu    sync.Mutex
	pulls int
}

func (p *countingPuller) Pull(context.Context, string, string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pulls++
	return "", nil
}

// Epic ruling (merge gate, 2026-12-31): on a customer compute node with no
// pool in use, the worker network policy changes nothing. The policy is
// wired and advertised, and it follows the roster, but with no admission it
// runs no command (no iptables, ip6tables or docker: no rule, no network,
// no proxy, no image pull), writes nothing under /run, and its puller is
// never called, through a roster change and its recheck.
func TestPoolOffChangesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	state := t.TempDir()
	roster := []byte("rasputin-cluster-nodes 1\nc-1 compute 10.231.0.21\ncp-1 controlplane 10.231.0.10\n")
	if err := os.WriteFile(rosterPath(state), roster, 0o600); err != nil {
		t.Fatal(err)
	}
	cmds := &cmdLog{}
	fire := make(chan struct{})
	reads := make(chan struct{}, 8)
	d := testNetDeps(t, defaultProxyImage)
	d.run = cmds.run
	if err := os.MkdirAll(d.runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	d.readFile = func(p string) ([]byte, error) {
		b, err := os.ReadFile(p)
		reads <- struct{}{}
		return b, err
	}
	d.signals = func(string, *slog.Logger) []runnernet.Signal {
		return []runnernet.Signal{func(context.Context) (<-chan struct{}, error) { return fire, nil }}
	}
	log, rec := logkittest.New()
	policy := buildRunnerWorkerPolicy(ctx, proto.RoleCompute, "docker", state, "c-1", d, log)
	if _, ok := policy.(*workerNetwork); !ok {
		t.Fatalf("the policy is %T: %s", policy, rec.Text())
	}
	puller := &countingPuller{}
	var subs []func(*nats.Conn) error
	if !wireRunnerWorker(context.Background(), proto.RoleCompute, "docker", policy, puller, t.TempDir(), "c-1", func(fn func(*nats.Conn) error) { subs = append(subs, fn) }, log) {
		t.Fatal("the runner worker was not wired")
	}
	drain := func() {
		for {
			select {
			case <-reads:
			default:
				return
			}
		}
	}
	drain()
	// Two rechecks: the second read proves the first recheck finished, since
	// Run runs them one at a time.
	for i := 0; i < 2; i++ {
		fire <- struct{}{}
		<-reads
	}
	if got := cmds.all(); len(got) != 0 {
		t.Errorf("a node with no pool in use ran %q", got)
	}
	if left, _ := os.ReadDir(d.runDir); len(left) != 0 {
		t.Errorf("%s holds %d entries", d.runDir, len(left))
	}
	if puller.pulls != 0 {
		t.Errorf("%d image pulls", puller.pulls)
	}
	if len(rec.AtLevel(slog.LevelWarn)) != 0 || len(rec.AtLevel(slog.LevelError)) != 0 {
		t.Errorf("warnings or errors with no pool in use: %s", rec.Text())
	}
}

// TC-1219-22: a compute node on the docker backend wires runnernet and
// advertises; a failed New, another role or the mock backend stays off.
func TestRunnerWorkerPolicyWiring(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	state := t.TempDir()
	if err := os.WriteFile(rosterPath(state), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	var subs []func(*nats.Conn) error
	subscribe := func(fn func(*nats.Conn) error) { subs = append(subs, fn) }

	bad := buildRunnerWorkerPolicy(ctx, proto.RoleCompute, "docker", state, "c-1", testNetDeps(t, "ubuntu/squid:latest"), log)
	if _, off := bad.(runnerworker.Unavailable); !off {
		t.Fatalf("an invalid proxy pin wired %T", bad)
	}
	if len(rec.Matching(slog.LevelError, "runner worker off")) != 1 || !strings.Contains(rec.Text(), "runnerworker.off") {
		t.Errorf("no runnerworker.off: %s", rec.Text())
	}
	if wireRunnerWorker(context.Background(), proto.RoleCompute, "docker", bad, nopPuller{}, t.TempDir(), "c-1", subscribe, log) || len(subs) != 0 {
		t.Fatalf("a failed New subscribed %d handlers", len(subs))
	}
	for _, c := range []struct {
		role    proto.NodeRole
		backend string
	}{{proto.RoleControlPlane, "docker"}, {proto.RoleFirewall, "docker"}, {proto.RoleCompute, "mock"}} {
		if p := buildRunnerWorkerPolicy(ctx, c.role, c.backend, state, "c-1", testNetDeps(t, defaultProxyImage), log); !isUnavailable(p) {
			t.Errorf("%s on %s wired %T", c.role, c.backend, p)
		}
	}
	good := buildRunnerWorkerPolicy(ctx, proto.RoleCompute, "docker", state, "c-1", testNetDeps(t, defaultProxyImage), log)
	if _, ok := good.(*workerNetwork); !ok {
		t.Fatalf("a good New wired %T: %s", good, rec.Text())
	}
	if !wireRunnerWorker(context.Background(), proto.RoleCompute, "docker", good, nopPuller{}, t.TempDir(), "c-1", subscribe, log) || len(subs) != 1 {
		t.Fatalf("runnernet subscribed %d handlers", len(subs))
	}
	if p := runnerWorkerPolicy(ctx, proto.RoleControlPlane, "docker", state, "c-1", log); !isUnavailable(p) {
		t.Errorf("the production wiring on a control plane: %T", p)
	}
}

func isUnavailable(p runnerworker.NetworkPolicy) bool {
	_, off := p.(runnerworker.Unavailable)
	return off
}

// TC-1219-22: the proxy pin is the spike's and passes the validator; the
// register's row I15 names it (TestImageSourceRegisterCoversEverySource in
// api/internal/catalog checks the row against the code).
func TestDefaultProxyImage(t *testing.T) {
	const spike = "ubuntu/squid:7.2-26.04_stable@sha256:804e006966ccaf619cc08a95f1a87a4baad89bf653c0b4737311d3d33e25b6e3"
	if defaultProxyImage != spike {
		t.Fatalf("defaultProxyImage %s, want the spike's %s", defaultProxyImage, spike)
	}
	if err := tileschema.ValidateImagePin(defaultProxyImage); err != nil {
		t.Fatal(err)
	}
	if rosterPath("/s") != "/s/"+filepath.Base(proto.RosterFilePath) {
		t.Error(rosterPath("/s"))
	}
}
