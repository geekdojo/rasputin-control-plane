package runnerworker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

const (
	tNode    = "n1"
	tArch    = "arm64"
	tPool    = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	tAttempt = "01BX5ZZKBKACTAV9WEVGEMMVRZ"
	tOther   = "01CX5ZZKBKACTAV9WEVGEMMVRZ"
	tDigest  = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tWorker  = "7777777777777777777777777777777777777777777777777777777777777777"
	tNet     = "n1-net"
	tRoot    = "/var/lib/rasputin/docker"
	gib      = 1 << 30
	// tNetMem is the worker network's memory, the proxy's 96 MiB.
	tNetMem = 96 << 20
	// tMemTotal is the fake node's total memory.
	tMemTotal = 8 * gib
	// tProxy is the agent's egress proxy image.
	tProxy = "ubuntu/squid:7.2-26.04_stable@sha256:804e006966ccaf619cc08a95f1a87a4baad89bf653c0b4737311d3d33e25b6e3"
)

// testBudget is the budget the fake node's totals give a worker.
func testBudget() Budget {
	b, r := budgetFor(docker.WorkerInfo{NCPU: 4, MemTotal: tMemTotal}, tNetMem)
	if r != nil {
		panic(r)
	}
	return b
}

// testAtt is the attachment the fake policy prepares: one network and the
// proxy variables.
func testAtt() NetworkAttachment {
	return NetworkAttachment{Networks: []string{tNet}, Env: map[string]string{
		"HTTP_PROXY": "http://rrp-proxy:3128", "HTTPS_PROXY": "http://rrp-proxy:3128",
		"http_proxy": "http://rrp-proxy:3128", "https_proxy": "http://rrp-proxy:3128",
	}}
}

func testCmd(gen uint64) proto.RunnerWorkerAdmitCmd {
	return proto.RunnerWorkerAdmitCmd{
		Version: 1, NodeID: tNode, CorrelationID: "corr-1",
		Scope: proto.RunnerWorkerScope{PoolID: tPool, Generation: gen, AttemptID: tAttempt},
		Image: proto.RunnerWorkerImage{Repository: proto.RunnerWorkerRepository, Arch: tArch, Digest: tDigest},
		Reach: proto.RunnerWorkerReach{EgressMode: "github"},
	}
}

func testPreload() proto.RunnerWorkerPreloadCmd {
	return proto.RunnerWorkerPreloadCmd{
		Version: 1, NodeID: tNode, CorrelationID: "corr-p",
		Image:            proto.RunnerWorkerImage{Repository: proto.RunnerWorkerRepository, Arch: tArch, Digest: tDigest},
		MinFreeDiskBytes: 2 * gib,
	}
}

// goodObserved is what Docker reports for a container created from spec.
func goodObserved(spec docker.WorkerSpec, id string) docker.ObservedWorker {
	pids := int64(spec.PidsLimit)
	tmpfs := map[string]string{}
	for _, t := range spec.Tmpfs {
		tmpfs[t.Path] = t.Options
	}
	labels := map[string]string{"org.opencontainers.image.version": "x"}
	for k, v := range spec.Labels {
		labels[k] = v
	}
	k, v, _ := strings.Cut(spec.Sysctl, "=")
	// Docker's Config.Env: the image's own, the hook included, then the
	// spec's. OomScoreAdj is what --oom-score-adj set.
	env := []string{"PATH=/usr/bin", "ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/lib/rasputin-runner-pool/job-started.sh",
		"RASPUTIN_JOBGATE_CONTAINER=1"}
	for _, ek := range slices.Sorted(maps.Keys(spec.Env)) {
		env = append(env, ek+"="+spec.Env[ek])
	}
	mode := ""
	if len(spec.Networks) > 0 {
		mode = spec.Networks[0]
	}
	return docker.ObservedWorker{
		ID: id, Name: spec.Name, State: docker.WorkerState{Status: "created"}, Image: spec.Image, User: spec.User, Labels: labels, OpenStdin: true,
		ReadonlyRootfs: true, CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges"},
		PidsLimit: &pids, NanoCPUs: int64(spec.NanoCPUs), Memory: int64(spec.MemoryBytes), MemorySwap: int64(spec.MemoryBytes),
		Tmpfs: tmpfs, Ulimits: []docker.WorkerUlimit{spec.Ulimit}, Sysctls: map[string]string{k: v},
		RestartPolicy: "no", OOMScoreAdj: docker.WorkerOOMScoreAdj, LogConfig: map[string]string{"max-size": spec.LogMaxSize}, NetworkMode: mode,
		Networks: slices.Sorted(slices.Values(spec.Networks)), Env: env,
		IpcMode: "private", CgroupnsMode: "private",
	}
}

// callLog is the ordered record of every collaborator call. It also flags
// two calls in flight at once, which the Service's lock must prevent.
type callLog struct {
	mu       sync.Mutex
	calls    []string
	inFlight int
	overlap  bool
}

func (l *callLog) enter(name string) func() {
	l.mu.Lock()
	l.calls = append(l.calls, name)
	l.inFlight++
	if l.inFlight > 1 {
		l.overlap = true
	}
	l.mu.Unlock()
	return func() { l.mu.Lock(); l.inFlight--; l.mu.Unlock() }
}

func (l *callLog) has(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.calls {
		if c == name || strings.HasPrefix(c, name+"(") {
			return true
		}
	}
	return false
}

func (l *callLog) count(name string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, c := range l.calls {
		if c == name || strings.HasPrefix(c, name+"(") {
			n++
		}
	}
	return n
}

func (l *callLog) index(name string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, c := range l.calls {
		if c == name || strings.HasPrefix(c, name+"(") {
			return i
		}
	}
	return -1
}

func (l *callLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.calls...)
}

type fakeRuntime struct {
	log *callLog
	mu  sync.Mutex

	info    docker.WorkerInfo
	infoErr error
	// lists are answered in turn; the last repeats.
	lists   [][]docker.WorkerContainer
	listErr error
	present bool
	imgArch string
	imgOS   string
	imgErr  error
	// images, when it names a reference, answers ImagePresent for it in
	// place of present, imgArch and imgOS.
	images   map[string]fakeImage
	createID string
	// createErr fails Create.
	createErr error
	// createGate, when set, blocks Create until it is closed.
	createGate chan struct{}
	created    []docker.WorkerSpec
	// inspect answers Inspect; nil means goodObserved of the last spec.
	inspect    func(id string) (docker.ObservedWorker, error)
	mutate     func(*docker.ObservedWorker)
	removeErr  error
	removed    []string
	listsTaken int
	// startErr fails StartWithStdin; started records each call's id and
	// the line it would write.
	startErr error
	started  []startCall
	killErr  error
	killed   []string
	// logs answers Logs, logsErr fails it.
	logs    string
	logsErr error
	// wait answers Wait: each call blocks on waitGate (when set) and then
	// returns waitCode and waitErr. waits records each id.
	waitGate chan struct{}
	waitCode int
	waitErr  error
	waits    []string
	// unbounded records each Containers, Inspect and Logs call made on a
	// context with no deadline (F-1220-22).
	unbounded []string
}

// noteBound records call in unbounded when ctx has no deadline. The caller
// holds f.mu.
func (f *fakeRuntime) noteBound(ctx context.Context, call string) {
	if _, ok := ctx.Deadline(); !ok {
		f.unbounded = append(f.unbounded, call)
	}
}

// takeUnbounded answers unbounded and clears it.
func (f *fakeRuntime) takeUnbounded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.unbounded
	f.unbounded = nil
	return u
}

func (f *fakeRuntime) Logs(ctx context.Context, id string, tail int) ([]byte, error) {
	defer f.log.enter(fmt.Sprintf("Logs(%s, %d)", id, tail))()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noteBound(ctx, "Logs")
	if f.logsErr != nil {
		return nil, f.logsErr
	}
	return []byte(f.logs), nil
}

func (f *fakeRuntime) Wait(ctx context.Context, id string) (int, error) {
	f.mu.Lock()
	f.waits = append(f.waits, id)
	gate := f.waitGate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waitCode, f.waitErr
}

func (f *fakeRuntime) waitCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.waits)
}

type startCall struct {
	id, line, ready string
}

func (f *fakeRuntime) StartWithStdin(_ context.Context, id string, line []byte, ready string) error {
	defer f.log.enter("StartWithStdin(" + id + ")")()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, startCall{id: id, line: string(line), ready: ready})
	return f.startErr
}

func (f *fakeRuntime) Kill(_ context.Context, id string) error {
	defer f.log.enter("Kill(" + id + ")")()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killed = append(f.killed, id)
	return f.killErr
}

func (f *fakeRuntime) Info(context.Context) (docker.WorkerInfo, error) {
	defer f.log.enter("Info")()
	return f.info, f.infoErr
}

func (f *fakeRuntime) Containers(ctx context.Context) ([]docker.WorkerContainer, error) {
	defer f.log.enter("Containers")()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noteBound(ctx, "Containers")
	if f.listErr != nil {
		return nil, f.listErr
	}
	if len(f.lists) == 0 {
		return nil, nil
	}
	i := min(f.listsTaken, len(f.lists)-1)
	f.listsTaken++
	return f.lists[i], nil
}

// fakeImage is one image's answer to ImagePresent.
type fakeImage struct {
	present  bool
	arch, os string
}

func (f *fakeRuntime) ImagePresent(_ context.Context, ref string) (bool, string, string, error) {
	defer f.log.enter("ImagePresent(" + ref + ")")()
	f.mu.Lock()
	defer f.mu.Unlock()
	if img, ok := f.images[ref]; ok {
		return img.present, img.arch, img.os, f.imgErr
	}
	return f.present, f.imgArch, f.imgOS, f.imgErr
}

func (f *fakeRuntime) Create(_ context.Context, s docker.WorkerSpec) (string, error) {
	defer f.log.enter("Create")()
	if f.createGate != nil {
		<-f.createGate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, s)
	if f.createErr != nil {
		return "", f.createErr
	}
	// The new worker appears in every later listing.
	w := docker.WorkerContainer{ID: f.createID, Name: s.Name, Labels: s.Labels}
	for i := range f.lists {
		f.lists[i] = append(f.lists[i], w)
	}
	if len(f.lists) == 0 {
		f.lists = [][]docker.WorkerContainer{{w}}
	}
	return f.createID, nil
}

func (f *fakeRuntime) Inspect(ctx context.Context, id string) (docker.ObservedWorker, error) {
	defer f.log.enter("Inspect(" + id + ")")()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noteBound(ctx, "Inspect")
	if f.inspect != nil {
		o, err := f.inspect(id)
		if err == nil && f.mutate != nil {
			f.mutate(&o)
		}
		return o, err
	}
	o := goodObserved(f.created[len(f.created)-1], id)
	if f.mutate != nil {
		f.mutate(&o)
	}
	return o, nil
}

func (f *fakeRuntime) Remove(_ context.Context, x string) error {
	defer f.log.enter("Remove(" + x + ")")()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, x)
	if f.removeErr != nil {
		return f.removeErr
	}
	for i, l := range f.lists {
		f.lists[i] = slices.DeleteFunc(slices.Clone(l), func(c docker.WorkerContainer) bool { return c.ID == x || c.Name == x })
	}
	return nil
}

// fakePublisher records each publish, or fails it.
type fakePublisher struct {
	mu   sync.Mutex
	subj []string
	data [][]byte
	err  error
	// sent is signalled after each publish, when set.
	sent chan struct{}
}

func (p *fakePublisher) Publish(subject string, data []byte) error {
	p.mu.Lock()
	defer func() {
		p.mu.Unlock()
		if p.sent != nil {
			p.sent <- struct{}{}
		}
	}()
	if p.err != nil {
		return p.err
	}
	p.subj = append(p.subj, subject)
	p.data = append(p.data, append([]byte(nil), data...))
	return nil
}

func (p *fakePublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.subj)
}

type fakeStore struct {
	log     *callLog
	mu      sync.Mutex
	rec     Reservation
	loadErr error
	saveErr error
	// failAfter, when above zero, lets that many saves succeed and fails
	// every one after them.
	failAfter int
	saves     int
}

func (s *fakeStore) Load() (Reservation, error) {
	defer s.log.enter("Load")()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec, s.loadErr
}

func (s *fakeStore) Save(r Reservation) error {
	defer s.log.enter(fmt.Sprintf("Save(%d)", r.Generation))()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	if s.failAfter > 0 {
		if s.saves++; s.saves > s.failAfter {
			return errors.New("the disk is full")
		}
	}
	s.rec = r
	return nil
}

func (s *fakeStore) get() Reservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec
}

type fakeNet struct {
	log        *callLog
	att        NetworkAttachment
	prepareErr error
	lookup     NetworkAttachment
	lookupErr  error
	verifyErr  error
	releaseErr error
}

func (n *fakeNet) Verify(context.Context, WorkerRef) error {
	defer n.log.enter("Verify")()
	return n.verifyErr
}

func (n *fakeNet) Prepare(context.Context, WorkerRef) (NetworkAttachment, error) {
	defer n.log.enter("Prepare")()
	return n.att, n.prepareErr
}

func (n *fakeNet) Lookup(context.Context, WorkerRef) (NetworkAttachment, error) {
	defer n.log.enter("Lookup")()
	return n.lookup, n.lookupErr
}

func (n *fakeNet) Release(context.Context, WorkerRef) error {
	defer n.log.enter("Release")()
	return n.releaseErr
}

type fakePuller struct {
	log     *callLog
	appID   string
	compose string
	detail  string
	err     error
	// then runs after each pull, as the pulled images landing.
	then func()
}

func (p *fakePuller) Pull(_ context.Context, appID, compose string) (string, error) {
	defer p.log.enter("Pull")()
	p.appID, p.compose = appID, compose
	if p.then != nil && p.err == nil {
		p.then()
	}
	return p.detail, p.err
}

// logRecord is one captured slog record.
type logRecord struct {
	level slog.Level
	attrs map[string]any
}

type captureHandler struct {
	mu   *sync.Mutex
	recs *[]logRecord
}

func (h captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h captureHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h captureHandler) WithGroup(string) slog.Handler            { return h }
func (h captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := map[string]any{}
	r.Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.Any(); return true })
	h.mu.Lock()
	*h.recs = append(*h.recs, logRecord{level: r.Level, attrs: attrs})
	h.mu.Unlock()
	return nil
}

type harness struct {
	log     *callLog
	rt      *fakeRuntime
	store   *fakeStore
	net     *fakeNet
	puller  *fakePuller
	pub     *fakePublisher
	disk    uint64
	diskErr error
	diskArg string
	recsMu  sync.Mutex
	recs    []logRecord
	svc     *Service
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	l := &callLog{}
	h := &harness{
		log: l,
		rt: &fakeRuntime{log: l, createID: tWorker, present: true, imgArch: tArch, imgOS: "linux",
			info: docker.WorkerInfo{NCPU: 4, MemTotal: tMemTotal, DockerRootDir: tRoot, CgroupVersion: "2",
				SecurityOptions: []string{"name=seccomp,profile=builtin", "name=cgroupns"}}},
		store:  &fakeStore{log: l},
		net:    &fakeNet{log: l, att: testAtt(), lookup: testAtt()},
		puller: &fakePuller{log: l},
		pub:    &fakePublisher{},
		disk:   100 * gib,
	}
	svc, err := NewService(Options{
		NodeID: tNode, Arch: tArch, Repository: proto.RunnerWorkerRepository,
		Runtime: h.rt, Puller: h.puller, Store: h.store, Network: h.net, Publisher: h.pub, ProxyImage: tProxy,
		DiskFree: func(dir string) (uint64, error) {
			defer l.enter("DiskFree(" + dir + ")")()
			h.diskArg = dir
			return h.disk, h.diskErr
		},
		NetworkMemoryBytes: tNetMem,
		Log:                slog.New(captureHandler{mu: &h.recsMu, recs: &h.recs}),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	return h
}

// records returns the captured records whose event is event.
func (h *harness) records(event string) []logRecord {
	h.recsMu.Lock()
	defer h.recsMu.Unlock()
	var out []logRecord
	for _, r := range h.recs {
		if r.attrs["event"] == event {
			out = append(out, r)
		}
	}
	return out
}

// persistWorker puts generation gen of the test scope in the store, and its
// worker (with the labels the admission gave it) on the node.
func (h *harness) persistWorker(gen uint64) proto.RunnerWorkerAdmitCmd {
	cmd := testCmd(gen)
	h.store.rec = Reservation{PoolID: tPool, Generation: gen, AttemptID: tAttempt}
	spec := buildSpec(tNode, cmd, testBudget(), testAtt())
	h.rt.lists = [][]docker.WorkerContainer{{{ID: tWorker, Name: spec.Name, Labels: spec.Labels}}}
	h.rt.inspect = func(id string) (docker.ObservedWorker, error) {
		if id != tWorker {
			return docker.ObservedWorker{}, errors.New("Error: No such container: " + id)
		}
		return goodObserved(spec, id), nil
	}
	return cmd
}

// appContainer is a container of an installed app.
func appContainer(id string) docker.WorkerContainer {
	return docker.WorkerContainer{ID: id, Labels: map[string]string{"com.docker.compose.project": "rasp_01hzzzzzzzzzzzzzzzzzzzzzzz"}}
}
