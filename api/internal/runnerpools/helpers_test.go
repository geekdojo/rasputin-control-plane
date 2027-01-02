package runnerpools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/oklog/ulid/v2"
)

// ---- Catalog fixtures ----

func digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// worker is a worker image binding whose digests carry c, so two versions'
// blocks differ.
func worker(c string) tileschema.ImageBinding {
	return tileschema.ImageBinding{Image: "ghcr.io/geekdojo/runner-worker:1@" + digest(c), Platforms: []tileschema.PlatformDigest{
		{Arch: "arm64", Digest: "sha256:" + strings.Repeat(c, 63) + "1"}, {Arch: "amd64", Digest: "sha256:" + strings.Repeat(c, 63) + "2"},
	}}
}

// poolTile is an Available runner-pool tile whose compose carries marker and
// whose worker digests carry w.
func poolTile(id, marker, w string) tileschema.BundleTile {
	coordinator := "ghcr.io/geekdojo/runner-coordinator:1@" + digest("e")
	bt := ordinaryTile(id)
	bt.Tile.Requires = []string{tileschema.CapabilityRunnerPool}
	bt.Tile.RunnerPool = &tileschema.RunnerPool{
		Coordinator: tileschema.ImageBinding{Image: coordinator, Platforms: []tileschema.PlatformDigest{
			{Arch: "arm64", Digest: digest("a")}, {Arch: "amd64", Digest: digest("b")},
		}},
		Worker: worker(w),
	}
	bt.Compose = "services:\n  coordinator:\n    image: " + coordinator + "\n    environment:\n      MARK: " + marker + "\n"
	bt.Safety = tileschema.SafetyFacts{Images: []string{coordinator}}
	return bt
}

// ordinaryTile is an Available tile with no runner-pool block.
func ordinaryTile(id string) tileschema.BundleTile {
	img := "e/x:1@sha256:" + strings.Repeat("a", 64)
	return tileschema.BundleTile{
		Tile: tileschema.Tile{
			ID: id, Name: "N", Tagline: "t", Description: "d",
			Collection: tileschema.CollectionEssentials, Arch: "both",
			ExposureDefault: "lan-only", RAMFloorMB: 256, Status: tileschema.StatusAvailable,
		},
		Compose: "services:\n  x:\n    image: " + img + "\n    environment:\n      ID: " + id + "\n",
		Safety:  tileschema.SafetyFacts{Images: []string{img}},
	}
}

func catalogOf(version int, tiles ...tileschema.BundleTile) tileschema.Bundle {
	return tileschema.Bundle{SchemaVersion: tileschema.ContractMajor, Version: version, PublishedAt: "2026-12-31T00:00:00Z", Tiles: tiles}
}

// acceptAll stands in for the CMS verifier: what is under test is what a
// catalog in effect records, not its signature.
type acceptAll struct{}

func (acceptAll) VerifyForPurpose(string, string) error { return nil }

// applyCatalog applies b to cs as a verified fetch.
func applyCatalog(t *testing.T, cs *catalogsync.Store, b tileschema.Bundle) {
	t.Helper()
	if err := applyCatalogErr(t, cs, b); err != nil {
		t.Fatalf("Apply v%d: %v", b.Version, err)
	}
}

func applyCatalogErr(t *testing.T, cs *catalogsync.Store, b tileschema.Bundle) error {
	t.Helper()
	tileschema.SortTiles(b.Tiles)
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bp := filepath.Join(dir, "in.json")
	if err := os.WriteFile(bp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bp+".sig", []byte("sig"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cs.Apply(bp, bp+".sig")
}

// ---- Log capture ----

// logRec is a slog handler that keeps every record.
type logRec struct {
	mu   *sync.Mutex
	recs *[]slog.Record
}

func newLogRec() logRec { return logRec{mu: &sync.Mutex{}, recs: &[]slog.Record{}} }

func (l logRec) Enabled(context.Context, slog.Level) bool { return true }
func (l logRec) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	*l.recs = append(*l.recs, r.Clone())
	return nil
}
func (l logRec) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l logRec) WithGroup(string) slog.Handler      { return l }

func (l logRec) logger() *slog.Logger { return slog.New(l) }

func attrsOf(r slog.Record) map[string]string {
	m := map[string]string{}
	r.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value.String(); return true })
	return m
}

// events is every record whose event attribute is ev.
func (l logRec) events(ev string) []slog.Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []slog.Record
	for _, r := range *l.recs {
		if attrsOf(r)["event"] == ev {
			out = append(out, r)
		}
	}
	return out
}

// text is every record's message and attributes, for a grep.
func (l logRec) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var b strings.Builder
	for _, r := range *l.recs {
		fmt.Fprintf(&b, "%s %s %v\n", r.Level, r.Message, attrsOf(r))
	}
	return b.String()
}

// ---- Fakes ----

// fakeLedger records every call, and answers from its fields. Each
// row-changing call returns its own seq.
type fakeLedger struct {
	mu          sync.Mutex
	calls       []string
	eligible    int
	reserveReq  []ReserveRequest
	reservation proto.RunnerPoolReservation
	record      StartRecord
	recordErr   error
	beginErr    error
	beginJobs   []string
	finished    []finishCall
	byJob       []string
	starting    []StartRecord
	// admittedErr is Admitted's answer (#1230).
	admittedErr error
	listRows    []proto.RunnerPoolReservation
	err         error // returned by every call but Eligible when set
	listHold    func()
}

type finishCall struct {
	attemptID string
	res       *runnerstart.Result
	refusal   *runnerstart.Refusal
}

// The seqs the fake returns, one per method, so a reply's seq names the call.
const (
	seqReserve uint64 = 11
	seqBegin   uint64 = 22
	seqRelease uint64 = 33
	seqRetire  uint64 = 44
	seqList    uint64 = 55
)

func (f *fakeLedger) note(c string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

func (f *fakeLedger) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeLedger) Eligible(context.Context, string, []string) (int, []Exclusion, error) {
	f.note("Eligible")
	return f.eligible, nil, nil
}

func (f *fakeLedger) Reserve(_ context.Context, r ReserveRequest) (proto.RunnerPoolReservation, uint64, error) {
	f.note("Reserve")
	if f.err != nil {
		return proto.RunnerPoolReservation{}, 0, f.err
	}
	f.mu.Lock()
	f.reserveReq = append(f.reserveReq, r)
	f.mu.Unlock()
	return f.reservation, seqReserve, nil
}

func (f *fakeLedger) StartRecord(context.Context, string) (StartRecord, error) {
	f.note("StartRecord")
	if f.err != nil {
		return StartRecord{}, f.err
	}
	return f.record, f.recordErr
}

func (f *fakeLedger) BeginStart(_ context.Context, _, _, jobID string) (uint64, error) {
	f.note("BeginStart")
	f.mu.Lock()
	f.beginJobs = append(f.beginJobs, jobID)
	f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	return seqBegin, f.beginErr
}

func (f *fakeLedger) Admitted(context.Context, string, string, string) error {
	f.note("Admitted")
	return f.admittedErr
}

func (f *fakeLedger) FinishStart(_ context.Context, attemptID string, res *runnerstart.Result, ref *runnerstart.Refusal) error {
	f.note("FinishStart")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finished = append(f.finished, finishCall{attemptID, res, ref})
	return nil
}

func (f *fakeLedger) FinishStartByJob(_ context.Context, jobID, code string) error {
	f.note("FinishStartByJob")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byJob = append(f.byJob, jobID+" "+code)
	return nil
}

func (f *fakeLedger) Starting(context.Context) ([]StartRecord, error) {
	f.note("Starting")
	return f.starting, nil
}

func (f *fakeLedger) Release(context.Context, string, string) (uint64, error) {
	f.note("Release")
	return seqRelease, f.err
}

func (f *fakeLedger) Retire(context.Context, string, string) (uint64, error) {
	f.note("Retire")
	return seqRetire, f.err
}

func (f *fakeLedger) List(context.Context, string, uint64) (uint64, []proto.RunnerPoolReservation, error) {
	f.note("List")
	if f.listHold != nil {
		f.listHold()
	}
	return seqList, f.listRows, f.err
}

// fakeStarter records the requests it was given. Admit answers admitAck
// and admitErr, and records its calls in admits; order, when set, records
// both verbs' calls by name.
type fakeStarter struct {
	mu       sync.Mutex
	reqs     []runnerstart.Request
	res      runnerstart.Result
	err      error
	admits   []proto.RunnerWorkerAdmitCmd
	admitAck proto.RunnerWorkerAdmitAck
	admitErr error
	// admitFor, when set, answers Admit per node in place of admitAck.
	admitFor func(node string) (proto.RunnerWorkerAdmitAck, error)
	// onStart, when set, runs in Start before it answers (it may block).
	onStart func(req runnerstart.Request)
	order   func(string)
}

func (f *fakeStarter) Admit(_ context.Context, node string, cmd proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, error) {
	f.mu.Lock()
	f.admits = append(f.admits, cmd)
	order, admitFor := f.order, f.admitFor
	f.mu.Unlock()
	if order != nil {
		order("Admit")
	}
	if admitFor != nil {
		return admitFor(node)
	}
	if f.admitErr == nil && !f.admitAck.OK && f.admitAck.Refusal == "" {
		return proto.RunnerWorkerAdmitAck{OK: true}, nil
	}
	return f.admitAck, f.admitErr
}

func (f *fakeStarter) Start(_ context.Context, req runnerstart.Request) (runnerstart.Result, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	order, onStart := f.order, f.onStart
	f.mu.Unlock()
	if order != nil {
		order("Start")
	}
	if onStart != nil {
		onStart(req)
	}
	return f.res, f.err
}

func (f *fakeStarter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

// fakeJobs is SubmitPrepared over no runner: it mints an ID, runs prepare,
// and "creates" the job unless err is set.
type fakeJobs struct {
	mu      sync.Mutex
	kinds   []string
	specs   []string
	by      []string
	created []string
	err     error
}

func (f *fakeJobs) SubmitPrepared(_ context.Context, kind string, spec any, createdBy string, prepare func(string) error) (*jobs.Job, error) {
	raw, _ := json.Marshal(spec)
	id := ulid.Make().String()
	f.mu.Lock()
	f.kinds, f.specs, f.by = append(f.kinds, kind), append(f.specs, string(raw)), append(f.by, createdBy)
	f.mu.Unlock()
	if err := prepare(id); err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	f.mu.Lock()
	f.created = append(f.created, id)
	f.mu.Unlock()
	return &jobs.Job{ID: id, Kind: kind}, nil
}

// fakeJobStatus answers GetJob from a map; an absent ID is (nil, nil).
type fakeJobStatus map[string]jobs.Status

func (f fakeJobStatus) GetJob(_ context.Context, id string) (*jobs.Job, error) {
	s, ok := f[id]
	if !ok {
		return nil, nil
	}
	return &jobs.Job{ID: id, Status: s}, nil
}

// ledgerCleaner is the harness's Cleaner: release and retire answered by
// the fake ledger, with nothing kept to resubmit.
type ledgerCleaner struct{ l *fakeLedger }

func (c ledgerCleaner) Release(ctx context.Context, pool, id string) (uint64, error) {
	return c.l.Release(ctx, pool, id)
}
func (c ledgerCleaner) Retire(ctx context.Context, pool, id string) (uint64, error) {
	return c.l.Retire(ctx, pool, id)
}
func (ledgerCleaner) ResubmitKept(context.Context, string) error { return nil }

// fakeBMC is the BMC host setting: host, or err when set; and the former
// hosts, or formerErr when set.
type fakeBMC struct {
	mu        sync.Mutex
	host      string
	err       error
	former    []string
	formerErr error
}

func (f *fakeBMC) Host(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.host, f.err
}

func (f *fakeBMC) FormerHosts(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.former, f.formerErr
}

func (f *fakeBMC) setFormer(former []string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.former, f.formerErr = former, err
}

func (f *fakeBMC) set(host string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.host, f.err = host, err
}

// fakeWorkers is a WorkerPath: every node is ready unless listed in notReady,
// and err is returned when set. calls counts Ready.
type fakeWorkers struct {
	mu       sync.Mutex
	notReady map[string]bool
	err      error
	calls    int
	images   []proto.RunnerWorkerImage
	forgot   []string
	failed   []failCall
}

// failCall is one Fail the fake was given.
type failCall struct{ node, attemptID, refusal string }

func (f *fakeWorkers) Forget(node string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot = append(f.forgot, node)
}

func (f *fakeWorkers) Fail(_ context.Context, node, attemptID, refusal string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed = append(f.failed, failCall{node, attemptID, refusal})
}

func (f *fakeWorkers) Ready(_ context.Context, image proto.RunnerWorkerImage, nodes []string) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.images = append(f.images, image)
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]bool{}
	for _, n := range nodes {
		if !f.notReady[n] {
			out[n] = true
		}
	}
	return out, nil
}

// ---- The harness ----

// The harness's nodes: the coordinator's own, and compute boards of each
// architecture.
const (
	coordNode = "coord"
	armNodeA  = "arm-a"
	armNodeB  = "arm-b"
	amdNode   = "amd-a"
	fwNode    = "fw"
	noArch    = "noarch"
	poolTileT = "runner-pool"
)

type harness struct {
	t       *testing.T
	dbPath  string
	stateD  string
	store   *Store
	cat     *catalogsync.Store
	apps    *apps.Store
	inv     *inventory.Store
	grant   *Grant
	ledger  *fakeLedger
	starter *fakeStarter
	jobs    *fakeJobs
	jobStat fakeJobStatus
	bmc     *fakeBMC
	workers *fakeWorkers
	svc     *Service
	log     logRec
}

// newHarness builds the real stores over one temporary rasputin.db, a real
// catalog store whose floor is floor, and the service over fakes for the
// ledger, the starter and the job runner.
func newHarness(t *testing.T, floor tileschema.Bundle) *harness {
	t.Helper()
	h := &harness{t: t, dbPath: filepath.Join(t.TempDir(), "rasputin.db"), stateD: t.TempDir(), log: newLogRec()}
	h.open(floor)
	return h
}

func (h *harness) open(floor tileschema.Bundle) {
	t := h.t
	ctx := context.Background()
	var err error
	if h.store, err = OpenStore(ctx, h.dbPath, time.Now, h.log.logger()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.store.Close() })
	if h.cat, err = catalogsync.New(h.stateD, acceptAll{}, floor, h.store); err != nil {
		t.Fatal(err)
	}
	if h.apps, err = apps.OpenStore(ctx, h.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.apps.Close() })
	if h.inv, err = inventory.OpenStore(ctx, h.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.inv.Close() })
	if h.grant, err = NewGrant(GrantDeps{Bindings: h.store, Pending: h.cat.PendingVersions, Log: h.log.logger()}); err != nil {
		t.Fatal(err)
	}
	if h.ledger == nil {
		h.ledger, h.starter, h.jobs, h.jobStat, h.bmc = &fakeLedger{}, &fakeStarter{}, &fakeJobs{}, fakeJobStatus{}, &fakeBMC{}
	}
	if h.bmc == nil {
		h.bmc = &fakeBMC{}
	}
	if h.workers == nil {
		h.workers = &fakeWorkers{}
	}
	if h.svc, err = New(Deps{Store: h.store, Apps: h.apps, Nodes: h.inv, BMC: h.bmc, Workers: h.workers, Grant: h.grant, Jobs: h.jobs,
		JobStatus: h.jobStat, Ledger: h.ledger, Cleanup: ledgerCleaner{h.ledger}, Starter: h.starter, NewID: func() string { return ulid.Make().String() }, Now: time.Now,
		Log: h.log.logger()}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []proto.Node{
		{ID: coordNode, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: armNodeA, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: armNodeB, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: amdNode, Role: proto.RoleCompute, Architecture: "amd64"},
		{ID: fwNode, Role: proto.RoleFirewall, Architecture: "arm64"},
		{ID: noArch, Role: proto.RoleCompute},
	} {
		if got, _ := h.inv.Get(ctx, n.ID); got != nil {
			continue
		}
		n.Hostname, n.FirstSeen, n.LastSeen = n.ID+".test", time.Now().UTC(), time.Now().UTC()
		if err := h.inv.Insert(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}
}

// install installs tile id from the catalog in effect as the install handler
// does: the bundle's compose, the version it came from, on the coordinator's
// node.
func (h *harness) install(id string) *apps.App {
	h.t.Helper()
	bt, ok := h.bundleTile(id)
	if !ok {
		h.t.Fatalf("the catalog in effect has no tile %s", id)
	}
	return h.installCompose(id, bt.Compose, h.cat.Current().Version)
}

func (h *harness) bundleTile(id string) (tileschema.BundleTile, bool) {
	for _, bt := range h.cat.Current().Tiles {
		if bt.Tile.ID == id {
			return bt, true
		}
	}
	return tileschema.BundleTile{}, false
}

func (h *harness) installCompose(tile, compose string, version int) *apps.App {
	h.t.Helper()
	now := time.Now().UTC()
	a := &apps.App{ID: ulid.Make().String(), Name: "app-" + strings.ToLower(ulid.Make().String()[20:]), ComposeYAML: compose,
		TargetNode: coordNode, SourceTile: tile, ComposeCatalogVersion: version, LastStatus: proto.AppStatusStopped,
		CreatedAt: now, UpdatedAt: now}
	if err := h.apps.Create(context.Background(), a); err != nil {
		h.t.Fatal(err)
	}
	return h.app(a.ID)
}

func (h *harness) app(id string) *apps.App {
	h.t.Helper()
	a, err := h.apps.Get(context.Background(), id)
	if err != nil || a == nil {
		h.t.Fatalf("read app %s: %v, %v", id, a, err)
	}
	return a
}

// upgrade moves app to tile's compose in the catalog in effect, as the
// upgrade saga's store write does.
func (h *harness) upgrade(a *apps.App, compose string, version int) *apps.App {
	h.t.Helper()
	if err := h.apps.UpgradeCompose(context.Background(), a.ID, a.ComposeSHA256, apps.ComposeUpgrade{ComposeYAML: compose, CatalogVersion: version}, time.Now()); err != nil {
		h.t.Fatal(err)
	}
	return h.app(a.ID)
}

// bindingCount is the number of recorded versions.
func (h *harness) bindingCount() int {
	h.t.Helper()
	var n int
	if err := h.store.db.QueryRow(`SELECT COUNT(*) FROM runner_pool_bindings`).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *harness) poolCount() int {
	h.t.Helper()
	var n int
	if err := h.store.db.QueryRow(`SELECT COUNT(*) FROM runner_pools`).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// caller is the app's own coordinator, calling from its node.
func callerOf(a *apps.App) Caller { return Caller{Node: a.TargetNode, AppID: a.ID} }

// pool creates a's pool with armNodeA as its one member and limit n.
func (h *harness) pool(a *apps.App, limit int) Pool {
	h.t.Helper()
	ctx := context.Background()
	if _, err := h.svc.SetMembers(ctx, a.ID, "arm64", []string{armNodeA}); err != nil {
		h.t.Fatalf("SetMembers: %v", err)
	}
	if limit > 0 {
		if _, err := h.svc.SetMaxRunning(ctx, a.ID, limit); err != nil {
			h.t.Fatalf("SetMaxRunning: %v", err)
		}
	}
	p, ok, err := h.store.Pool(ctx, a.ID)
	if err != nil || !ok {
		h.t.Fatalf("Pool: %v, %v", ok, err)
	}
	return p
}

// codeOf is the refusal code of err, or "ok" for none.
func codeOf(err error) string {
	if err == nil {
		return "ok"
	}
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return "error: " + err.Error()
}

// standardFloor is a floor v5 holding runner-pool tile T and an ordinary tile.
func standardFloor() tileschema.Bundle {
	return catalogOf(5, poolTile(poolTileT, "v5", "5"), ordinaryTile("ordinary"))
}
