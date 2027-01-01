package runnernet

import (
	"context"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Synthetic fixtures only: documentation-style private addresses and a
// made-up digest.
const (
	testNode  = "c-1"
	testImage = "ubuntu/squid:7.2-26.04_stable@sha256:0000000000000000000000000000000000000000000000000000000000000001"
	testLAN   = "192.168.1.0/24"
)

func fixtureRoster(t testing.TB, extra ...proto.RosterEntry) []byte {
	t.Helper()
	a := netip.MustParseAddr
	entries := []proto.RosterEntry{
		{NodeID: "cp-1", Role: proto.RoleControlPlane, Addrs: []netip.Addr{a("192.168.1.10"), a("100.64.0.1")}},
		{NodeID: "fw-1", Role: proto.RoleFirewall, Addrs: []netip.Addr{a("192.168.1.1"), a("100.64.0.2")}},
		{NodeID: "c-1", Role: proto.RoleCompute, Addrs: []netip.Addr{a("192.168.1.21"), a("100.64.0.21"), a("fd7a:115c:a1e0::21")}},
		{NodeID: "c-2", Role: proto.RoleCompute, Addrs: []netip.Addr{a("192.168.1.22"), a("100.64.0.22"), a("fd7a:115c:a1e0::22")}},
	}
	b, err := proto.RenderRosterFile(append(entries, extra...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureInventory(t testing.TB) Inventory {
	t.Helper()
	inv, err := NewInventory(fixtureRoster(t), testNode)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func mustPolicy(t testing.TB, s Spec) Policy {
	t.Helper()
	p, err := ParsePolicy(&s, netip.MustParsePrefix(testLAN))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// callLog is one ordered record across every fake.
type callLog struct {
	mu    sync.Mutex
	calls []string
}

func (c *callLog) add(s string) {
	c.mu.Lock()
	c.calls = append(c.calls, s)
	c.mu.Unlock()
}

func (c *callLog) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

func (c *callLog) index(prefix string) int {
	for i, x := range c.all() {
		if strings.HasPrefix(x, prefix) {
			return i
		}
	}
	return -1
}

func (c *callLog) count(prefix string) int {
	n := 0
	for _, x := range c.all() {
		if strings.HasPrefix(x, prefix) {
			n++
		}
	}
	return n
}

type nfChain struct {
	builtin bool
	lines   []string // "-A CHAIN ..." in order
}

// fakeNF simulates the tables our commands touch: it interprets restore
// input, answers -C and -D from its state, and renders save output.
type fakeNF struct {
	log *callLog
	mu  sync.Mutex
	// tables[family][table][chain]
	tables map[Family]map[string]map[string]*nfChain

	failRestore map[string]error           // "4" / "6" / "4chains"
	failCheck   func(r Rule) (bool, error) // overrides when it returns a non-nil error or false
	failSave    map[Family]error
	saveText    map[Family]string // overrides the rendered save output
	failDelete  error
	inputs      map[string][]string // restore inputs by key
}

func newFakeNF(log *callLog) *fakeNF {
	f := &fakeNF{log: log, failRestore: map[string]error{}, failSave: map[Family]error{}, saveText: map[Family]string{}, inputs: map[string][]string{}}
	f.tables = map[Family]map[string]map[string]*nfChain{
		IPv4: {
			"raw":    {"PREROUTING": {builtin: true}, "OUTPUT": {builtin: true}},
			"mangle": {"PREROUTING": {builtin: true}, "FORWARD": {builtin: true}},
			"filter": {"FORWARD": {builtin: true}},
		},
		IPv6: {"mangle": {"PREROUTING": {builtin: true}, "FORWARD": {builtin: true}}},
	}
	return f
}

// seed adds a foreign rule line ("-A CHAIN ...") at position pos (0 = top).
func (f *fakeNF) seed(fam Family, table, line string, pos int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	chain := strings.Fields(line)[1]
	c := f.tables[fam][table][chain]
	if c == nil {
		c = &nfChain{}
		f.tables[fam][table][chain] = c
	}
	if pos > len(c.lines) {
		pos = len(c.lines)
	}
	c.lines = append(c.lines[:pos], append([]string{line}, c.lines[pos:]...)...)
}

func (f *fakeNF) Restore(_ context.Context, fam Family, input []byte) error {
	key := fmt.Sprint(int(fam))
	if !strings.HasPrefix(string(input), "*raw") && fam == IPv4 {
		key = "4chains"
	}
	f.log.add("restore" + key)
	f.mu.Lock()
	f.inputs[key] = append(f.inputs[key], string(input))
	f.mu.Unlock()
	if err := f.failRestore[key]; err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// Apply atomically: work on a copy per table, commit on COMMIT.
	var table string
	var work map[string]*nfChain
	for _, l := range strings.Split(string(input), "\n") {
		switch {
		case l == "":
		case strings.HasPrefix(l, "*"):
			table = l[1:]
			work = map[string]*nfChain{}
			for k, v := range f.tables[fam][table] {
				cp := *v
				cp.lines = append([]string(nil), v.lines...)
				work[k] = &cp
			}
		case strings.HasPrefix(l, ":"):
			name := strings.Fields(l[1:])[0]
			if c, ok := work[name]; ok {
				c.lines = nil // --noflush flushes a declared chain
			} else {
				work[name] = &nfChain{}
			}
		case strings.HasPrefix(l, "-I "):
			tok := strings.Fields(l)
			c := work[tok[1]]
			if c == nil {
				return fmt.Errorf("restore: no chain %s", tok[1])
			}
			c.lines = append([]string{"-A " + tok[1] + " " + strings.Join(tok[3:], " ")}, c.lines...)
		case strings.HasPrefix(l, "-A "):
			tok := strings.Fields(l)
			c := work[tok[1]]
			if c == nil {
				return fmt.Errorf("restore: no chain %s", tok[1])
			}
			c.lines = append(c.lines, l)
		case l == "COMMIT":
			f.tables[fam][table] = work
		default:
			return fmt.Errorf("restore: bad line %q", l)
		}
	}
	return nil
}

func (f *fakeNF) has(r Rule) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.tables[r.Family][r.Table][r.Chain]
	if c == nil {
		return false
	}
	for _, l := range c.lines {
		if l == r.saveLine() {
			return true
		}
	}
	return false
}

func (f *fakeNF) Check(_ context.Context, r Rule) (bool, error) {
	f.log.add("check " + r.Table + " " + r.saveLine())
	if f.failCheck != nil {
		if ok, err := f.failCheck(r); err != nil || !ok {
			return ok, err
		}
	}
	// As the real tools do: -C on a jump to a chain that does not exist
	// fails (exit 2) rather than answering absent.
	if n := len(r.Args); n >= 2 && r.Args[n-2] == "-j" {
		switch tgt := r.Args[n-1]; tgt {
		case "ACCEPT", "DROP", "RETURN":
		default:
			f.mu.Lock()
			_, ok := f.tables[r.Family][r.Table][tgt]
			f.mu.Unlock()
			if !ok {
				return false, &ExecError{Name: "iptables", Code: 2, Stderr: "Chain '" + tgt + "' does not exist"}
			}
		}
	}
	return f.has(r), nil
}

func (f *fakeNF) Delete(_ context.Context, r Rule) error {
	f.log.add("delete " + r.Table + " " + r.saveLine())
	if f.failDelete != nil {
		return f.failDelete
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.tables[r.Family][r.Table][r.Chain]
	for i, l := range c.lines {
		if l == r.saveLine() {
			c.lines = append(c.lines[:i], c.lines[i+1:]...)
			return nil
		}
	}
	return &ExecError{Name: "iptables", Code: 1}
}

func (f *fakeNF) FlushChain(_ context.Context, fam Family, table, chain string) error {
	f.log.add("flush " + table + " " + chain)
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.tables[fam][table][chain]; c != nil && !c.builtin {
		c.lines = nil
		return nil
	}
	return fmt.Errorf("no user chain %s", chain)
}

func (f *fakeNF) DeleteChain(_ context.Context, fam Family, table, chain string) error {
	f.log.add("xchain " + table + " " + chain)
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.tables[fam][table][chain]; c != nil && !c.builtin {
		delete(f.tables[fam][table], chain)
		return nil
	}
	return fmt.Errorf("no user chain %s", chain)
}

func (f *fakeNF) Save(_ context.Context, fam Family) ([]byte, error) {
	f.log.add(fmt.Sprintf("save%d", fam))
	if err := f.failSave[fam]; err != nil {
		return nil, err
	}
	if s, ok := f.saveText[fam]; ok {
		return []byte(s), nil
	}
	return []byte(f.render(fam)), nil
}

func (f *fakeNF) render(fam Family) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var b strings.Builder
	tables := make([]string, 0)
	for t := range f.tables[fam] {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	b.WriteString("# Generated by fake\n")
	for _, t := range tables {
		b.WriteString("*" + t + "\n")
		var chains []string
		for c := range f.tables[fam][t] {
			chains = append(chains, c)
		}
		sort.Strings(chains)
		for _, c := range chains {
			if f.tables[fam][t][c].builtin {
				b.WriteString(":" + c + " ACCEPT [0:0]\n")
			} else {
				b.WriteString(":" + c + " - [0:0]\n")
			}
		}
		for _, c := range chains {
			for _, l := range f.tables[fam][t][c].lines {
				b.WriteString(l + "\n")
			}
		}
		b.WriteString("COMMIT\n")
	}
	return b.String()
}

// ruleCount is every rule line across both families, built-in and user.
func (f *fakeNF) ruleCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, ts := range f.tables {
		for _, cs := range ts {
			for _, c := range cs {
				n += len(c.lines)
			}
		}
	}
	return n
}

type fakeEngine struct {
	log      *callLog
	mu       sync.Mutex
	errUp    error
	errDown  error
	errReady error
	errLeft  error
	// errCreateNet and errRemoveNet fail the switch network's create and
	// remove.
	errCreateNet error
	errRemoveNet error
	leftovers    []string
	readyHook    func(ctx context.Context) error
}

func (e *fakeEngine) Up(_ context.Context, project, path string) error {
	e.log.add("up " + project + " " + path)
	return e.errUp
}

func (e *fakeEngine) Down(_ context.Context, project string) error {
	e.log.add("down " + project)
	return e.errDown
}

func (e *fakeEngine) WaitReady(ctx context.Context, container string) error {
	e.log.add("ready " + container)
	if e.readyHook != nil {
		return e.readyHook(ctx)
	}
	return e.errReady
}

func (e *fakeEngine) CreateNetwork(_ context.Context, name string, labels map[string]string) error {
	keys := make([]string, 0, len(labels))
	for k, v := range labels {
		keys = append(keys, k+"="+v)
	}
	sort.Strings(keys)
	e.log.add("create network " + name + " " + strings.Join(keys, ","))
	return e.errCreateNet
}

func (e *fakeEngine) RemoveNetwork(_ context.Context, name string) error {
	e.log.add("remove network " + name)
	return e.errRemoveNet
}

func (e *fakeEngine) Leftovers(_ context.Context, id UnitID) ([]string, error) {
	e.log.add("leftovers " + string(id))
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.leftovers...), e.errLeft
}

type brokenCall struct {
	id  UnitID
	err error
}

type rig struct {
	t      *testing.T
	s      *Service
	log    *callLog
	nf     *fakeNF
	eng    *fakeEngine
	rec    *logkittest.Recorder
	runDir string
	opts   Options

	mu      sync.Mutex
	roster  []byte // nil: absent
	lan     string
	broken  []brokenCall
	reads   chan string
	nowStep time.Duration
	now     time.Time
}

func (r *rig) readFile(path string) ([]byte, error) {
	select {
	case r.reads <- path:
	default:
	}
	if path == r.opts.RosterPath {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.roster == nil {
			return nil, fs.ErrNotExist
		}
		return append([]byte(nil), r.roster...), nil
	}
	return os.ReadFile(path)
}

func (r *rig) setRoster(b []byte) {
	r.mu.Lock()
	r.roster = b
	r.mu.Unlock()
}

func (r *rig) brokenCalls() []brokenCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]brokenCall(nil), r.broken...)
}

// newRig builds options over fakes and a temp run directory; mod adjusts them
// before New. The Service is set watching unless noWatch.
func newRig(t *testing.T, mod func(*rig, *Options)) *rig {
	t.Helper()
	r := &rig{t: t, log: &callLog{}, runDir: t.TempDir(), lan: testLAN, reads: make(chan string, 1024),
		now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC), nowStep: 1500 * time.Millisecond}
	r.roster = fixtureRoster(t)
	r.nf = newFakeNF(r.log)
	r.eng = &fakeEngine{log: r.log}
	logger, rec := logkittest.New()
	r.rec = rec
	r.opts = Options{
		NodeID:     testNode,
		RosterPath: "/fixture/cluster-nodes",
		ReadFile:   r.readFile,
		LANPrefix: func() string {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.lan
		},
		RunDir:     r.runDir,
		ProxyImage: testImage,
		Netfilter:  r.nf,
		Engine:     r.eng,
		Logger:     logger,
		Now: func() time.Time {
			r.mu.Lock()
			defer r.mu.Unlock()
			n := r.now
			r.now = r.now.Add(r.nowStep)
			return n
		},
		UpBound:    DefaultUpBound,
		ReadyBound: DefaultReadyBound,
		OnBroken: func(id UnitID, err error) {
			r.mu.Lock()
			r.broken = append(r.broken, brokenCall{id, err})
			r.mu.Unlock()
		},
	}
	if mod != nil {
		mod(r, &r.opts)
	}
	s, err := New(r.opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	s.setWatching(true)
	r.s = s
	return r
}

func (r *rig) prepare(id string, spec Spec) (Attachment, error) {
	r.t.Helper()
	return r.s.Prepare(context.Background(), UnitID(id), &spec, testScopeLabels)
}

func (r *rig) mustPrepare(id string, spec Spec) Attachment {
	r.t.Helper()
	a, err := r.prepare(id, spec)
	if err != nil {
		r.t.Fatalf("Prepare %s: %v", id, err)
	}
	return a
}

// unitFile is a path in the unit's directory.
func (r *rig) unitFile(id, name string) string {
	return filepath.Join(r.runDir, "rrp-"+id, name)
}

// testScopeLabels are a worker's scope labels, as the agent passes them.
var testScopeLabels = map[string]string{
	"io.rasputin.runner.pool": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "io.rasputin.runner.generation": "7",
	"io.rasputin.runner.attempt": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "io.rasputin.runner.node": testNode,
}

var specAllOff = Spec{EgressMode: ModeGitHub}
var specHome = Spec{Home: true, EgressMode: ModeGitHub}
