package bmc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// discardLog is the logger for tests that assert on no log line.
var discardLog = slog.New(slog.DiscardHandler)

// Synthetic fixtures only: documentation and private addresses, invented
// names and a made-up pin.

// tableResolver answers each host from a table the test changes as it goes,
// and counts every call.
type tableResolver struct {
	mu    sync.Mutex
	table map[string]resolveAnswer
	calls []string
}

type resolveAnswer struct {
	addrs []string
	err   error
}

func newTableResolver() *tableResolver { return &tableResolver{table: map[string]resolveAnswer{}} }

func (r *tableResolver) set(host string, err error, addrs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.table[host] = resolveAnswer{addrs: addrs, err: err}
}

func (r *tableResolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *tableResolver) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	a, ok := r.table[host]
	if !ok {
		return nil, errors.New("no answer")
	}
	if a.err != nil {
		return nil, a.err
	}
	out := make([]netip.Addr, 0, len(a.addrs))
	for _, s := range a.addrs {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// watch runs h.WatchEndpoint with a recheck channel the test drives.
type watch struct {
	t       *testing.T
	recheck chan struct{}
	cancel  context.CancelFunc
	done    chan struct{}
}

func startWatch(t *testing.T, h *Host, r Resolver, logger *slog.Logger) *watch {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w := &watch{t: t, recheck: make(chan struct{}), cancel: cancel, done: make(chan struct{})}
	go func() {
		h.WatchEndpoint(ctx, r, w.recheck, logger)
		close(w.done)
	}()
	t.Cleanup(w.stop)
	return w
}

// sync sends two recheck signals on the unbuffered channel. The second is
// received only once the refresh the first started has finished, so every
// state change the test made before sync has been resolved.
func (w *watch) sync() {
	w.t.Helper()
	for range 2 {
		select {
		case w.recheck <- struct{}{}:
		case <-time.After(10 * time.Second):
			w.t.Fatal("the watch did not take a recheck signal")
		}
	}
}

func (w *watch) stop() {
	w.cancel()
	<-w.done
}

// countRereg sets h's re-registration callback to a counter.
func countRereg(h *Host) *atomic.Int32 {
	var n atomic.Int32
	h.mu.Lock()
	h.rereg = func() { n.Add(1) }
	h.mu.Unlock()
	return &n
}

const tpTestUser = "admin"

// pinnedTuringPi is an env-pinned Turing Pi host for endpoint.
func pinnedTuringPi(t *testing.T, dir, endpoint string, logger *slog.Logger) *Host {
	t.Helper()
	h, err := NewHost("n1", dir, "turingpi", Config{
		TuringPiEndpoint: endpoint, TuringPiUser: tpTestUser, TuringPiMap: "n2:1", TuringPiPin: testDevicePin,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func tpSelection(endpoint string) proto.BMCConfigureCmd {
	raw, _ := json.Marshal(map[string]any{
		"endpoint": endpoint, "user": tpTestUser, "pin": testDevicePin,
		"targets": []map[string]any{{"node_id": "n2", "slot": 1}},
	})
	return proto.BMCConfigureCmd{Kind: "turingpi", Config: raw, ConfigHash: "h-" + endpoint}
}

func persisted(t *testing.T, dir string) (persistedEndpoint, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, endpointAddrsFile))
	if errors.Is(err, os.ErrNotExist) {
		return persistedEndpoint{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var p persistedEndpoint
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	return p, true
}

func advAddrs(h *Host) []string {
	a := h.Advertisement()
	if a == nil {
		return nil
	}
	return a.EndpointAddrs
}

func attr(rec slog.Record, key string) string {
	v, _ := logkittest.Attr(rec, key)
	return v
}

// TC-1300-06: the resolve at entry is advertised; a recheck with a changed
// set re-registers once, persists it and logs INFO; an unchanged one does
// nothing and logs nothing; a literal IP is used with no resolver call; an
// address the roster cannot list is dropped with a WARN; a cancelled ctx
// ends the watch.
func TestWatchEndpoint_TC1300_06(t *testing.T) {
	dir := t.TempDir()
	logger, rec := logkittest.New()
	h := pinnedTuringPi(t, dir, "tp.local", logger)
	rereg := countRereg(h)
	r := newTableResolver()
	r.set("tp.local", nil, "192.168.1.9")
	w := startWatch(t, h, r, logger)

	// (1) The entry resolve.
	w.sync()
	if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
		t.Fatalf("(1) advertised %v", got)
	}
	r.mu.Lock()
	first := r.calls[0]
	r.mu.Unlock()
	if first != "tp.local" {
		t.Errorf("(1) resolved %q", first)
	}

	// (2) A changed set.
	before := rereg.Load()
	r.set("tp.local", nil, "192.168.1.19")
	w.sync()
	if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.19"}) {
		t.Fatalf("(2) advertised %v", got)
	}
	if d := rereg.Load() - before; d != 1 {
		t.Errorf("(2) rereg called %d times, want 1", d)
	}
	if p, ok := persisted(t, dir); !ok || p.Endpoint != "tp.local" || !slices.Equal(p.Addrs, []string{"192.168.1.19"}) {
		t.Errorf("(2) persisted %+v (present %v)", p, ok)
	}
	infos := rec.Matching(slog.LevelInfo, "resolves to new addresses")
	if len(infos) != 2 || attr(infos[1], "endpoint") != "tp.local" || !strings.Contains(attr(infos[1], "addrs"), "192.168.1.19") {
		t.Errorf("(2) info records = %d: %s", len(infos), rec.Text())
	}

	// (3) The same set: no rereg, no write, no log line.
	if err := os.Remove(filepath.Join(dir, endpointAddrsFile)); err != nil {
		t.Fatal(err)
	}
	before, records := rereg.Load(), len(rec.Records())
	w.sync()
	if rereg.Load() != before {
		t.Error("(3) an unchanged set re-registered")
	}
	if _, ok := persisted(t, dir); ok {
		t.Error("(3) an unchanged set was written")
	}
	if n := len(rec.Records()); n != records {
		t.Errorf("(3) an unchanged set logged %d line(s): %s", n-records, rec.Text())
	}

	// (5) An address the roster cannot list is dropped with a WARN.
	r.set("tp.local", nil, "127.0.0.1", "192.168.1.19")
	w.sync()
	warns := rec.Matching(slog.LevelWarn, "is dropped")
	if len(warns) == 0 || attr(warns[0], "endpoint") != "tp.local" || !strings.Contains(attr(warns[0], "err"), "loopback") {
		t.Errorf("(5) warn records: %s", rec.Text())
	}
	if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.19"}) {
		t.Errorf("(5) advertised %v", got)
	}

	// (6) A cancelled ctx ends the watch.
	w.cancel()
	select {
	case <-w.done:
	case <-time.After(10 * time.Second):
		t.Fatal("(6) the watch did not return on cancel")
	}

	// (4) A literal-IP endpoint, with a resolver that is never called.
	dir2 := t.TempDir()
	h2 := pinnedTuringPi(t, dir2, "192.0.2.9", discardLog)
	r2 := newTableResolver()
	w2 := startWatch(t, h2, r2, discardLog)
	w2.sync()
	w2.sync()
	if got := advAddrs(h2); !slices.Equal(got, []string{"192.0.2.9"}) {
		t.Errorf("(4) advertised %v", got)
	}
	if r2.count() != 0 {
		t.Errorf("(4) the resolver was called %d times for a literal IP", r2.count())
	}
}

// TC-1300-07: a failed resolve, or one with no addresses, keeps the set with
// a WARN naming endpoint, err and kept, and no rereg; the next recheck that
// resolves replaces it, persists it and re-registers once.
func TestWatchEndpoint_FailureKeepsTheSet_TC1300_07(t *testing.T) {
	dir := t.TempDir()
	logger, rec := logkittest.New()
	h := pinnedTuringPi(t, dir, "tp.local", logger)
	rereg := countRereg(h)
	r := newTableResolver()
	r.set("tp.local", nil, "192.168.1.9")
	w := startWatch(t, h, r, logger)
	w.sync()

	for name, set := range map[string]func(){
		"error":        func() { r.set("tp.local", errors.New("i/o timeout")) },
		"no addresses": func() { r.set("tp.local", nil) },
	} {
		before, warns := rereg.Load(), len(rec.Matching(slog.LevelWarn, "could not be resolved"))
		set()
		w.sync()
		if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
			t.Errorf("%s: advertised %v, want the kept set", name, got)
		}
		if rereg.Load() != before {
			t.Errorf("%s: rereg called", name)
		}
		ws := rec.Matching(slog.LevelWarn, "could not be resolved")
		if len(ws) <= warns {
			t.Fatalf("%s: no warn: %s", name, rec.Text())
		}
		last := ws[len(ws)-1]
		if attr(last, "endpoint") != "tp.local" || attr(last, "err") == "" || !strings.Contains(attr(last, "kept"), "192.168.1.9") {
			t.Errorf("%s: warn fields: %s", name, rec.Text())
		}
	}

	before := rereg.Load()
	r.set("tp.local", nil, "192.168.1.29")
	w.sync()
	if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.29"}) {
		t.Errorf("advertised %v after the retry", got)
	}
	if p, _ := persisted(t, dir); !slices.Equal(p.Addrs, []string{"192.168.1.29"}) {
		t.Errorf("persisted %v", p.Addrs)
	}
	if d := rereg.Load() - before; d != 1 {
		t.Errorf("rereg %d, want 1", d)
	}
}

// TC-1300-08: a new Host on the same state dir reports the persisted set
// from its first advertisement, settings-selected and env-pinned alike,
// through a resolver that fails; the file is 0600. A missing file is an
// empty set; a malformed or unreadable one is an empty set with a WARN
// through the injected logger and nothing on the global log. An unwritable
// file logs an ERROR and the new set is still advertised.
func TestEndpointSet_Restart_TC1300_08(t *testing.T) {
	seed := func(t *testing.T, dir string) {
		h := pinnedTuringPi(t, dir, "tp.local", discardLog)
		r := newTableResolver()
		r.set("tp.local", nil, "192.168.1.9")
		w := startWatch(t, h, r, discardLog)
		w.sync()
		w.stop()
	}
	failing := newTableResolver() // answers nothing

	t.Run("env-pinned", func(t *testing.T) {
		dir := t.TempDir()
		seed(t, dir)
		fi, err := os.Stat(filepath.Join(dir, endpointAddrsFile))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("persisted file: %v %v", fi, err)
		}
		h := pinnedTuringPi(t, dir, "tp.local", discardLog)
		if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
			t.Fatalf("first advertisement %v", got)
		}
		w := startWatch(t, h, failing, discardLog)
		w.sync()
		if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
			t.Errorf("after a failed resolve %v", got)
		}
	})

	t.Run("settings-selected", func(t *testing.T) {
		dir := t.TempDir()
		seed(t, dir)
		if err := persistSelection(dir, tpSelection("tp.local")); err != nil {
			t.Fatal(err)
		}
		h, err := NewHost("n1", dir, "", Config{}, discardLog)
		if err != nil {
			t.Fatal(err)
		}
		if h.Name() != "turingpi" {
			t.Fatalf("backend %q", h.Name())
		}
		if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
			t.Fatalf("first advertisement %v", got)
		}
		w := startWatch(t, h, failing, discardLog)
		w.sync()
		if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
			t.Errorf("after a failed resolve %v", got)
		}
	})

	t.Run("missing", func(t *testing.T) {
		logger, rec := logkittest.New()
		h := pinnedTuringPi(t, t.TempDir(), "tp.local", logger)
		if got := advAddrs(h); len(got) != 0 {
			t.Errorf("advertised %v", got)
		}
		if len(rec.Records()) != 0 {
			t.Errorf("logged: %s", rec.Text())
		}
	})

	for name, prepare := range map[string]func(path string) error{
		"malformed": func(p string) error { return os.WriteFile(p, []byte("{not json"), 0o600) },
		"bad addr": func(p string) error {
			return os.WriteFile(p, []byte(`{"endpoint":"tp.local","addrs":["127.0.0.1"]}`), 0o600)
		},
		"unreadable": func(p string) error { return os.Mkdir(p, 0o700) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, endpointAddrsFile)
			if err := prepare(path); err != nil {
				t.Fatal(err)
			}
			var global bytes.Buffer
			log.SetOutput(&global)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })
			logger, rec := logkittest.New()
			h := pinnedTuringPi(t, dir, "tp.local", logger)
			if got := advAddrs(h); len(got) != 0 {
				t.Errorf("advertised %v", got)
			}
			ws := rec.Matching(slog.LevelWarn, "could not be read")
			if len(ws) != 1 || attr(ws[0], "path") != path || attr(ws[0], "err") == "" {
				t.Errorf("warn: %s", rec.Text())
			}
			if global.Len() != 0 {
				t.Errorf("the global log was written: %q", global.String())
			}
			if name != "unreadable" {
				return
			}
			// The same path, still a directory, cannot be written: the
			// change is logged at ERROR and still advertised.
			r := newTableResolver()
			r.set("tp.local", nil, "192.168.1.39")
			w := startWatch(t, h, r, logger)
			w.sync()
			if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.39"}) {
				t.Errorf("advertised %v", got)
			}
			es := rec.Matching(slog.LevelError, "could not be persisted")
			if len(es) == 0 || attr(es[0], "path") != path || attr(es[0], "err") == "" {
				t.Errorf("error: %s", rec.Text())
			}
		})
	}
}

// attachCounting attaches h to a fresh bus with an atomic rereg counter.
func attachCounting(t *testing.T, h *Host) (*nats.Conn, *atomic.Int32) {
	t.Helper()
	nc := startNATS(t)
	var n atomic.Int32
	if err := h.Attach(nc, func() { n.Add(1) }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Shutdown)
	return nc, &n
}

// TC-1300-09: a swap to an endpoint that does not resolve keeps the old set
// with the same WARN; once it resolves, the new set replaces it, is
// persisted and re-registers once; a deconfigure clears the advertisement
// and the file.
func TestWatchEndpoint_SwapAndDeconfigure_TC1300_09(t *testing.T) {
	dir := t.TempDir()
	logger, rec := logkittest.New()
	h, err := NewHost("n1", dir, "", Config{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	nc, rereg := attachCounting(t, h)
	r := newTableResolver()
	r.set("tp-x.local", nil, "192.168.1.9")
	w := startWatch(t, h, r, logger)
	configure := func(cmd proto.BMCConfigureCmd) {
		t.Helper()
		var ack proto.BMCConfigureAck
		request(t, nc, proto.BMCConfigureSubject("n1"), cmd, &ack)
		if !ack.OK {
			t.Fatalf("configure %s: %+v", cmd.Kind, ack)
		}
	}

	configure(tpSelection("tp-x.local"))
	w.sync()
	if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
		t.Fatalf("X: advertised %v", got)
	}

	// Swap to Y, which does not resolve.
	configure(tpSelection("tp-y.local"))
	w.sync()
	if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.9"}) {
		t.Errorf("Y unresolved: advertised %v, want X's set kept", got)
	}
	ws := rec.Matching(slog.LevelWarn, "could not be resolved")
	if len(ws) == 0 || attr(ws[len(ws)-1], "endpoint") != "tp-y.local" || !strings.Contains(attr(ws[len(ws)-1], "kept"), "192.168.1.9") {
		t.Errorf("warn: %s", rec.Text())
	}

	before := rereg.Load()
	r.set("tp-y.local", nil, "192.168.1.49")
	w.sync()
	if got := advAddrs(h); !slices.Equal(got, []string{"192.168.1.49"}) {
		t.Errorf("Y: advertised %v", got)
	}
	if p, _ := persisted(t, dir); p.Endpoint != "tp-y.local" || !slices.Equal(p.Addrs, []string{"192.168.1.49"}) {
		t.Errorf("persisted %+v", p)
	}
	if d := rereg.Load() - before; d != 1 {
		t.Errorf("rereg %d, want 1", d)
	}

	configure(proto.BMCConfigureCmd{Kind: BackendNone})
	if h.Advertisement() != nil {
		t.Error("deconfigured host still advertises")
	}
	if _, ok := persisted(t, dir); ok {
		t.Error("the persisted set survived a deconfigure")
	}
	w.sync()
	if _, ok := persisted(t, dir); ok {
		t.Error("the watch rewrote the set after a deconfigure")
	}
}

// TC-1300-10: every registered backend is classified. turingpi has a network
// endpoint and returns the host part with no port; bitscope and mock do not.
// A factory missing from this table fails the test, so a new backend (#930's
// deskpi) must declare whether it has one.
func TestNetworkEndpointClassification_TC1300_10(t *testing.T) {
	tp, err := NewTuringPiBackend(TuringPiOptions{Endpoint: "https://tp.local:8443", User: tpTestUser, Targets: map[string]int{"n2": 1}, Pin: testDevicePin})
	if err != nil {
		t.Fatal(err)
	}
	table := map[string]struct {
		backend  Backend
		endpoint string // "" for no network endpoint
	}{
		"turingpi": {tp, "tp.local"},
		"bitscope": {&BitScopeBackend{}, ""},
		"mock":     {&MockBackend{}, ""},
	}
	for _, name := range Names() {
		c, ok := table[name]
		if !ok {
			t.Errorf("backend %q is not classified: say whether it implements networkEndpoint", name)
			continue
		}
		ne, has := c.backend.(networkEndpoint)
		if has != (c.endpoint != "") {
			t.Errorf("%s: implements networkEndpoint = %v", name, has)
			continue
		}
		if has && ne.Endpoint() != c.endpoint {
			t.Errorf("%s: Endpoint() = %q, want %q", name, ne.Endpoint(), c.endpoint)
		}
		if c.backend.Name() != name {
			t.Errorf("table row %s holds backend %s", name, c.backend.Name())
		}
	}
	if len(table) != len(Names()) {
		t.Errorf("the table classifies %d backends, the registry has %d", len(table), len(Names()))
	}
}

// TC-1300-11: a host running BitScope never calls the resolver, at entry or
// on recheck, and advertises no endpoint addresses.
func TestWatchEndpoint_BitScopeHasNoSet_TC1300_11(t *testing.T) {
	h, err := NewHost("n1", t.TempDir(), "", Config{}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.backend = &BitScopeBackend{targets: map[string]bitscopeTarget{"n2": {}}}
	h.mu.Unlock()
	r := newTableResolver()
	w := startWatch(t, h, r, discardLog)
	w.sync()
	w.sync()
	if r.count() != 0 {
		t.Errorf("the resolver was called %d times", r.count())
	}
	adv := h.Advertisement()
	if adv == nil || len(adv.EndpointAddrs) != 0 {
		t.Errorf("advertisement %+v", adv)
	}
	w.stop()
	h.mu.Lock()
	h.backend = nil // the zero BitScope has no port to close
	h.mu.Unlock()
}

// TC-1300-12: resolveHost asks mDNS first for a .local name and falls back
// to the OS resolver; any other name goes straight to the OS resolver; the
// Turing Pi dialer, through the same helper, connects to the resolved
// address and keeps its legacy fallback line byte for byte; NewResolver's
// resolver logs a fallback through its injected logger with endpoint.
func TestResolveHost_TC1300_12(t *testing.T) {
	var order []string
	fake := func(mdnsIP string, mdnsErr error, osAddrs ...string) hostResolver {
		return hostResolver{
			mdns: func(name string, _ time.Duration) (string, error) {
				order = append(order, "mdns:"+name)
				return mdnsIP, mdnsErr
			},
			lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
				order = append(order, "os:"+host)
				if len(osAddrs) == 0 {
					return nil, errors.New("no such host")
				}
				var out []netip.Addr
				for _, s := range osAddrs {
					out = append(out, netip.MustParseAddr(s))
				}
				return out, nil
			},
			mdnsTimeout: time.Second,
		}
	}
	ctx := context.Background()

	order = nil
	got, mErr, err := fake("192.168.1.9", nil).resolveHost(ctx, "tp.local")
	if err != nil || mErr != nil || len(got) != 1 || got[0].String() != "192.168.1.9" || !slices.Equal(order, []string{"mdns:tp.local"}) {
		t.Errorf("mdns hit: %v %v %v order %v", got, mErr, err, order)
	}
	order = nil
	got, mErr, err = fake("", errors.New("mdns timeout"), "192.168.1.19").resolveHost(ctx, "tp.local")
	if err != nil || mErr == nil || len(got) != 1 || got[0].String() != "192.168.1.19" || !slices.Equal(order, []string{"mdns:tp.local", "os:tp.local"}) {
		t.Errorf("mdns fallback: %v %v %v order %v", got, mErr, err, order)
	}
	order = nil
	got, mErr, err = fake("192.168.1.9", nil, "192.168.1.29").resolveHost(ctx, "bmc.example.org")
	if err != nil || mErr != nil || len(got) != 1 || got[0].String() != "192.168.1.29" || !slices.Equal(order, []string{"os:bmc.example.org"}) {
		t.Errorf("dns name: %v %v %v order %v", got, mErr, err, order)
	}
	order = nil
	if got, _, err = fake("", nil).resolveHost(ctx, "192.0.2.7"); err != nil || got[0].String() != "192.0.2.7" || len(order) != 0 {
		t.Errorf("literal: %v %v order %v", got, err, order)
	}

	// The dialer connects to the address mDNS gave for the name.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }() // test listener
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close() // a connection is all the test needs
			accepted <- struct{}{}
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	c, err := fake("127.0.0.1", nil).dialContext(5*time.Second)(ctx, "tcp", "tp.local:"+port)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.Close() // test connection
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("the dialer did not reach the resolved address")
	}

	// The legacy line, byte for byte as on main.
	var global bytes.Buffer
	log.SetOutput(&global)
	flags := log.Flags()
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(os.Stderr); log.SetFlags(flags) })
	if c, err := fake("", errors.New("mdns: no answer"), "127.0.0.1").dialContext(5*time.Second)(ctx, "tcp", "tp.local:"+port); err == nil {
		_ = c.Close() // test connection
	}
	if want := "bmc: mDNS resolve tp.local failed (mdns: no answer); falling back to the OS resolver\n"; global.String() != want {
		t.Errorf("legacy line %q, want %q", global.String(), want)
	}

	// NewResolver's shape logs the fallback through its own logger.
	logger, rec := logkittest.New()
	res := resolver{hr: fake("", errors.New("mdns: no answer"), "192.168.1.19"), log: logger}
	if got, err := res.Resolve(ctx, "tp.local"); err != nil || len(got) != 1 {
		t.Errorf("Resolve: %v %v", got, err)
	}
	recs := rec.Matching(slog.LevelDebug, "mDNS did not resolve")
	if len(recs) != 1 || attr(recs[0], "endpoint") != "tp.local" || attr(recs[0], "err") == "" {
		t.Errorf("fallback record: %s", rec.Text())
	}
	if _, ok := NewResolver(logger).(resolver); !ok {
		t.Error("NewResolver does not return the shared resolver")
	}
}
