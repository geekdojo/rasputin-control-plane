package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

const (
	changedMsg    = "proxy: node addresses changed; config pushed"
	pushFailedMsg = "proxy: config push after an address change failed"
)

// fakeAdmin stands in for Caddy's admin API: GET /config/ answers (so
// reconcileWhenReady proceeds), and every POST /load is recorded and answered
// with the status set at the time.
type fakeAdmin struct {
	mu       sync.Mutex
	status   int
	loads    [][]byte
	statuses []int
	// onLoad, when set, runs for each /load before it is answered.
	onLoad func()
}

func newFakeAdmin() *fakeAdmin { return &fakeAdmin{status: http.StatusOK} }

func (a *fakeAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/config/":
		_, _ = io.WriteString(w, "null")
	case r.Method == http.MethodPost && r.URL.Path == "/load":
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		status := a.status
		a.loads = append(a.loads, body)
		a.statuses = append(a.statuses, status)
		onLoad := a.onLoad
		a.mu.Unlock()
		if onLoad != nil {
			onLoad()
		}
		w.WriteHeader(status)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (a *fakeAdmin) setStatus(s int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status = s
}

func (a *fakeAdmin) setOnLoad(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onLoad = f
}

func (a *fakeAdmin) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.loads)
}

// load returns the i-th /load body and the status it was answered with.
func (a *fakeAdmin) load(i int) ([]byte, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loads[i], a.statuses[i]
}

func (a *fakeAdmin) last() []byte {
	b, _ := a.load(a.count() - 1)
	return b
}

// nodeAddrs is a controllable pair of address resolvers.
type nodeAddrs struct {
	mu           sync.Mutex
	tailnet, lan string
}

func (n *nodeAddrs) set(tailnet, lan string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tailnet, n.lan = tailnet, lan
}

func (n *nodeAddrs) tailnetIP() string { n.mu.Lock(); defer n.mu.Unlock(); return n.tailnet }
func (n *nodeAddrs) lanIP() string     { n.mu.Lock(); defer n.mu.Unlock(); return n.lan }

// followRig is a Reconciler on a fake admin socket with controllable
// resolvers, and a follower whose check is one address event.
type followRig struct {
	admin *fakeAdmin
	addrs *nodeAddrs
	r     *Reconciler
	f     *addressFollower
	logs  *logkittest.Recorder
}

func newFollowRig(t *testing.T, tailnet, lan string) *followRig {
	t.Helper()
	admin := newFakeAdmin()
	sock := serveAdminSocket(t, admin)
	return newFollowRigAt(t, sock, admin, tailnet, lan)
}

func newFollowRigAt(t *testing.T, sock string, admin *fakeAdmin, tailnet, lan string) *followRig {
	t.Helper()
	addrs := &nodeAddrs{tailnet: tailnet, lan: lan}
	store := NewLeafStore(t.TempDir())
	if err := store.Write("a1", []byte("C"), []byte("K"), RouteMeta{
		TailnetFQDN: "vault.home1.internal", LANFQDN: "vault.lan.home1.internal", UpstreamPort: 8080,
	}); err != nil {
		t.Fatal(err)
	}
	r := NewReconciler(store, sock, addrs.tailnetIP, addrs.lanIP)
	logger, logs := logkittest.New()
	return &followRig{admin: admin, addrs: addrs, r: r, f: newAddressFollower(r, nil, logger), logs: logs}
}

// recordPair pushes the current pair through Reconcile, as a Caddy start does,
// so it is recorded.
func (g *followRig) recordPair(t *testing.T) {
	t.Helper()
	if err := g.r.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
}

// event is one address signal, handled to completion.
func (g *followRig) event() { g.f.check() }

func (g *followRig) recorded() (ok bool, tailnet, lan string) {
	g.r.mu.Lock()
	defer g.r.mu.Unlock()
	return g.r.recorded, g.r.recTailnet, g.r.recLAN
}

// servedListens returns each HTTP server's listen addresses in a pushed config.
func servedListens(t *testing.T, body []byte) map[string][]string {
	t.Helper()
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Listen []string `json:"listen"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatalf("pushed config is not JSON: %v", err)
	}
	out := map[string][]string{}
	for name, s := range cfg.Apps.HTTP.Servers {
		out[name] = s.Listen
	}
	return out
}

// wantListen fails unless server listens on exactly ip:443, or, with ip "",
// is absent.
func wantListen(t *testing.T, body []byte, server, ip string) {
	t.Helper()
	got, ok := servedListens(t, body)[server]
	if ip == "" {
		if ok {
			t.Errorf("server %q present listening on %v, want no %q server", server, got, server)
		}
		return
	}
	if want := ip + ":" + strconv.Itoa(certPort); len(got) != 1 || got[0] != want {
		t.Errorf("server %q listens on %v (present %v), want [%s]", server, got, ok, want)
	}
}

func wantCount(t *testing.T, a *fakeAdmin, want int, when string) {
	t.Helper()
	if got := a.count(); got != want {
		t.Fatalf("%s: %d /load requests, want %d", when, got, want)
	}
}

// TC-1293-01: the tailnet address arrives after the first push; one event
// pushes once, with the tailnet server on the new address.
func TestFollow_TC1293_01_AddressArrives(t *testing.T) {
	g := newFollowRig(t, "", "192.0.2.2")
	g.recordPair(t)
	wantListen(t, g.admin.last(), "tailnet", "")

	g.addrs.set("100.64.0.9", "192.0.2.2")
	g.event()

	wantCount(t, g.admin, 2, "after the event")
	wantListen(t, g.admin.last(), "tailnet", "100.64.0.9")
	wantListen(t, g.admin.last(), "lan", "192.0.2.2")
}

// TC-1293-02: the tailnet address changes; one push, on the new address only.
func TestFollow_TC1293_02_AddressChanges(t *testing.T) {
	g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
	g.recordPair(t)

	g.addrs.set("100.64.0.10", "192.0.2.2")
	g.event()

	wantCount(t, g.admin, 2, "after the event")
	wantListen(t, g.admin.last(), "tailnet", "100.64.0.10")
	for _, ls := range servedListens(t, g.admin.last()) {
		for _, l := range ls {
			if l == "100.64.0.9:443" {
				t.Errorf("a server still listens on the old address %s", l)
			}
		}
	}
}

// TC-1293-03: the tailnet address goes away; one push, with no tailnet
// server and the lan server unchanged.
func TestFollow_TC1293_03_AddressGoesAway(t *testing.T) {
	g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
	g.recordPair(t)

	g.addrs.set("", "192.0.2.2")
	g.event()

	wantCount(t, g.admin, 2, "after the event")
	wantListen(t, g.admin.last(), "tailnet", "")
	wantListen(t, g.admin.last(), "lan", "192.0.2.2")
}

// TC-1293-04: the LAN address changes (a new DHCP lease); one push, the lan
// server on the new address and tailnet unchanged.
func TestFollow_TC1293_04_LANChanges(t *testing.T) {
	g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
	g.recordPair(t)

	g.addrs.set("100.64.0.9", "198.51.100.2")
	g.event()

	wantCount(t, g.admin, 2, "after the event")
	wantListen(t, g.admin.last(), "lan", "198.51.100.2")
	wantListen(t, g.admin.last(), "tailnet", "100.64.0.9")
}

// TC-1293-05: the LAN address goes away and comes back as another; two
// pushes, the first with no lan server, the second on the new address.
func TestFollow_TC1293_05_LANGoneAndBack(t *testing.T) {
	g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
	g.recordPair(t)

	g.addrs.set("100.64.0.9", "")
	g.event()
	g.addrs.set("100.64.0.9", "192.0.2.7")
	g.event()

	wantCount(t, g.admin, 3, "after both events")
	first, _ := g.admin.load(1)
	wantListen(t, first, "lan", "")
	wantListen(t, g.admin.last(), "lan", "192.0.2.7")
}

// TC-1293-06: an event with unchanged addresses pushes nothing and logs no
// change; of three events with one change between the first and second, only
// the change pushes.
func TestFollow_TC1293_06_UnchangedPushesNothing(t *testing.T) {
	t.Run("one unchanged event", func(t *testing.T) {
		g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
		g.recordPair(t)

		g.event()

		wantCount(t, g.admin, 1, "after an unchanged event")
		if recs := g.logs.Matching(slog.LevelInfo, changedMsg); len(recs) != 0 {
			t.Errorf("an unchanged event logged %d %q records, want none", len(recs), changedMsg)
		}
	})
	t.Run("three events, one change", func(t *testing.T) {
		g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
		g.recordPair(t)

		g.event()
		g.addrs.set("100.64.0.10", "192.0.2.2")
		g.event()
		g.event()

		wantCount(t, g.admin, 2, "after three events with one change")
	})
}

// TC-1293-07: a failed Caddy-start push records nothing, so the next event
// pushes even though the addresses have not changed since; and an event while
// the admin socket is not listening WARNs, records nothing, and the next event
// once it listens pushes.
func TestFollow_TC1293_07_FailedFirstPushDoesNotDisableFollowing(t *testing.T) {
	t.Run("caddy-start push rejected", func(t *testing.T) {
		g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
		g.admin.setStatus(http.StatusInternalServerError)
		if err := g.r.Reconcile(); err == nil {
			t.Fatal("Reconcile against a 500 succeeded, want an error")
		}
		if ok, _, _ := g.recorded(); ok {
			t.Fatal("a rejected push recorded its pair")
		}

		g.admin.setStatus(http.StatusOK)
		g.event()

		wantCount(t, g.admin, 2, "after the event")
		if _, status := g.admin.load(1); status != http.StatusOK {
			t.Errorf("the event's /load was answered %d, want 200", status)
		}
		if ok, tn, lan := g.recorded(); !ok || tn != "100.64.0.9" || lan != "192.0.2.2" {
			t.Errorf("recorded = %v %q %q, want the pushed pair", ok, tn, lan)
		}
	})
	t.Run("admin socket not listening yet", func(t *testing.T) {
		sock := filepath.Join(shortTempDir(t), "admin.sock")
		admin := newFakeAdmin()
		g := newFollowRigAt(t, sock, admin, "100.64.0.9", "192.0.2.2")

		g.event()

		warns := g.logs.Matching(slog.LevelWarn, pushFailedMsg)
		if len(warns) != 1 {
			t.Fatalf("got %d WARN %q records, want 1:\n%s", len(warns), pushFailedMsg, g.logs.Text())
		}
		for key, want := range map[string]string{"tailnet": "100.64.0.9", "lan": "192.0.2.2"} {
			if got, ok := logkittest.Attr(warns[0], key); !ok || got != want {
				t.Errorf("WARN %s = %q (present %v), want %q", key, got, ok, want)
			}
		}
		if got, ok := logkittest.Attr(warns[0], "err"); !ok || got == "" {
			t.Errorf("WARN err = %q (present %v), want the push error", got, ok)
		}
		if ok, _, _ := g.recorded(); ok {
			t.Fatal("a failed push recorded its pair")
		}

		serveAdminSocketAt(t, sock, admin)
		g.event()

		wantCount(t, admin, 1, "after the event once the socket listens")
		if ok, _, _ := g.recorded(); !ok {
			t.Error("the successful push did not record its pair")
		}
	})
}

// TC-1293-08: a push after a change that Caddy rejects is retried by the next
// event with the same new addresses; WARN after the first, INFO with the old
// and new values after the second.
func TestFollow_TC1293_08_FailedPushIsRetried(t *testing.T) {
	g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
	g.recordPair(t)

	g.addrs.set("100.64.0.10", "192.0.2.2")
	g.admin.setStatus(http.StatusInternalServerError)
	g.event()
	warns := g.logs.Matching(slog.LevelWarn, pushFailedMsg)
	if len(warns) != 1 {
		t.Fatalf("got %d WARN %q records after the rejected push, want 1:\n%s", len(warns), pushFailedMsg, g.logs.Text())
	}
	for key, want := range map[string]string{"tailnet": "100.64.0.10", "lan": "192.0.2.2"} {
		if got, ok := logkittest.Attr(warns[0], key); !ok || got != want {
			t.Errorf("WARN %s = %q (present %v), want %q", key, got, ok, want)
		}
	}
	if got, ok := logkittest.Attr(warns[0], "err"); !ok || got == "" {
		t.Errorf("WARN err = %q (present %v), want the push error", got, ok)
	}

	g.admin.setStatus(http.StatusOK)
	g.event()

	wantCount(t, g.admin, 3, "after the retry")
	for i := 1; i <= 2; i++ {
		body, _ := g.admin.load(i)
		wantListen(t, body, "tailnet", "100.64.0.10")
	}
	infos := g.logs.Matching(slog.LevelInfo, changedMsg)
	if len(infos) != 1 {
		t.Fatalf("got %d INFO %q records, want 1:\n%s", len(infos), changedMsg, g.logs.Text())
	}
	for key, want := range map[string]string{
		"tailnet_from": "100.64.0.9", "tailnet_to": "100.64.0.10",
		"lan_from": "192.0.2.2", "lan_to": "192.0.2.2",
	} {
		if got, ok := logkittest.Attr(infos[0], key); !ok || got != want {
			t.Errorf("INFO %s = %q (present %v), want %q", key, got, ok, want)
		}
	}
}

// TC-1293-09: a leaf-driven Reconcile records the pair, so an event with the
// same addresses pushes nothing.
func TestFollow_TC1293_09_LeafReconcileRecords(t *testing.T) {
	g := newFollowRig(t, "100.64.0.9", "192.0.2.2")
	if ok, _, _ := g.recorded(); ok {
		t.Fatal("a new Reconciler has a recorded pair")
	}

	g.recordPair(t) // the leaf handler's reconcile
	g.event()

	wantCount(t, g.admin, 1, "the leaf's push and then an unchanged event")
}

// TC-1293-11: Reconcile from many goroutines alongside follower checks, with
// the resolvers flipping between two pairs, is race-free and settles on the
// last pair: the last /load holds it and it is what is recorded.
func TestFollow_TC1293_11_ConcurrentPushesSettle(t *testing.T) {
	g := newFollowRig(t, "100.64.0.1", "192.0.2.1")
	var onB atomic.Bool
	flip := func() {
		if onB.Load() {
			g.addrs.set("100.64.0.2", "192.0.2.2")
		} else {
			g.addrs.set("100.64.0.1", "192.0.2.1")
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = g.r.Reconcile()
			}
		}()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for j := 0; j < 20; j++ {
			g.event()
		}
	}()
	go func() {
		defer wg.Done()
		for j := 0; j < 40; j++ {
			onB.Store(j%2 == 0)
			flip()
		}
	}()
	wg.Wait()

	onB.Store(true)
	flip()
	g.event()

	wantListen(t, g.admin.last(), "tailnet", "100.64.0.2")
	wantListen(t, g.admin.last(), "lan", "192.0.2.2")
	if ok, tn, lan := g.recorded(); !ok || tn != "100.64.0.2" || lan != "192.0.2.2" {
		t.Errorf("recorded = %v %q %q, want pair B (100.64.0.2, 192.0.2.2)", ok, tn, lan)
	}
}

// The follower checks once per signal and returns when the channel closes.
func TestAddressFollower_RunChecksPerSignalUntilClosed(t *testing.T) {
	g := newFollowRig(t, "", "192.0.2.2")
	g.recordPair(t)
	changes := make(chan struct{})
	logger, _ := logkittest.New()
	f := newAddressFollower(g.r, changes, logger)
	done := make(chan struct{})
	go func() { f.run(); close(done) }()

	pushed := make(chan struct{}, 2)
	g.admin.setOnLoad(func() { pushed <- struct{}{} })

	g.addrs.set("100.64.0.9", "192.0.2.2")
	changes <- struct{}{}
	// The send returns when the signal is received, before the check reads the
	// addresses. Its push proves it has read them; changing them any earlier
	// lets the first check see the second change, and then one push is right.
	select {
	case <-pushed:
	case <-time.After(10 * time.Second):
		t.Fatal("the first changed signal pushed nothing")
	}
	g.addrs.set("100.64.0.10", "192.0.2.2")
	changes <- struct{}{} // accepted only once the first check has finished
	close(changes)
	<-done

	wantCount(t, g.admin, 3, "after two changed signals")
	wantListen(t, g.admin.last(), "tailnet", "100.64.0.10")
}

// TC-1293-13 (g): the watcher's OnStop logs one ERROR carrying the error.
func TestNetlinkAddressWatcher_TC1293_13_EndedLogsError(t *testing.T) {
	logger, logs := logkittest.New()
	w := NewNetlinkAddressWatcher(logger)

	w.ended(errors.New("netlink receive: bad file descriptor"))

	recs := logs.Records()
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1:\n%s", len(recs), logs.Text())
	}
	const msg = "proxy: address subscription ended; address changes are no longer followed"
	if recs[0].Level != slog.LevelError || recs[0].Message != msg {
		t.Errorf("record = %s %q, want ERROR %q", recs[0].Level, recs[0].Message, msg)
	}
	if got, ok := logkittest.Attr(recs[0], "err"); !ok || got != "netlink receive: bad file descriptor" {
		t.Errorf("ERROR err = %q (present %v), want the error", got, ok)
	}
}

// quietWatcher is an AddressWatcher that never signals; its channel closes
// when ctx ends.
type quietWatcher struct{}

func (quietWatcher) Subscribe(ctx context.Context) (<-chan struct{}, error) {
	ch := make(chan struct{})
	context.AfterFunc(ctx, func() { close(ch) })
	return ch, nil
}
