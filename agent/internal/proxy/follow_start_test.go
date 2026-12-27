//go:build unix

package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// adminRig is a fake Caddy admin API listening where RunCaddy expects the
// socket, in a 0700 directory this test's uid owns, beside a stub caddy.
type adminRig struct {
	dir   string
	sock  string
	admin *fakeAdmin
	bin   string
	mark  string
}

func newAdminRig(t *testing.T) *adminRig {
	t.Helper()
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "caddy", "admin.sock")
	if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	admin := newFakeAdmin()
	serveAdminSocketAt(t, sock, admin)
	bin, mark := stubCaddy(t, dir)
	return &adminRig{dir: dir, sock: sock, admin: admin, bin: bin, mark: mark}
}

// TC-1293-10: a Caddy restarted under RunCaddy holds no config, so an event
// with addresses unchanged since the previous Caddy accepted them still
// pushes, after the new Caddy's start push was rejected.
func TestFollow_TC1293_10_RestartedCaddyIsRepushed(t *testing.T) {
	g := newAdminRig(t)
	addrs := &nodeAddrs{tailnet: "100.64.0.9", lan: "192.0.2.2"}
	r := NewReconciler(NewLeafStore(t.TempDir()), g.sock, addrs.tailnetIP, addrs.lanIP)
	r.legacyAdmin = "" // no probe of a developer's own Caddy on localhost:2019
	logger, logs := logkittest.New()
	f := newAddressFollower(r, nil, logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { r.RunCaddy(ctx, g.bin); close(done) }()
	defer func() { cancel(); <-done }()

	pid := waitStubPID(t, g.mark)
	waitFor(t, stubWithin, "the first caddy's start push", func() bool { return g.admin.count() == 1 })
	f.check()
	wantCount(t, g.admin, 1, "an unchanged event while the first caddy holds the pair")

	// The caddy exits; its successor's start push is rejected.
	g.admin.setStatus(http.StatusInternalServerError)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, stubWithin, "a second stub caddy started by RunCaddy", func() bool {
		b, err := os.ReadFile(g.mark)
		return err == nil && strings.TrimSpace(string(b)) != strconv.Itoa(pid)
	})
	waitFor(t, stubWithin, "the second caddy's start push", func() bool { return g.admin.count() == 2 })

	g.admin.setStatus(http.StatusOK)
	f.check()

	wantCount(t, g.admin, 3, "an unchanged event after the restart")
	body, status := g.admin.load(2)
	if status != http.StatusOK {
		t.Errorf("the event's /load was answered %d, want 200", status)
	}
	wantListen(t, body, "tailnet", "100.64.0.9")
	wantListen(t, body, "lan", "192.0.2.2")
	if text := logs.Text(); strings.Contains(text, pushFailedMsg) {
		t.Errorf("the event's push logged a failure:\n%s", text)
	}
	stubPID := waitStubPID(t, g.mark)
	cancel()
	waitProcessGone(t, stubPID)
}

// failingWatcher is an AddressWatcher whose Subscribe fails.
type failingWatcher struct{ err error }

func (w failingWatcher) Subscribe(context.Context) (<-chan struct{}, error) { return nil, w.err }

// TC-1293-12: when Subscribe fails, StartNodeProxy logs ERROR and carries on:
// it returns the Reconciler, Caddy's start push lands, and a leaf-driven
// Reconcile still pushes.
func TestStartNodeProxy_TC1293_12_SubscribeFailureDoesNotBlock(t *testing.T) {
	g := newAdminRig(t)
	logger, logs := logkittest.New()
	cfg := startTestConfig(g.dir, g.bin, logger, &subscribeRecorder{})
	cfg.AdminSocket = g.sock
	cfg.AddressWatcher = failingWatcher{err: errors.New("netlink socket: operation not permitted")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := StartNodeProxy(ctx, proto.RoleCompute, cfg)
	if r == nil {
		t.Fatal("StartNodeProxy returned nil after Subscribe failed, want a reconciler")
	}
	pid := waitStubPID(t, g.mark)

	errs := logs.Matching(slog.LevelError, "proxy: not following node address changes")
	if len(errs) != 1 {
		t.Fatalf("got %d ERROR records, want 1:\n%s", len(errs), logs.Text())
	}
	if got, ok := logkittest.Attr(errs[0], "err"); !ok || got != "netlink socket: operation not permitted" {
		t.Errorf("ERROR err = %q (present %v), want the Subscribe error", got, ok)
	}
	waitFor(t, stubWithin, "caddy's start push", func() bool { return g.admin.count() == 1 })
	if err := r.Reconcile(); err != nil {
		t.Fatalf("leaf-driven Reconcile: %v", err)
	}
	wantCount(t, g.admin, 2, "after a leaf-driven Reconcile")

	cancel()
	waitProcessGone(t, pid)
}

// orderLog is one ordered record of what happened, shared by a watcher and
// the fake admin.
type orderLog struct {
	mu     sync.Mutex
	events []string
}

func (o *orderLog) add(e string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, e)
}

func (o *orderLog) get() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.events...)
}

// recordingWatcher logs "subscribe" when subscribed and never signals.
type recordingWatcher struct{ log *orderLog }

func (w recordingWatcher) Subscribe(ctx context.Context) (<-chan struct{}, error) {
	w.log.add("subscribe")
	return quietWatcher{}.Subscribe(ctx)
}

// TC-1293-20: StartNodeProxy subscribes before Caddy's first /load, so no
// address change between the first resolve and Caddy's bind goes unseen.
func TestStartNodeProxy_TC1293_20_SubscribesBeforeFirstLoad(t *testing.T) {
	g := newAdminRig(t)
	order := &orderLog{}
	g.admin.onLoad = func() { order.add("load") }
	logger, _ := logkittest.New()
	cfg := startTestConfig(g.dir, g.bin, logger, &subscribeRecorder{})
	cfg.AdminSocket = g.sock
	cfg.AddressWatcher = recordingWatcher{log: order}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if r := StartNodeProxy(ctx, proto.RoleCompute, cfg); r == nil {
		t.Fatal("StartNodeProxy on compute returned nil")
	}
	pid := waitStubPID(t, g.mark)
	// Wait on the order log itself: the admin counts a load before it runs
	// onLoad, so the count can be 1 while "load" is not in the log yet.
	waitFor(t, stubWithin, "caddy's start push", func() bool { return slices.Contains(order.get(), "load") })

	if got := order.get(); len(got) < 2 || got[0] != "subscribe" || got[1] != "load" {
		t.Errorf("order = %v, want subscribe before the first load", got)
	}
	cancel()
	waitProcessGone(t, pid)
}
