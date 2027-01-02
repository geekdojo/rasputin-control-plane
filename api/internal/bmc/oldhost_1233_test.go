package bmc

// A node that has ever been the BMC host, or that registers running a BMC
// backend while not the recorded host, is barred from runner pools for good,
// and nothing is sent to it (geekdojo/geekdojo-brain#1233, F-1233-73,
// F-1233-78; Bryce, 2027-01-01: "keep the bmc host away from the github
// runners regardless of coordinator or job runner"; "go with the cheaper
// version"). The bmc.configure job runs on the real jobs runner over an
// in-process bus; each node's agent is a subscriber that counts what it is
// sent. Whether a node is barred is asked of the real *runnerpools.Holds,
// reading the setup store as main's bmcHostSetting does. The board rule and
// job eligibility over the same list are proven in
// runnerpools/bmc_coordinator_1233_test.go, and through the production
// wiring in api/cmd/rasputin-api/bmc_oldhost_1233_test.go.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// The coordinator rule's sentences, word for word: a listed node, and the
// current BMC host.
const (
	fhSentence     = "Node %s has been the cluster's BMC host or runs a BMC, so runner-pool work cannot run on it."
	fhHostSentence = "Node %s is the cluster's BMC host, so the runner pool's coordinator cannot run on it."
)

// storeHost reads the BMC host and the former hosts from the setup store, as
// main's bmcHostSetting does.
type storeHost struct{ st *setup.Store }

func (s storeHost) Host(ctx context.Context) (string, error) {
	return s.st.Get(ctx, setup.KeyBMCHostNode)
}
func (s storeHost) FormerHosts(ctx context.Context) ([]string, error) { return FormerHosts(ctx, s.st) }

// freeStops answers every board free.
type freeStops struct{}

func (freeStops) StopJobs(context.Context, string, string) (runnerpools.StopOutcome, error) {
	return runnerpools.StopOutcome{Freed: true}, nil
}

// agents are the nodes' agents on the bus. Each acks every configure
// command and counts every message it is sent.
type agents struct {
	t    *testing.T
	nc   *nats.Conn
	mu   sync.Mutex
	sent map[string]int
}

func newAgents(t *testing.T, nc *nats.Conn, nodes ...string) *agents {
	t.Helper()
	a := &agents{t: t, nc: nc, sent: map[string]int{}}
	for _, node := range nodes {
		sub, err := nc.Subscribe(proto.BMCConfigureSubject(node), func(m *nats.Msg) {
			var cmd proto.BMCConfigureCmd
			_ = json.Unmarshal(m.Data, &cmd)
			a.mu.Lock()
			a.sent[node]++
			a.mu.Unlock()
			buf, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash})
			_ = m.Respond(buf)
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sub.Unsubscribe() })
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *agents) count(node string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sent[node]
}

// fhRig is the bmc.configure job over a real setup store and the real holds,
// with nodes h1, h2 and h3 registered and online.
type fhRig struct {
	f      *fixture
	st     *setup.Store
	stPath string
	agents *agents
	holds  *runnerpools.Holds
	pr     *poolRig
	logs   *recLog
}

func newFHRig(t *testing.T) *fhRig {
	t.Helper()
	f := newFixture(t)
	inv := newInvStore(t)
	for _, id := range []string{"h1", "h2", "h3", "node-1"} {
		insertNode(t, f, inv, id)
	}
	st, stPath := setupStoreAt(t)
	pr := realHolds(t, f.nc)
	store, err := runnerpools.OpenStore(f.ctx, filepath.Join(t.TempDir(), "pools.db"), time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	holds, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: holdDeps{}, BMC: storeHost{st}, Grant: holdDeps{},
		Stop: freeStops{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	logs := &recLog{}
	pr.runner.Register(ConfigureWorkflow(f.svc, inv, st, NewSessionManager(f.svc), nil, holds, slog.New(logs)))
	return &fhRig{f: f, st: st, stPath: stPath, agents: newAgents(t, f.nc, "h1", "h2", "h3"), holds: holds, pr: pr, logs: logs}
}

// configure runs a bmc.configure job of kind on host, and answers the
// finished job.
func (r *fhRig) configure(t *testing.T, kind, host string) *jobs.Job {
	t.Helper()
	j, err := r.pr.runner.Submit(r.f.ctx, "bmc.configure", ConfigureSpec{Kind: kind, HostNodeID: host,
		Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	r.pr.runner.Wait()
	done, err := r.pr.jst.GetJob(r.f.ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	return done
}

// move makes host the BMC host and fails the test unless the job succeeded.
func (r *fhRig) move(t *testing.T, host string) {
	t.Helper()
	if done := r.configure(t, "mock", host); done.Status != jobs.StatusSucceeded {
		t.Fatalf("move to %s: %s %q", host, done.Status, done.Error)
	}
}

func (r *fhRig) former(t *testing.T) []string {
	t.Helper()
	l, err := FormerHosts(r.f.ctx, r.st)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(l)
	return l
}

// barred is the coordinator rule's sentence for node ("" when allowed).
func (r *fhRig) barred(t *testing.T, node string) string {
	t.Helper()
	s, err := r.holds.CoordinatorRefusal(r.f.ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *fhRig) host(t *testing.T) string {
	t.Helper()
	h, err := r.st.Get(r.f.ctx, setup.KeyBMCHostNode)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (r *fhRig) events() []string {
	r.logs.mu.Lock()
	defer r.logs.mu.Unlock()
	return slices.Clone(r.logs.recs)
}

// reconciler is the registration reconcile over this rig's store, standing
// down while busy says so.
func (r *fhRig) reconciler(busy func() bool) *reconciler {
	return &reconciler{st: r.st, mac: r.f.svc.cfg.MAC, log: slog.New(r.logs),
		busy:   func(context.Context) (bool, error) { return busy(), nil },
		submit: func(context.Context, string, any, string) error { return nil }}
}

func (r *fhRig) register(t *testing.T, rec *reconciler, node string, meta map[string]any) {
	t.Helper()
	subj, data := regMsg(t, node, meta)
	rec.onRegistered(subj, data)
}

// recordSettings writes the BMC settings as an earlier release left them,
// with no former-host list.
func (r *fhRig) recordSettings(t *testing.T, kind, host string) {
	t.Helper()
	for k, v := range map[string]string{setup.KeyBMCBackend: kind, setup.KeyBMCHostNode: host} {
		if err := r.st.Set(r.f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
}

// liveBMC is the registration metadata of an agent running an active BMC
// backend, as publishRegistered sends it.
func liveBMC() map[string]any { return map[string]any{proto.MetadataBMCTargets: []string{"node-1"}} }

func idle() bool { return false }

// inFlight is busy while a bmc.configure job is queued or running.
func inFlight() bool { return true }

// noWrite is a record step that writes nothing past the list.
func noWrite() error { return nil }

// midJobAgent is node's agent for one move: sent the push, it first
// registers advertising a live BMC backend through rec, as the agent does
// before it answers (agent/internal/bmc/host.go), then answers reply(cmd).
func (r *fhRig) midJobAgent(t *testing.T, rec *reconciler, node string, reply func(proto.BMCConfigureCmd) []byte) {
	t.Helper()
	subj, data := regMsg(t, node, liveBMC())
	sub, err := r.f.nc.Subscribe(proto.BMCConfigureSubject(node), func(m *nats.Msg) {
		var cmd proto.BMCConfigureCmd
		_ = json.Unmarshal(m.Data, &cmd)
		rec.onRegistered(subj, data)
		_ = m.Respond(reply(cmd))
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := r.f.nc.Flush(); err != nil {
		t.Fatal(err)
	}
}

// TestF1233_BMCCoord_FormerHostMoveListsOldHost (case 1): moving the BMC host
// from h1 to h2 lists h1, and h1 is refused as the coordinator's node with
// the former-host sentence. The job is the four steps of main, and after h1's
// own tenure nothing more is sent to it. The new host is barred as the host.
func TestF1233_BMCCoord_FormerHostMoveListsOldHost(t *testing.T) {
	r := newFHRig(t)
	r.move(t, "h1")
	before := r.agents.count("h1")
	done := r.configure(t, "mock", "h2")
	if done.Status != jobs.StatusSucceeded {
		t.Fatalf("move: %s %q", done.Status, done.Error)
	}
	steps, _ := r.pr.jst.ListSteps(r.f.ctx, done.ID)
	if len(steps) != 4 || steps[3].Name != "record" {
		t.Fatalf("steps %+v, want validate, stop_ci_job, push, record", steps)
	}
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Fatalf("former hosts %q, want [h1]", l)
	}
	if n := r.agents.count("h1") - before; n != 0 {
		t.Errorf("h1 was sent %d messages by the move, want none", n)
	}
	if got, want := r.barred(t, "h1"), fmt.Sprintf(fhSentence, "h1"); got != want {
		t.Errorf("h1: %q, want %q", got, want)
	}
	if got, want := r.barred(t, "h2"), fmt.Sprintf(fhHostSentence, "h2"); got != want {
		t.Errorf("h2: %q, want %q", got, want)
	}
	if got := r.barred(t, "h3"); got != "" {
		t.Errorf("h3, never a host: %q", got)
	}
}

// TestF1233_BMCCoord_FormerHostTwoMoves (case 2): two moves in a row list
// both old hosts, and each is refused; neither is sent anything after its
// tenure.
func TestF1233_BMCCoord_FormerHostTwoMoves(t *testing.T) {
	r := newFHRig(t)
	r.move(t, "h1")
	r.move(t, "h2")
	sent := map[string]int{"h1": r.agents.count("h1"), "h2": r.agents.count("h2")}
	r.move(t, "h3")
	if l := r.former(t); !slices.Equal(l, []string{"h1", "h2"}) {
		t.Fatalf("former hosts %q, want [h1 h2]", l)
	}
	for _, n := range []string{"h1", "h2"} {
		if got, want := r.barred(t, n), fmt.Sprintf(fhSentence, n); got != want {
			t.Errorf("%s: %q, want %q", n, got, want)
		}
	}
	if r.agents.count("h1") != sent["h1"] || r.agents.count("h2") != sent["h2"] {
		t.Errorf("the second move sent h1 %d and h2 %d messages, want none",
			r.agents.count("h1")-sent["h1"], r.agents.count("h2")-sent["h2"])
	}
}

// TestF1233_BMCCoord_FormerHostMoveBack (case 3): moving the host back to a
// listed node takes it off the list, and it is refused as the current BMC
// host; the host it replaced goes on the list.
func TestF1233_BMCCoord_FormerHostMoveBack(t *testing.T) {
	r := newFHRig(t)
	r.move(t, "h1")
	r.move(t, "h2")
	r.move(t, "h1")
	if l := r.former(t); !slices.Equal(l, []string{"h2"}) {
		t.Errorf("former hosts %q, want [h2]", l)
	}
	if got, want := r.barred(t, "h1"), fmt.Sprintf(fhHostSentence, "h1"); got != want {
		t.Errorf("h1: %q, want %q", got, want)
	}
	if got, want := r.barred(t, "h2"), fmt.Sprintf(fhSentence, "h2"); got != want {
		t.Errorf("h2: %q, want %q", got, want)
	}
}

// TestF1233_BMCCoord_FormerHostBMCOffKeepsHostBarred (case 4): switching the
// BMC off (kind none) leaves the recorded host recorded and barred, and
// changes no list. Switching it back on elsewhere lists that host.
func TestF1233_BMCCoord_FormerHostBMCOffKeepsHostBarred(t *testing.T) {
	r := newFHRig(t)
	r.move(t, "h1")
	if done := r.configure(t, "none", "h1"); done.Status != jobs.StatusSucceeded {
		t.Fatalf("BMC off: %s %q", done.Status, done.Error)
	}
	if h := r.host(t); h != "h1" {
		t.Errorf("the recorded host after the off is %q, want h1", h)
	}
	if got, want := r.barred(t, "h1"), fmt.Sprintf(fhHostSentence, "h1"); got != want {
		t.Errorf("h1 with the BMC off: %q, want %q", got, want)
	}
	if l := r.former(t); len(l) != 0 {
		t.Errorf("former hosts %q after the off, want none", l)
	}
	r.move(t, "h2")
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Errorf("former hosts %q after switching on at h2, want [h1]", l)
	}
}

// TestF1233_BMCCoord_FormerHostLiveBackendListed (case 5): a node that
// registers advertising a live BMC backend and is not the recorded host is
// listed, with a WARN, and sent nothing, also when no host is recorded (a
// cluster upgraded from an earlier release). A node with no BMC, or the
// recorded host, is not listed. A bmc.configure job in flight does not stop
// the listing (F-1233-83): a move that fails after the agent applied it
// leaves the new host listed, and a move that succeeds takes it off again.
func TestF1233_BMCCoord_FormerHostLiveBackendListed(t *testing.T) {
	for _, c := range []struct{ name, kind, host string }{
		{"host recorded", "mock", "h2"},
		{"nothing recorded", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newFHRig(t)
			r.recordSettings(t, c.kind, c.host)
			rec := r.reconciler(idle)
			r.register(t, rec, "h1", liveBMC())
			r.register(t, rec, "h3", nil)
			r.register(t, rec, "h3", map[string]any{proto.MetadataBMCTargets: []string{}})
			if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
				t.Errorf("former hosts %q, want [h1]", l)
			}
			if got, want := r.barred(t, "h1"), fmt.Sprintf(fhSentence, "h1"); got != want {
				t.Errorf("h1: %q, want %q", got, want)
			}
			if got := r.barred(t, "h3"); got != "" {
				t.Errorf("h3, no BMC: %q", got)
			}
			if ev := r.events(); !slices.Contains(ev, "WARN bmc.live_backend_barred") {
				t.Errorf("log %q, want WARN bmc.live_backend_barred", ev)
			}
			if n := r.agents.count("h1"); n != 0 {
				t.Errorf("h1 was sent %d messages, want none", n)
			}
		})
	}
	t.Run("the recorded host", func(t *testing.T) {
		r := newFHRig(t)
		r.recordSettings(t, "mock", "h2")
		r.register(t, r.reconciler(idle), "h2", liveBMC())
		if l := r.former(t); len(l) != 0 {
			t.Errorf("former hosts %q, want none", l)
		}
	})
	// F-1233-83: the new host's agent registers advertising the BMC before it
	// answers the push, while the job is in flight (busy answers true).
	t.Run("a move that fails after the agent applied it", func(t *testing.T) {
		r := newFHRig(t)
		r.move(t, "h1")
		r.midJobAgent(t, r.reconciler(inFlight), "node-1", func(proto.BMCConfigureCmd) []byte { return []byte("garbage") })
		done := r.configure(t, "mock", "node-1")
		if done.Status != jobs.StatusFailed || !strings.Contains(done.Error, "decode ack") {
			t.Fatalf("move: %s %q, want failed on the ack", done.Status, done.Error)
		}
		if h := r.host(t); h != "h1" {
			t.Errorf("the BMC host became %q, want h1", h)
		}
		if l := r.former(t); !slices.Equal(l, []string{"node-1"}) {
			t.Errorf("former hosts %q, want [node-1]", l)
		}
		if got, want := r.barred(t, "node-1"), fmt.Sprintf(fhSentence, "node-1"); got != want {
			t.Errorf("node-1: %q, want %q", got, want)
		}
	})
	t.Run("a move that succeeds with the new host registering mid-job", func(t *testing.T) {
		r := newFHRig(t)
		r.move(t, "h1")
		r.midJobAgent(t, r.reconciler(inFlight), "node-1", func(cmd proto.BMCConfigureCmd) []byte {
			buf, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash})
			return buf
		})
		if done := r.configure(t, "mock", "node-1"); done.Status != jobs.StatusSucceeded {
			t.Fatalf("move: %s %q", done.Status, done.Error)
		}
		if ev := r.events(); !slices.Contains(ev, "WARN bmc.live_backend_barred") {
			t.Errorf("log %q: the mid-job registration was not listed", ev)
		}
		if h := r.host(t); h != "node-1" {
			t.Errorf("the BMC host is %q, want node-1", h)
		}
		if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
			t.Errorf("former hosts %q, want [h1]", l)
		}
		if got, want := r.barred(t, "node-1"), fmt.Sprintf(fhHostSentence, "node-1"); got != want {
			t.Errorf("node-1: %q, want %q", got, want)
		}
	})
}

// failWrites makes every write of key to the rig's setup store fail, with a
// trigger on the settings table the store writes through.
func (r *fhRig) failWrites(t *testing.T, key string) {
	t.Helper()
	db, err := sql.Open("sqlite", r.stPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, op := range []string{"INSERT", "UPDATE"} {
		q := fmt.Sprintf(`CREATE TRIGGER fail_%s BEFORE %s ON settings WHEN NEW.key='%s' BEGIN SELECT RAISE(ABORT,'injected'); END`,
			strings.ToLower(op), op, key)
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// TestF1233_BMCCoord_FormerHostRecordWriteFails (F-1233-83): the new host's
// agent registers advertising the BMC mid-job and acks the push, then the
// record step's write of the backend, or of the host, fails. The job fails,
// the recorded host stays h1, and node-1, which runs the backend, stays
// listed and is refused as the coordinator's node with the former-host
// sentence: the record step takes the new host off the list only once the
// host is written.
func TestF1233_BMCCoord_FormerHostRecordWriteFails(t *testing.T) {
	for _, key := range []string{setup.KeyBMCBackend, setup.KeyBMCHostNode} {
		t.Run(key, func(t *testing.T) {
			r := newFHRig(t)
			r.move(t, "h1")
			r.failWrites(t, key)
			r.midJobAgent(t, r.reconciler(inFlight), "node-1", func(cmd proto.BMCConfigureCmd) []byte {
				buf, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash})
				return buf
			})
			done := r.configure(t, "mock", "node-1")
			if done.Status != jobs.StatusFailed || !strings.Contains(done.Error, "injected") {
				t.Fatalf("move: %s %q, want failed on the %s write", done.Status, done.Error, key)
			}
			if ev := r.events(); !slices.Contains(ev, "WARN bmc.live_backend_barred") {
				t.Errorf("log %q: the mid-job registration was not listed", ev)
			}
			if h := r.host(t); h != "h1" {
				t.Errorf("the BMC host became %q, want h1", h)
			}
			if l := r.former(t); !slices.Contains(l, "node-1") {
				t.Errorf("former hosts %q, want node-1 listed", l)
			}
			if got, want := r.barred(t, "node-1"), fmt.Sprintf(fhSentence, "node-1"); got != want {
				t.Errorf("node-1: %q, want %q", got, want)
			}
		})
	}
}

// TestF1233_BMCCoord_FormerHostUnreadableList (case 6, the BMC side): a
// former-host list that cannot be parsed refuses a move at validate with the
// fixed sentence (ERROR), pushes nothing and leaves the host as it was; the
// coordinator rule answers an error, never "allowed"; a registration with a
// live backend logs ERROR and sends nothing. The board rule, the candidates
// and job eligibility are proven in runnerpools/bmc_coordinator_1233_test.go,
// the install in api/bmc_coordinator_1233_test.go.
func TestF1233_BMCCoord_FormerHostUnreadableList(t *testing.T) {
	r := newFHRig(t)
	r.move(t, "h1")
	if err := r.st.Set(r.f.ctx, KeyFormerHosts, "not json"); err != nil {
		t.Fatal(err)
	}
	if _, err := FormerHosts(r.f.ctx, r.st); err == nil {
		t.Fatal("FormerHosts read an unparsable list as a list")
	}
	done := r.configure(t, "mock", "h2")
	if done.Status != jobs.StatusFailed || done.Error != MsgHostMoveUnread {
		t.Fatalf("move: %s %q, want failed with %q", done.Status, done.Error, MsgHostMoveUnread)
	}
	if ev := r.events(); !slices.Contains(ev, "ERROR bmc.host_move_unread") {
		t.Errorf("log %q, want ERROR bmc.host_move_unread", ev)
	}
	if h := r.host(t); h != "h1" {
		t.Errorf("the BMC host became %q", h)
	}
	if n := r.agents.count("h2"); n != 0 {
		t.Errorf("h2 was sent %d messages by a refused move", n)
	}
	if _, err := r.holds.CoordinatorRefusal(r.f.ctx, "h3"); err == nil {
		t.Error("the coordinator rule allowed a node with the list unreadable")
	}
	r.register(t, r.reconciler(idle), "h3", liveBMC())
	if ev := r.events(); !slices.Contains(ev, "ERROR bmc.former_hosts_unread") {
		t.Errorf("log %q, want ERROR bmc.former_hosts_unread", ev)
	}
	if n := r.agents.count("h3"); n != 0 {
		t.Errorf("h3 was sent %d messages", n)
	}
}

// TestF1233_BMCCoord_FormerHostParser: FormerHosts is the list's one parser:
// unset is empty, a list is read back, and a store that cannot be read is an
// error, never an empty list; a move then writes nothing and answers the
// error.
func TestF1233_BMCCoord_FormerHostParser(t *testing.T) {
	ctx := context.Background()
	st, _ := setupStoreAt(t)
	if l, err := FormerHosts(ctx, st); l != nil || err != nil {
		t.Errorf("unset: %q, %v", l, err)
	}
	if err := recordHostMove(ctx, st, "a", "b", noWrite); err != nil {
		t.Fatal(err)
	}
	if l, err := FormerHosts(ctx, st); !slices.Equal(l, []string{"a"}) || err != nil {
		t.Errorf("after a move: %q, %v", l, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := FormerHosts(ctx, st); err == nil {
		t.Error("a closed store read as a list")
	}
	if err := recordHostMove(ctx, st, "b", "c", noWrite); err == nil {
		t.Error("a move with the list unreadable wrote nothing and answered nil")
	}
}
