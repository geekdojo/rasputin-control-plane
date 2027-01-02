package bmc

// Moving the BMC host switches the old host off and keeps it barred from
// runner pools until it acknowledges (geekdojo/geekdojo-brain#1233,
// F-1233-73; Bryce, 2027-01-01: "keep the bmc host away from the github
// runners regardless of coordinator or job runner"). The bmc.configure job
// runs on the real jobs runner over an in-process bus; each node's agent is a
// subscriber the test switches on and off. Whether a node is barred is asked
// of the real *runnerpools.Holds, reading the setup store as main's
// bmcHostSetting does.

import (
	"context"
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

// The former host's coordinator sentence, word for word.
const ohCoordSentence = "Node %s is still switching off from being the cluster's BMC host, so the runner pool's coordinator cannot run on it yet."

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

// agents are the nodes' agents on the bus: a node with no entry is offline
// (no responders); one that refuses answers not-OK, as an agent whose saved
// configuration could not be removed does (F-1233-75).
type agents struct {
	t    *testing.T
	nc   *nats.Conn
	mu   sync.Mutex
	subs map[string]*nats.Subscription
	refs map[string]bool
	offs map[string]int
}

func newAgents(t *testing.T, nc *nats.Conn) *agents {
	return &agents{t: t, nc: nc, subs: map[string]*nats.Subscription{}, refs: map[string]bool{}, offs: map[string]int{}}
}

func (a *agents) online(node string, refuse bool) {
	a.t.Helper()
	a.mu.Lock()
	a.refs[node] = refuse
	_, on := a.subs[node]
	a.mu.Unlock()
	if on {
		return
	}
	sub, err := a.nc.Subscribe(proto.BMCConfigureSubject(node), func(m *nats.Msg) {
		var cmd proto.BMCConfigureCmd
		_ = json.Unmarshal(m.Data, &cmd)
		a.mu.Lock()
		refuse := a.refs[node]
		if cmd.Kind == "none" {
			a.offs[node]++
		}
		a.mu.Unlock()
		ack := proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash}
		if cmd.Kind == "none" && refuse {
			ack = proto.BMCConfigureAck{OK: false, Detail: "the BMC is off, but its saved configuration could not be removed: directory not empty"}
		}
		buf, _ := json.Marshal(ack)
		_ = m.Respond(buf)
	})
	if err != nil {
		a.t.Fatal(err)
	}
	if err := a.nc.Flush(); err != nil {
		a.t.Fatal(err)
	}
	a.mu.Lock()
	a.subs[node] = sub
	a.mu.Unlock()
	a.t.Cleanup(func() { _ = sub.Unsubscribe() })
}

func (a *agents) offline(node string) {
	a.t.Helper()
	a.mu.Lock()
	sub := a.subs[node]
	delete(a.subs, node)
	a.mu.Unlock()
	if sub != nil {
		_ = sub.Unsubscribe()
		_ = a.nc.Flush()
	}
}

func (a *agents) offCount(node string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.offs[node]
}

// ohRig is the bmc.configure job over a real setup store and the real holds,
// with nodes h1, h2 and h3 registered.
type ohRig struct {
	f      *fixture
	st     *setup.Store
	agents *agents
	holds  *runnerpools.Holds
	pr     *poolRig
	logs   *recLog
}

func newOHRig(t *testing.T) *ohRig {
	t.Helper()
	f := newFixture(t)
	inv := newInvStore(t)
	for _, id := range []string{"h1", "h2", "h3", "node-1"} {
		insertNode(t, f, inv, id)
	}
	st, _ := setupStoreAt(t)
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
	return &ohRig{f: f, st: st, agents: newAgents(t, f.nc), holds: holds, pr: pr, logs: logs}
}

// move runs a bmc.configure job making host the BMC host, and answers the
// finished job.
func (r *ohRig) move(t *testing.T, host string) *jobs.Job {
	t.Helper()
	j, err := r.pr.runner.Submit(r.f.ctx, "bmc.configure", ConfigureSpec{Kind: "mock", HostNodeID: host,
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

func (r *ohRig) former(t *testing.T) []string {
	t.Helper()
	l, err := FormerHosts(r.f.ctx, r.st)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(l)
	return l
}

// barred is the coordinator rule's sentence for node ("" when allowed).
func (r *ohRig) barred(t *testing.T, node string) string {
	t.Helper()
	s, err := r.holds.CoordinatorRefusal(r.f.ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (r *ohRig) host(t *testing.T) string {
	t.Helper()
	h, err := r.st.Get(r.f.ctx, setup.KeyBMCHostNode)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (r *ohRig) events() []string {
	r.logs.mu.Lock()
	defer r.logs.mu.Unlock()
	return slices.Clone(r.logs.recs)
}

// reconciler is the registration reconcile over this rig's store and bus,
// standing down while busy says so; a fresh one is what a restarted api
// starts with.
func (r *ohRig) reconciler(t *testing.T, busy func() bool) *reconciler {
	t.Helper()
	return &reconciler{st: r.st, nc: r.f.nc, mac: r.f.svc.cfg.MAC, log: slog.New(r.logs),
		busy:   func(context.Context) (bool, error) { return busy(), nil },
		submit: func(context.Context, string, any, string) error { return nil }}
}

func (r *ohRig) register(t *testing.T, rec *reconciler, node string) {
	t.Helper()
	subj, data := regMsg(t, node, nil)
	rec.onRegistered(subj, data)
}

func idle() bool { return false }

// TestF1233_BMCCoord_OldHostOnline (case 1): with the old host online, the
// move sends it the off as the job's last step; its OK ack takes it off the
// list, and it may run a coordinator again. The new host is barred.
func TestF1233_BMCCoord_OldHostOnline(t *testing.T) {
	r := newOHRig(t)
	r.agents.online("h1", false)
	r.agents.online("h2", false)
	if done := r.move(t, "h1"); done.Status != jobs.StatusSucceeded {
		t.Fatalf("first move: %s %q", done.Status, done.Error)
	}
	if n := r.agents.offCount("h1"); n != 0 {
		t.Errorf("the first host was sent %d offs", n)
	}
	done := r.move(t, "h2")
	if done.Status != jobs.StatusSucceeded {
		t.Fatalf("move: %s %q", done.Status, done.Error)
	}
	steps, _ := r.pr.jst.ListSteps(r.f.ctx, done.ID)
	if len(steps) != 5 || steps[4].Name != "switch_off_old_host" || steps[4].Status != jobs.StepSucceeded {
		t.Fatalf("steps %+v, want switch_off_old_host last and succeeded", steps)
	}
	if n := r.agents.offCount("h1"); n != 1 {
		t.Errorf("h1 was sent %d offs, want 1", n)
	}
	if n := r.agents.offCount("h2"); n != 0 {
		t.Errorf("the new host was sent %d offs", n)
	}
	if l := r.former(t); len(l) != 0 {
		t.Errorf("former hosts %q after the ack, want none", l)
	}
	if s := r.barred(t, "h1"); s != "" {
		t.Errorf("h1 still barred: %q", s)
	}
	if s := r.barred(t, "h2"); !strings.Contains(s, "is the cluster's BMC host") {
		t.Errorf("the new host: %q", s)
	}
	if ev := r.events(); !slices.Contains(ev, "INFO bmc.former_host_off") {
		t.Errorf("log %q, want INFO bmc.former_host_off", ev)
	}
}

// TestF1233_BMCCoord_OldHostOffline (case 2): with the old host offline the
// move still succeeds, with a WARN, and the old host stays barred with the
// former-host sentence. When it registers, the reconcile sends the off
// directly (no job), and its ack clears it.
func TestF1233_BMCCoord_OldHostOffline(t *testing.T) {
	r := newOHRig(t)
	r.agents.online("h1", false)
	r.agents.online("h2", false)
	r.move(t, "h1")
	r.agents.offline("h1")
	if done := r.move(t, "h2"); done.Status != jobs.StatusSucceeded {
		t.Fatalf("move with the old host offline: %s %q", done.Status, done.Error)
	}
	if ev := r.events(); !slices.Contains(ev, "WARN bmc.former_host_not_off") {
		t.Errorf("log %q, want WARN bmc.former_host_not_off", ev)
	}
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Fatalf("former hosts %q, want [h1]", l)
	}
	if got, want := r.barred(t, "h1"), fmt.Sprintf(ohCoordSentence, "h1"); got != want {
		t.Errorf("h1: %q, want %q", got, want)
	}
	jobsBefore, _ := r.pr.jst.ListJobs(r.f.ctx, 100)
	rec := r.reconciler(t, idle)
	r.agents.online("h1", false)
	r.register(t, rec, "h1")
	if n := r.agents.offCount("h1"); n != 1 {
		t.Errorf("h1 was sent %d offs on registering, want 1", n)
	}
	if l := r.former(t); len(l) != 0 {
		t.Errorf("former hosts %q after the ack", l)
	}
	if s := r.barred(t, "h1"); s != "" {
		t.Errorf("h1 still barred: %q", s)
	}
	if after, _ := r.pr.jst.ListJobs(r.f.ctx, 100); len(after) != len(jobsBefore) {
		t.Errorf("the reconcile submitted %d jobs; the off goes over the bus", len(after)-len(jobsBefore))
	}
	// The off is never sent to the recorded host, even when it registers.
	r.register(t, rec, "h2")
	if n := r.agents.offCount("h2"); n != 0 {
		t.Errorf("the recorded host was sent %d offs", n)
	}
}

// TestF1233_BMCCoord_OldHostUnreadableList (case 3, the BMC change): a
// former-host list that cannot be parsed refuses the move at validate with
// the fixed sentence (ERROR), pushes nothing and leaves the host as it was;
// the coordinator rule refuses on it too, and the reconcile sends nothing.
// The board rule and job eligibility are proven in
// runnerpools/bmc_coordinator_1233_test.go.
func TestF1233_BMCCoord_OldHostUnreadableList(t *testing.T) {
	r := newOHRig(t)
	r.agents.online("h1", false)
	r.agents.online("h2", false)
	r.move(t, "h1")
	if err := r.st.Set(r.f.ctx, KeyFormerHosts, "not json"); err != nil {
		t.Fatal(err)
	}
	if _, err := FormerHosts(r.f.ctx, r.st); err == nil {
		t.Fatal("FormerHosts read an unparsable list as a list")
	}
	done := r.move(t, "h2")
	if done.Status != jobs.StatusFailed || done.Error != MsgHostMoveUnread {
		t.Fatalf("move: %s %q, want failed with %q", done.Status, done.Error, MsgHostMoveUnread)
	}
	if ev := r.events(); !slices.Contains(ev, "ERROR bmc.host_move_unread") {
		t.Errorf("log %q, want ERROR bmc.host_move_unread", ev)
	}
	if h := r.host(t); h != "h1" {
		t.Errorf("the BMC host became %q", h)
	}
	if _, err := r.holds.CoordinatorRefusal(r.f.ctx, "h3"); err == nil {
		t.Error("the coordinator rule allowed a node with the list unreadable")
	}
	rec := r.reconciler(t, idle)
	r.register(t, rec, "h1")
	if n := r.agents.offCount("h1"); n != 0 {
		t.Errorf("the reconcile sent %d offs with the list unreadable", n)
	}
	if ev := r.events(); !slices.Contains(ev, "ERROR bmc.former_hosts_unread") {
		t.Errorf("log %q, want ERROR bmc.former_hosts_unread", ev)
	}
}

// TestF1233_BMCCoord_OldHostMoveBack (case 4): moving back to a former host
// still on the list takes it off the list, and it is barred as the current
// BMC host; the host it replaced goes on the list. The off is not sent to the
// host the BMC moved back to.
func TestF1233_BMCCoord_OldHostMoveBack(t *testing.T) {
	r := newOHRig(t)
	r.agents.online("h1", false)
	r.agents.online("h2", false)
	r.move(t, "h1")
	r.agents.offline("h1")
	r.move(t, "h2")
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Fatalf("former hosts %q, want [h1]", l)
	}
	r.agents.online("h1", false)
	r.agents.offline("h2")
	if done := r.move(t, "h1"); done.Status != jobs.StatusSucceeded {
		t.Fatalf("move back: %s %q", done.Status, done.Error)
	}
	if n := r.agents.offCount("h1"); n != 0 {
		t.Errorf("the host moved back to was sent %d offs", n)
	}
	if l := r.former(t); !slices.Equal(l, []string{"h2"}) {
		t.Errorf("former hosts %q, want [h2]", l)
	}
	if got, want := r.barred(t, "h1"), "Node h1 is the cluster's BMC host, so the runner pool's coordinator cannot run on it."; got != want {
		t.Errorf("h1: %q, want %q", got, want)
	}
	if got, want := r.barred(t, "h2"), fmt.Sprintf(ohCoordSentence, "h2"); got != want {
		t.Errorf("h2: %q, want %q", got, want)
	}
}

// TestF1233_BMCCoord_OldHostTwoMovesOffline (case 5): two moves in a row with
// both old hosts offline leave both barred; each comes off the list only on
// its own ack, and one that refuses stays.
func TestF1233_BMCCoord_OldHostTwoMovesOffline(t *testing.T) {
	r := newOHRig(t)
	r.agents.online("h1", false)
	r.move(t, "h1")
	r.agents.offline("h1")
	r.agents.online("h2", false)
	r.move(t, "h2")
	r.agents.offline("h2")
	r.agents.online("h3", false)
	if done := r.move(t, "h3"); done.Status != jobs.StatusSucceeded {
		t.Fatalf("second move: %s %q", done.Status, done.Error)
	}
	if l := r.former(t); !slices.Equal(l, []string{"h1", "h2"}) {
		t.Fatalf("former hosts %q, want [h1 h2]", l)
	}
	for _, n := range []string{"h1", "h2"} {
		if got, want := r.barred(t, n), fmt.Sprintf(ohCoordSentence, n); got != want {
			t.Errorf("%s: %q, want %q", n, got, want)
		}
	}
	rec := r.reconciler(t, idle)
	r.agents.online("h2", true) // refuses: its saved configuration stays
	r.register(t, rec, "h2")
	if l := r.former(t); !slices.Equal(l, []string{"h1", "h2"}) {
		t.Errorf("former hosts %q after h2 refused, want [h1 h2]", l)
	}
	r.agents.online("h1", false)
	r.register(t, rec, "h1")
	if l := r.former(t); !slices.Equal(l, []string{"h2"}) {
		t.Errorf("former hosts %q after h1's ack, want [h2]", l)
	}
	if s := r.barred(t, "h1"); s != "" {
		t.Errorf("h1 still barred: %q", s)
	}
	if got, want := r.barred(t, "h2"), fmt.Sprintf(ohCoordSentence, "h2"); got != want {
		t.Errorf("h2 after its refusal: %q, want %q", got, want)
	}
	// A refusing agent re-registers after every off; the reconcile sends it
	// at most one a minute rather than looping.
	r.register(t, rec, "h2")
	if n := r.agents.offCount("h2"); n != 1 {
		t.Errorf("h2 was sent %d offs, want 1 within the minute", n)
	}
}

// TestF1233_BMCCoord_OldHostRestartBetweenRecordAndOff (case 6): an api that
// stops after record and before the off (jobs.Runner.Recover fails the job)
// still sends it: a fresh reconcile reads the persisted list when the old
// host registers. While a configure job is in flight it stands down.
func TestF1233_BMCCoord_OldHostRestartBetweenRecordAndOff(t *testing.T) {
	r := newOHRig(t)
	r.agents.online("h1", false)
	r.agents.online("h2", false)
	r.move(t, "h1")
	// The record step runs and the process stops before switch_off_old_host.
	spec := ConfigureSpec{Kind: "mock", HostNodeID: "h2", Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}
	if _, err := configureRecord(r.st)(stepCtx(r.f.ctx, r.f.nc, spec)); err != nil {
		t.Fatal(err)
	}
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Fatalf("former hosts %q after record, want [h1]", l)
	}
	if n := r.agents.offCount("h1"); n != 0 {
		t.Fatalf("h1 sent %d offs before the restart", n)
	}
	busy := true
	rec := r.reconciler(t, func() bool { return busy })
	r.register(t, rec, "h1")
	if n := r.agents.offCount("h1"); n != 0 {
		t.Errorf("the reconcile sent %d offs while a configure job was in flight", n)
	}
	busy = false
	r.register(t, rec, "h1")
	if n := r.agents.offCount("h1"); n != 1 {
		t.Errorf("h1 was sent %d offs after the restart, want 1", n)
	}
	if l := r.former(t); len(l) != 0 {
		t.Errorf("former hosts %q after the ack", l)
	}
}

// TestF1233_BMCCoord_OldHostRefusesStaysBarred (case 8, the api side): an old
// host whose agent answers not-OK to the off, as one whose saved
// configuration could not be removed does, stays on the list and barred; the
// job still succeeds, with a WARN.
func TestF1233_BMCCoord_OldHostRefusesStaysBarred(t *testing.T) {
	r := newOHRig(t)
	r.agents.online("h1", true)
	r.agents.online("h2", false)
	r.move(t, "h1")
	if done := r.move(t, "h2"); done.Status != jobs.StatusSucceeded {
		t.Fatalf("move: %s %q", done.Status, done.Error)
	}
	if n := r.agents.offCount("h1"); n != 1 {
		t.Errorf("h1 was sent %d offs, want 1", n)
	}
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Errorf("former hosts %q, want [h1]", l)
	}
	if got, want := r.barred(t, "h1"), fmt.Sprintf(ohCoordSentence, "h1"); got != want {
		t.Errorf("h1: %q, want %q", got, want)
	}
	if ev := r.events(); !slices.Contains(ev, "WARN bmc.former_host_not_off") {
		t.Errorf("log %q, want WARN bmc.former_host_not_off", ev)
	}
}

// FormerHosts is the list's one parser: unset is empty, a list is read back,
// and a store that cannot be read is an error, never an empty list.
func TestF1233_BMCCoord_OldHostFormerHostsParser(t *testing.T) {
	ctx := context.Background()
	st, _ := setupStoreAt(t)
	if l, err := FormerHosts(ctx, st); l != nil || err != nil {
		t.Errorf("unset: %q, %v", l, err)
	}
	if err := recordHostMove(ctx, st, "a", "b"); err != nil {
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
	if err := recordHostMove(ctx, st, "b", "c"); err == nil {
		t.Error("a move with the list unreadable wrote nothing and answered nil")
	}
}

// liveBMC is the registration metadata of an agent running an active BMC
// backend, as publishRegistered sends it.
func liveBMC(pinned bool) map[string]any {
	m := map[string]any{proto.MetadataBMCTargets: []string{"node-1"}}
	if pinned {
		m[proto.MetadataBMCConfigPinned] = true
	}
	return m
}

// fakeClock is the reconcile's rate-limit clock, moved by the test.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// clocked is the rig's reconciler on a fake clock.
func (r *ohRig) clocked(t *testing.T) (*reconciler, *fakeClock) {
	t.Helper()
	c := &fakeClock{t: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	rec := r.reconciler(t, idle)
	rec.now = c.now
	return rec, c
}

func (r *ohRig) registerMeta(t *testing.T, rec *reconciler, node string, meta map[string]any) {
	t.Helper()
	subj, data := regMsg(t, node, meta)
	rec.onRegistered(subj, data)
}

// recordSettings writes the BMC settings as an earlier release left them,
// with no former-host list.
func (r *ohRig) recordSettings(t *testing.T, kind, host string) {
	t.Helper()
	for k, v := range map[string]string{setup.KeyBMCBackend: kind, setup.KeyBMCHostNode: host} {
		if err := r.st.Set(r.f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
}

// TestF1233_BMCCoord_OldHostUpgradeLiveBackend (review new-3): under an
// earlier release the host moved from h1 to h2 and h1 kept its backend; the
// list does not exist. After the upgrade both register with a live backend.
// h1 is listed and barred, is sent the off, and is allowed again only after
// its OK ack; h2, the recorded host, is neither listed nor sent the off.
func TestF1233_BMCCoord_OldHostUpgradeLiveBackend(t *testing.T) {
	r := newOHRig(t)
	r.recordSettings(t, "mock", "h2")
	r.agents.online("h1", true) // its first answer is not OK
	r.agents.online("h2", false)
	rec, clock := r.clocked(t)
	r.registerMeta(t, rec, "h2", liveBMC(false))
	r.registerMeta(t, rec, "h1", liveBMC(false))
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Fatalf("former hosts %q, want [h1]", l)
	}
	if got, want := r.barred(t, "h1"), fmt.Sprintf(ohCoordSentence, "h1"); got != want {
		t.Errorf("h1 before its ack: %q, want %q", got, want)
	}
	if n := r.agents.offCount("h1"); n != 1 {
		t.Errorf("h1 was sent %d offs, want 1", n)
	}
	if ev := r.events(); !slices.Contains(ev, "WARN bmc.live_backend_barred") {
		t.Errorf("log %q, want WARN bmc.live_backend_barred", ev)
	}
	r.agents.online("h1", false)
	clock.add(61 * time.Second)
	r.registerMeta(t, rec, "h1", nil) // the off's re-registration advertises nothing
	if n := r.agents.offCount("h1"); n != 2 {
		t.Errorf("h1 was sent %d offs, want 2", n)
	}
	if l := r.former(t); len(l) != 0 {
		t.Errorf("former hosts %q after the ack, want none", l)
	}
	if s := r.barred(t, "h1"); s != "" {
		t.Errorf("h1 still barred after its ack: %q", s)
	}
	if n := r.agents.offCount("h2"); n != 0 {
		t.Errorf("the recorded host was sent %d offs", n)
	}
}

// A node that advertises no BMC backend is not listed, and is sent nothing.
func TestF1233_BMCCoord_OldHostNoBMCNotListed(t *testing.T) {
	r := newOHRig(t)
	r.recordSettings(t, "mock", "h2")
	r.agents.online("h3", false)
	rec, _ := r.clocked(t)
	r.registerMeta(t, rec, "h3", nil)
	r.registerMeta(t, rec, "h3", map[string]any{proto.MetadataBMCTargets: []string{}})
	if l := r.former(t); len(l) != 0 {
		t.Errorf("former hosts %q, want none", l)
	}
	if n := r.agents.offCount("h3"); n != 0 {
		t.Errorf("h3 was sent %d offs", n)
	}
	if s := r.barred(t, "h3"); s != "" {
		t.Errorf("h3 barred: %q", s)
	}
}

// With no host or no backend recorded (a rebuilt control plane, or BMC
// switched off), a node with a live backend is barred and sent no off: it may
// run the cluster's only power control.
func TestF1233_BMCCoord_OldHostLiveBackendNoHostRecorded(t *testing.T) {
	for _, c := range []struct{ name, kind, host string }{
		{"nothing recorded", "", ""},
		{"no backend", "", "h2"},
		{"no host", "mock", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newOHRig(t)
			r.recordSettings(t, c.kind, c.host)
			r.agents.online("h1", false)
			rec, _ := r.clocked(t)
			r.registerMeta(t, rec, "h1", liveBMC(false))
			if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
				t.Errorf("former hosts %q, want [h1]", l)
			}
			if n := r.agents.offCount("h1"); n != 0 {
				t.Errorf("h1 was sent %d offs, want none", n)
			}
		})
	}
}

// A pinned node with a live backend that is not the host is barred, is sent
// no off, and a later registration sends none either.
func TestF1233_BMCCoord_OldHostPinnedBarredNoOff(t *testing.T) {
	r := newOHRig(t)
	r.recordSettings(t, "mock", "h2")
	r.agents.online("h1", false)
	rec, clock := r.clocked(t)
	r.registerMeta(t, rec, "h1", liveBMC(true))
	clock.add(2 * time.Minute)
	r.registerMeta(t, rec, "h1", liveBMC(true))
	if l := r.former(t); !slices.Equal(l, []string{"h1"}) {
		t.Errorf("former hosts %q, want [h1]", l)
	}
	if got, want := r.barred(t, "h1"), fmt.Sprintf(ohCoordSentence, "h1"); got != want {
		t.Errorf("h1: %q, want %q", got, want)
	}
	if n := r.agents.offCount("h1"); n != 0 {
		t.Errorf("the pinned node was sent %d offs, want none", n)
	}
}

// With the list or the settings unreadable, a live backend is sent no off,
// and the failure is logged at ERROR.
func TestF1233_BMCCoord_OldHostLiveBackendUnreadable(t *testing.T) {
	t.Run("list", func(t *testing.T) {
		r := newOHRig(t)
		r.recordSettings(t, "mock", "h2")
		if err := r.st.Set(r.f.ctx, KeyFormerHosts, "not json"); err != nil {
			t.Fatal(err)
		}
		r.agents.online("h1", false)
		rec, _ := r.clocked(t)
		r.registerMeta(t, rec, "h1", liveBMC(false))
		if n := r.agents.offCount("h1"); n != 0 {
			t.Errorf("h1 was sent %d offs with the list unreadable", n)
		}
		if ev := r.events(); !slices.Contains(ev, "ERROR bmc.former_hosts_unread") {
			t.Errorf("log %q, want ERROR bmc.former_hosts_unread", ev)
		}
	})
	t.Run("settings", func(t *testing.T) {
		r := newOHRig(t)
		r.recordSettings(t, "mock", "h2")
		r.agents.online("h1", false)
		rec, _ := r.clocked(t)
		if err := r.st.Close(); err != nil {
			t.Fatal(err)
		}
		r.registerMeta(t, rec, "h1", liveBMC(false))
		if n := r.agents.offCount("h1"); n != 0 {
			t.Errorf("h1 was sent %d offs with the settings unreadable", n)
		}
		if ev := r.events(); !slices.Contains(ev, "ERROR bmc.former_hosts_unread") {
			t.Errorf("log %q, want ERROR bmc.former_hosts_unread", ev)
		}
	})
}

// The rate limit holds a re-send back for one minute and lets it through
// after, on the reconcile's clock.
func TestF1233_BMCCoord_OldHostRateLimitExpires(t *testing.T) {
	r := newOHRig(t)
	r.recordSettings(t, "mock", "h2")
	if err := recordHostMove(r.f.ctx, r.st, "h1", "h2"); err != nil {
		t.Fatal(err)
	}
	r.agents.online("h1", true) // refuses every off
	rec, clock := r.clocked(t)
	r.register(t, rec, "h1")
	clock.add(59 * time.Second)
	r.register(t, rec, "h1")
	if n := r.agents.offCount("h1"); n != 1 {
		t.Fatalf("h1 was sent %d offs within the minute, want 1", n)
	}
	clock.add(2 * time.Second)
	r.register(t, rec, "h1")
	if n := r.agents.offCount("h1"); n != 2 {
		t.Errorf("h1 was sent %d offs after the minute, want 2", n)
	}
}

// TestF1233_BMCCoord_OldHostResendAfterSubscribe (review new-2): once
// subscribed, the reconcile sends the off to every listed node under the same
// rules: never to the recorded host, not while a configure job is in flight,
// and not with no backend recorded. StartReconcile does it by itself.
func TestF1233_BMCCoord_OldHostResendAfterSubscribe(t *testing.T) {
	listed := func(t *testing.T, r *ohRig) {
		t.Helper()
		if err := r.st.Set(r.f.ctx, KeyFormerHosts, `["h1","h2","h3"]`); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"h1", "h2", "h3"} {
			r.agents.online(n, false)
		}
	}
	t.Run("rules", func(t *testing.T) {
		r := newOHRig(t)
		r.recordSettings(t, "mock", "h2")
		listed(t, r)
		busy := true
		rec := r.reconciler(t, func() bool { return busy })
		rec.switchOffListed()
		for _, n := range []string{"h1", "h3"} {
			if c := r.agents.offCount(n); c != 0 {
				t.Errorf("%s was sent %d offs while a configure job was in flight", n, c)
			}
		}
		busy = false
		rec.switchOffListed()
		for _, n := range []string{"h1", "h3"} {
			if c := r.agents.offCount(n); c != 1 {
				t.Errorf("%s was sent %d offs, want 1", n, c)
			}
		}
		if c := r.agents.offCount("h2"); c != 0 {
			t.Errorf("the recorded host was sent %d offs", c)
		}
		if l := r.former(t); !slices.Equal(l, []string{"h2"}) {
			t.Errorf("former hosts %q, want [h2]", l)
		}
	})
	t.Run("no backend", func(t *testing.T) {
		r := newOHRig(t)
		r.recordSettings(t, "", "h2")
		listed(t, r)
		r.reconciler(t, idle).switchOffListed()
		for _, n := range []string{"h1", "h2", "h3"} {
			if c := r.agents.offCount(n); c != 0 {
				t.Errorf("%s was sent %d offs with no backend recorded", n, c)
			}
		}
	})
	t.Run("StartReconcile", func(t *testing.T) {
		r := newOHRig(t)
		r.recordSettings(t, "mock", "h2")
		if err := recordHostMove(r.f.ctx, r.st, "h1", "h2"); err != nil {
			t.Fatal(err)
		}
		r.agents.online("h1", false)
		unsub, err := StartReconcile(r.f.nc, r.st, func(context.Context) (bool, error) { return false, nil },
			func(context.Context, string, any, string) error { return nil }, slog.New(r.logs), r.f.svc.cfg.MAC)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(unsub)
		deadline := time.Now().Add(5 * time.Second)
		for !slices.Contains(r.events(), "INFO bmc.former_host_off") {
			if time.Now().After(deadline) {
				t.Fatalf("no off confirmed within 5s of subscribing; log %q, offs %d", r.events(), r.agents.offCount("h1"))
			}
			time.Sleep(10 * time.Millisecond)
		}
		if l := r.former(t); len(l) != 0 {
			t.Errorf("former hosts %q after the ack", l)
		}
	})
}
