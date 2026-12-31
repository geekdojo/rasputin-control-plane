package roster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/alerts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// tc25 is TC-1299-25's inventory: cp, fw, the offline c4 and the online
// computes c1 (current), c2 (another roster), c3 (none) and c5 (an agent
// below the verb). It returns the built fingerprint c1 reports.
func tc25(t *testing.T) (*fakeNodes, string) {
	t.Helper()
	nodes := newFakeNodes(
		node("cp", proto.RoleControlPlane, "192.168.1.2", newAgent, proto.StatusOnline, nil),
		node("fw", proto.RoleFirewall, "192.168.1.1", newAgent, proto.StatusOnline, nil),
		node("c1", proto.RoleCompute, "192.168.1.21", newAgent, proto.StatusOnline, nil),
		node("c2", proto.RoleCompute, "192.168.1.22", newAgent, proto.StatusOnline,
			map[string]any{proto.MetadataClusterRoster: "0000"}),
		node("c3", proto.RoleCompute, "192.168.1.23", newAgent, proto.StatusOnline, nil),
		node("c4", proto.RoleCompute, "192.168.1.24", newAgent, proto.StatusOffline, nil),
		node("c5", proto.RoleCompute, "192.168.1.25", oldAgent, proto.StatusOnline, nil),
	)
	log, _ := newLog()
	b, err := mustService(t, nodes, nil, nil, &fakeSubmitter{}, log).b.build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes.setMeta("c1", proto.MetadataClusterRoster, b.Fingerprint)
	return nodes, b.Fingerprint
}

// TC-1299-25: an event pass sends only to online computes whose reported
// roster differs, skips an old agent with an info line naming it and the
// minimum version, and never sends to the current or the offline compute.
func TestConverge_EventPass_TC1299_25(t *testing.T) {
	nodes, fp := tc25(t)
	log, logs := newLog()
	s := mustService(t, nodes, nil, nil, &fakeSubmitter{}, log)
	req := &fakeRequester{answer: okAck}
	res, err := s.Converge(context.Background(), req, ModeEvent)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.sends(); !slices.Equal(got, []string{"c2", "c3"}) {
		t.Errorf("sent to %v, want c2 and c3", got)
	}
	if res.Fingerprint != fp || !slices.Equal(res.Delivered, []string{"c2", "c3"}) || !slices.Equal(res.Current, []string{"c1"}) ||
		!slices.Equal(res.OldAgent, []string{"c5"}) || res.Offline != 1 || len(res.Failed) != 0 {
		t.Errorf("result = %+v", res)
	}
	floor, _ := proto.VerbMinAgentVersion(proto.RosterInstallVerb)
	if !strings.Contains(logs.String(), "level=INFO") || !strings.Contains(logs.String(), "node=c5") || !strings.Contains(logs.String(), "min_version="+floor) {
		t.Errorf("no info line for c5:\n%s", logs)
	}
}

// TC-1299-25: each of added, online, updated and removed submits one
// event-mode pass; a stale event submits nothing.
func TestSubscribe_EachEventTriggers_TC1299_25(t *testing.T) {
	nodes, _ := tc25(t)
	log, _ := newLog()
	sub := &fakeSubmitter{ch: make(chan string, 16)}
	s := mustService(t, nodes, nil, nil, sub, log)
	nc := startNATS(t)
	ctx := context.Background()
	if _, err := s.Subscribe(ctx, nc); err != nil {
		t.Fatal(err)
	}
	publish := func(change proto.InventoryChangeType) {
		t.Helper()
		b, _ := json.Marshal(proto.InventoryChangeEvt{Change: change, Node: proto.Node{ID: "x"}})
		if err := nc.Publish(proto.InventoryChangedSubject("x", string(change)), b); err != nil {
			t.Fatal(err)
		}
	}
	for i, change := range []proto.InventoryChangeType{proto.InventoryAdded, proto.InventoryOnline, proto.InventoryUpdated, proto.InventoryRemoved} {
		// A stale event first: had it triggered, the event after it would
		// set the rerun bit and onTerminal would submit a second pass.
		publish(proto.InventoryStale)
		publish(change)
		var id string
		select {
		case id = <-sub.ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s submitted nothing", change)
		}
		s.onTerminal(ctx, id, true, "")
		if sub.count() != i+1 {
			t.Fatalf("after %s: %d passes, want %d", change, sub.count(), i+1)
		}
	}
	for _, sp := range sub.specs {
		if sp.Mode != ModeEvent {
			t.Errorf("submitted mode %q", sp.Mode)
		}
	}
	if err := nc.Publish(proto.InventoryChangedSubject("x", "added"), []byte("{bad")); err != nil {
		t.Fatal(err)
	}
	_ = nc.Flush()
}

// TC-1299-25: ten events during an in-flight pass give exactly one further
// pass; an event on which every compute reports the built roster submits
// nothing; two nodes added within one pass both reach the next pass's roster.
func TestTrigger_BurstAndCurrent_TC1299_25(t *testing.T) {
	nodes, fp := tc25(t)
	log, _ := newLog()
	sub := &fakeSubmitter{}
	s := mustService(t, nodes, nil, nil, sub, log)
	ctx := context.Background()
	s.Trigger(ctx)
	if sub.count() != 1 {
		t.Fatalf("first event: %d passes", sub.count())
	}
	nodes.put(node("c8", proto.RoleCompute, "192.168.1.28", newAgent, proto.StatusOffline, nil))
	nodes.put(node("c9", proto.RoleCompute, "192.168.1.29", newAgent, proto.StatusOffline, nil))
	for i := 0; i < 10; i++ {
		s.Trigger(ctx)
	}
	if sub.count() != 1 {
		t.Fatalf("burst during the pass submitted %d", sub.count()-1)
	}
	s.onTerminal(ctx, "a-refresh-job", true, "") // not the event pass: no effect
	if sub.count() != 1 {
		t.Fatal("a refresh pass's end ended the event pass")
	}
	s.onTerminal(ctx, "job-a", true, "")
	if sub.count() != 2 {
		t.Fatalf("after the burst: %d passes, want 2", sub.count())
	}
	req := &fakeRequester{answer: okAck}
	if _, err := s.Converge(ctx, req, ModeEvent); err != nil {
		t.Fatal(err)
	}
	entries, err := proto.ParseRosterFile(req.files["c2"])
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range entries {
		ids = append(ids, e.NodeID)
	}
	if !slices.Contains(ids, "c8") || !slices.Contains(ids, "c9") {
		t.Errorf("next pass's roster lists %v, want c8 and c9", ids)
	}
	s.onTerminal(ctx, "job-b", true, "")

	// Everyone current: nothing is submitted.
	nodes2, _ := tc25(t)
	nodes2.setMeta("c2", proto.MetadataClusterRoster, fp)
	nodes2.setMeta("c3", proto.MetadataClusterRoster, fp)
	sub2 := &fakeSubmitter{}
	s2 := mustService(t, nodes2, nil, nil, sub2, log)
	s2.Trigger(ctx)
	if sub2.count() != 0 {
		t.Errorf("all current: %d passes submitted", sub2.count())
	}
	// A build or submit failure submits nothing and leaves no pass in flight.
	nodes2.setMeta("c2", proto.MetadataClusterRoster, "0000")
	sub2.err = errors.New("store closed")
	s2.Trigger(ctx)
	nodes2.listErr = errors.New("db locked")
	s2.Trigger(ctx)
	if s2.inFlight != "" {
		t.Error("a failed submit left a pass in flight")
	}
}

// jobRig runs the real job runner over an embedded bus with fake agents.
type jobRig struct {
	t      *testing.T
	nc     *nats.Conn
	store  *jobs.Store
	runner *jobs.Runner
	svc    *Service
	logs   *syncBuf
	alerts *alerts.Service
}

func startNATS(t *testing.T) *nats.Conn {
	t.Helper()
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func newJobRig(t *testing.T, nodes *fakeNodes) *jobRig {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	r := &jobRig{t: t, nc: startNATS(t)}
	var err error
	if r.store, err = jobs.OpenStore(ctx, filepath.Join(dir, "jobs.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.store.Close() })
	r.runner = jobs.NewRunner(r.store, r.nc)
	log, logs := newLog()
	r.logs = logs
	r.svc = mustService(t, nodes, nil, nil, r.runner, log)
	r.runner.Register(r.svc.Workflow())
	t.Cleanup(r.runner.Wait)

	inv, err := inventory.OpenStore(ctx, filepath.Join(dir, "inv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inv.Close() })
	as, err := apps.OpenStore(ctx, filepath.Join(dir, "apps.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	ss, err := setup.OpenStore(ctx, filepath.Join(dir, "setup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	yes := func(context.Context) (bool, error) { return true, nil }
	r.alerts = alerts.New(inv, r.store, as, setup.NewService(ss, setup.Probes{HasUsers: yes, ConsoleRootSet: yes}, "", "", ""), nil, nil, true)
	r.alerts.SetSSHGuardAlerts(r.svc.Alerts)
	return r
}

// agent answers roster.install for id on the rig's bus with answer.
func (r *jobRig) agent(id string, answer func(cmd proto.RosterInstallCmd) proto.RosterInstallAck) {
	r.t.Helper()
	if _, err := r.nc.Subscribe(proto.RosterInstallSubject(id), func(m *nats.Msg) {
		var cmd proto.RosterInstallCmd
		_ = json.Unmarshal(m.Data, &cmd)
		ack := answer(cmd)
		ack.NodeID = id
		b, _ := json.Marshal(ack)
		_ = m.Respond(b)
	}); err != nil {
		r.t.Fatal(err)
	}
	_ = r.nc.Flush()
}

// jobsOf lists the roster.converge jobs, oldest first.
func (r *jobRig) jobsOf() []*jobs.Job {
	r.t.Helper()
	js, err := r.store.ListAllJobsByKind(context.Background(), ConvergeKind)
	if err != nil {
		r.t.Fatal(err)
	}
	slices.SortFunc(js, func(a, b *jobs.Job) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return js
}

func modeOf(j *jobs.Job) Mode {
	var s Spec
	_ = json.Unmarshal(j.Spec, &s)
	return s.Mode
}

// settle waits until n roster.converge jobs have ended and no event pass is
// in flight.
func (r *jobRig) settle(n int) []*jobs.Job {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		js := r.jobsOf()
		done := 0
		for _, j := range js {
			if j.Status == jobs.StatusSucceeded || j.Status == jobs.StatusFailed {
				done++
			}
		}
		r.svc.mu.Lock()
		idle := r.svc.inFlight == ""
		r.svc.mu.Unlock()
		if len(js) == n && done == n && idle {
			return js
		}
		if len(js) > n {
			r.t.Fatalf("%d jobs, want %d", len(js), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("%d jobs did not settle: %d exist", n, len(r.jobsOf()))
	return nil
}

func (r *jobRig) refresh() {
	r.t.Helper()
	if _, err := r.runner.SubmitRawSpec(context.Background(), ConvergeKind, RefreshSpec(), "scheduler"); err != nil {
		r.t.Fatal(err)
	}
}

func (r *jobRig) result(j *jobs.Job) Result {
	r.t.Helper()
	steps, err := r.store.ListSteps(context.Background(), j.ID)
	if err != nil || len(steps) != 1 {
		r.t.Fatalf("steps = %v, %v", steps, err)
	}
	var res Result
	if err := json.Unmarshal(steps[0].Result, &res); err != nil {
		r.t.Fatalf("result %s: %v", steps[0].Result, err)
	}
	return res
}

func (r *jobRig) alertIDs() []string {
	r.t.Helper()
	as, err := r.alerts.List(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, a := range as {
		out = append(out, a.ID)
	}
	return out
}

// TC-1299-25: through the real runner, an event pass whose sends succeed
// succeeds with no alert; one where c2's send fails fails, with one warn
// line naming c2 and the error.
func TestEventPassJob_TC1299_25(t *testing.T) {
	for _, failC2 := range []bool{false, true} {
		nodes, _ := tc25(t)
		r := newJobRig(t, nodes)
		r.agent("c2", func(cmd proto.RosterInstallCmd) proto.RosterInstallAck {
			if failC2 {
				return proto.RosterInstallAck{Detail: "the disk is full", GuardState: "failed", GuardReason: "write"}
			}
			a, _ := okAck("c2", cmd)
			return a
		})
		r.agent("c3", func(cmd proto.RosterInstallCmd) proto.RosterInstallAck { a, _ := okAck("c3", cmd); return a })
		r.svc.Trigger(context.Background())
		js := r.settle(1)
		if modeOf(js[0]) != ModeEvent {
			t.Errorf("mode = %q", modeOf(js[0]))
		}
		if !failC2 {
			if js[0].Status != jobs.StatusSucceeded {
				t.Errorf("job %s: %s", js[0].Status, js[0].Error)
			}
			for _, id := range r.alertIDs() {
				if strings.HasPrefix(id, "job-failed:") || strings.HasPrefix(id, AlertIDPrefix) {
					t.Errorf("alert %s", id)
				}
			}
			continue
		}
		if js[0].Status != jobs.StatusFailed || !strings.Contains(js[0].Error, "c2") {
			t.Errorf("job %s: %q", js[0].Status, js[0].Error)
		}
		var warns []string
		for _, l := range strings.Split(r.logs.String(), "\n") {
			if strings.Contains(l, "level=WARN") && strings.Contains(l, "roster.install failed") {
				warns = append(warns, l)
			}
		}
		if len(warns) != 1 || !strings.Contains(warns[0], "node=c2") || !strings.Contains(warns[0], "the disk is full") {
			t.Errorf("warn lines = %q", warns)
		}
	}
}

// TC-1299-44: a refresh pass sends the current roster to every eligible
// online compute whatever it reports, records per-node failures, logs one
// warn per failed node and succeeds; an event pass on the same inventory
// sends only to those that differ and fails; a refresh that cannot read the
// inventory fails and sends nothing.
func TestRefreshPass_TC1299_44(t *testing.T) {
	ctx := context.Background()
	nodes, _ := tc25(t)
	nodes.put(node("c6", proto.RoleCompute, "192.168.1.26", newAgent, proto.StatusOnline, nil))
	nodes.put(node("c7", proto.RoleCompute, "192.168.1.27", newAgent, proto.StatusOnline, nil))
	log0, _ := newLog()
	built, err := mustService(t, nodes, nil, nil, &fakeSubmitter{}, log0).b.build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fp := built.Fingerprint
	nodes.setMeta("c1", proto.MetadataClusterRoster, fp)
	answer := func(id string, cmd proto.RosterInstallCmd) (proto.RosterInstallAck, error) {
		switch id {
		case "c6":
			return proto.RosterInstallAck{}, context.DeadlineExceeded
		case "c7":
			return proto.RosterInstallAck{NodeID: id, GuardState: "failed", GuardReason: "write", Detail: "the disk is full"}, nil
		}
		return okAck(id, cmd)
	}
	log, logs := newLog()
	s := mustService(t, nodes, nil, nil, &fakeSubmitter{}, log)
	req := &fakeRequester{answer: answer}
	res, err := s.Converge(ctx, req, ModeRefresh)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.sends(); !slices.Equal(got, []string{"c1", "c2", "c3", "c6", "c7"}) {
		t.Errorf("refresh sent to %v", got)
	}
	for id, f := range req.files {
		if proto.RosterFingerprint(f) != fp {
			t.Errorf("%s got another roster", id)
		}
	}
	if len(res.Failed) != 2 || !strings.Contains(res.Failed["c6"], "deadline") || !strings.Contains(res.Failed["c7"], "the disk is full") {
		t.Errorf("failed = %v", res.Failed)
	}
	floor, _ := proto.VerbMinAgentVersion(proto.RosterInstallVerb)
	l := logs.String()
	if strings.Count(l, "roster.install failed") != 2 || !strings.Contains(l, "node=c6") || !strings.Contains(l, "node=c7") ||
		!strings.Contains(l, "node=c5") || !strings.Contains(l, "min_version="+floor) {
		t.Errorf("log:\n%s", l)
	}

	// The event pass on the same inventory.
	req = &fakeRequester{answer: answer}
	res, err = s.Converge(ctx, req, ModeEvent)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.sends(); !slices.Equal(got, []string{"c2", "c3", "c6", "c7"}) {
		t.Errorf("event sent to %v", got)
	}

	// The jobs: refresh succeeds with c6 and c7 in its result and raises no
	// job-failed alert; event fails. c6 has no agent on this bus at all.
	r := newJobRig(t, nodes)
	for _, id := range []string{"c1", "c2", "c3"} {
		r.agent(id, func(cmd proto.RosterInstallCmd) proto.RosterInstallAck { a, _ := okAck(id, cmd); return a })
	}
	r.agent("c7", func(proto.RosterInstallCmd) proto.RosterInstallAck {
		return proto.RosterInstallAck{GuardState: "failed", GuardReason: "write", Detail: "the disk is full"}
	})
	r.refresh()
	js := r.settle(1)
	if js[0].Status != jobs.StatusSucceeded || modeOf(js[0]) != ModeRefresh {
		t.Fatalf("refresh job %s %s: %s", modeOf(js[0]), js[0].Status, js[0].Error)
	}
	got := r.result(js[0])
	if len(got.Failed) != 2 || got.Failed["c6"] == "" || got.Failed["c7"] == "" || !slices.Equal(got.Delivered, []string{"c1", "c2", "c3"}) {
		t.Errorf("refresh result = %+v", got)
	}
	if slices.Contains(r.alertIDs(), "job-failed:"+js[0].ID) {
		t.Error("the refresh job raised a job-failed alert")
	}
	if _, err := r.runner.Submit(ctx, ConvergeKind, Spec{Mode: ModeEvent}, "roster"); err != nil {
		t.Fatal(err)
	}
	js = r.settle(2)
	if js[1].Status != jobs.StatusFailed {
		t.Errorf("event job %s", js[1].Status)
	}

	// A refresh that cannot read the inventory fails, naming it, and sends
	// nothing.
	nodes.listErr = errors.New("db locked")
	req = &fakeRequester{answer: answer}
	if _, err := s.Converge(ctx, req, ModeRefresh); err == nil || !strings.Contains(err.Error(), "inventory") {
		t.Errorf("err = %v", err)
	}
	if len(req.sends()) != 0 {
		t.Error("sent with no inventory")
	}
	r.refresh()
	if js := r.settle(3); js[2].Status != jobs.StatusFailed || !strings.Contains(js[2].Error, "inventory") {
		t.Errorf("job %s: %q", js[2].Status, js[2].Error)
	}
}

// The step refuses a spec with no known mode, and Deliver's answers are
// read strictly.
func TestStepAndDeliverEdges(t *testing.T) {
	nodes, fp := tc25(t)
	r := newJobRig(t, nodes)
	if _, err := r.runner.SubmitRawSpec(context.Background(), ConvergeKind, json.RawMessage(`{"mode":"sometimes"}`), "x"); err != nil {
		t.Fatal(err)
	}
	if js := r.settle(1); js[0].Status != jobs.StatusFailed || !strings.Contains(js[0].Error, "unknown mode") {
		t.Errorf("job %s %q", js[0].Status, js[0].Error)
	}
	if _, err := r.runner.SubmitRawSpec(context.Background(), ConvergeKind, json.RawMessage(`{"mode":`), "x"); err == nil {
		r.settle(2)
	}
	ctx := context.Background()
	cmd := []byte(`{}`)
	for name, c := range map[string]struct {
		data []byte
		err  error
		want string
	}{
		"no responders": {err: nats.ErrNoResponders, want: "c2"},
		"bad json":      {data: []byte("{"), want: "could not be read"},
		"no detail":     {data: []byte(`{"ok":false}`), want: "gave no reason"},
		"other roster":  {data: []byte(`{"ok":true,"fingerprint":"abcdef0123456789"}`), want: "acknowledged"},
	} {
		req := reqFunc(func(context.Context, string, []byte) (*nats.Msg, error) {
			if c.err != nil {
				return nil, c.err
			}
			return &nats.Msg{Data: c.data}, nil
		})
		err := r.svc.deliver(ctx, req, "c2", cmd, fp)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := New(Options{}); err == nil {
		t.Error("empty options accepted")
	}
	if !bytes.Contains(RefreshSpec(), []byte(`"refresh"`)) {
		t.Error(string(RefreshSpec()))
	}
}

type reqFunc func(ctx context.Context, subj string, data []byte) (*nats.Msg, error)

func (f reqFunc) RequestWithContext(ctx context.Context, subj string, data []byte) (*nats.Msg, error) {
	return f(ctx, subj, data)
}

// TC-1299-26: each failed state is crit and closed warn, with the node as the
// related object and the state and reason in the text; only failed/write's
// detail carries the remedy; every other state, an old agent and an offline
// compute raise none; the alert clears on the next registration's applied.
func TestAlerts_TC1299_26(t *testing.T) {
	guard := func(v string) map[string]any { return map[string]any{proto.MetadataSSHGuard: v} }
	nodes := newFakeNodes(
		node("cp", proto.RoleControlPlane, "192.168.1.2", newAgent, proto.StatusOnline, guard("failed/write")),
		node("w", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("failed/write")),
		node("d", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("failed/drift")),
		node("r", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("failed/restore-ipv6")),
		node("k", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("closed/malformed")),
		node("wm", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("waiting/missing")),
		node("ap", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("applied/ok")),
		node("ab", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("absent")),
		node("na", proto.RoleCompute, "", newAgent, proto.StatusOnline, guard("not-applicable")),
		node("old", proto.RoleCompute, "", oldAgent, proto.StatusOnline, nil),
		node("off", proto.RoleCompute, "", newAgent, proto.StatusOffline, guard("failed/write")),
	)
	log, _ := newLog()
	s := mustService(t, nodes, nil, nil, &fakeSubmitter{}, log)
	got := map[string]proto.Alert{}
	for _, a := range s.Alerts(context.Background(), time.Now()) {
		got[a.RelatedID] = a
	}
	want := map[string]struct {
		sev           proto.AlertSeverity
		state, reason string
	}{
		"w": {proto.AlertCrit, "failed", "write"}, "d": {proto.AlertCrit, "failed", "drift"},
		"r": {proto.AlertCrit, "failed", "restore-ipv6"}, "k": {proto.AlertWarn, "closed", "malformed"},
	}
	if len(got) != len(want) {
		t.Errorf("alerts for %d nodes, want %d: %v", len(got), len(want), got)
	}
	for id, w := range want {
		a, ok := got[id]
		if !ok {
			t.Errorf("no alert for %s", id)
			continue
		}
		if a.Severity != w.sev || a.RelatedKind != "node" || a.RelatedID != id || a.ID != AlertIDPrefix+id ||
			!strings.Contains(a.Title, w.state) || !strings.Contains(a.Title, w.reason) {
			t.Errorf("%s: %+v", id, a)
		}
		hasRemedy := strings.Contains(a.Detail, WriteRemedy)
		if hasRemedy != (w.reason == "write") {
			t.Errorf("%s: remedy in detail = %v: %q", id, hasRemedy, a.Detail)
		}
	}
	if !strings.Contains(WriteRemedy, "/var/lib/rasputin") || !strings.Contains(WriteRemedy, "recovers by itself") {
		t.Errorf("remedy = %q", WriteRemedy)
	}
	nodes.setMeta("k", proto.MetadataSSHGuard, "applied/ok")
	for _, a := range s.Alerts(context.Background(), time.Now()) {
		if a.RelatedID == "k" {
			t.Error("closed alert stayed after applied")
		}
	}
	nodes.listErr = errors.New("db locked")
	if s.Alerts(context.Background(), time.Now()) != nil {
		t.Error("alerts on a failed read")
	}
}

// stuckAgent models the agent's reporting rule (agent/internal/roster's
// TC-1299-43 half proves the agent itself): it re-registers, which emits
// inventory's updated event, only when what it reports changes.
type stuckAgent struct {
	mu         sync.Mutex
	nodes      *fakeNodes
	svc        *Service
	id, reason string
	failing    bool
	file       []byte
	reported   [2]string
	sends      int
	writes     int
	rereg      int
	triggers   sync.WaitGroup
}

func (a *stuckAgent) answer(cmd proto.RosterInstallCmd) proto.RosterInstallAck {
	a.mu.Lock()
	a.sends++
	var ack proto.RosterInstallAck
	now := a.reported
	if a.failing {
		ack = proto.RosterInstallAck{GuardState: "failed", GuardReason: a.reason, Detail: "the guard could not take the roster",
			Fingerprint: proto.RosterFingerprint(a.file)}
		now[1] = "failed/" + a.reason
	} else {
		if !bytes.Equal(a.file, cmd.File) {
			a.writes++
			a.file = cmd.File
		}
		ack = proto.RosterInstallAck{OK: true, Fingerprint: proto.RosterFingerprint(a.file), GuardState: "applied"}
		now = [2]string{proto.RosterFingerprint(a.file), "applied"}
	}
	changed := now != a.reported
	if changed {
		a.reported = now
		a.rereg++
		a.nodes.setMeta(a.id, proto.MetadataClusterRoster, now[0])
		a.nodes.setMeta(a.id, proto.MetadataSSHGuard, now[1])
	}
	a.mu.Unlock()
	if changed {
		// After the ack, as the agent does; the registration emits updated.
		a.triggers.Add(1)
		go func() {
			defer a.triggers.Done()
			a.svc.Trigger(context.Background())
		}()
	}
	return ack
}

func (a *stuckAgent) counts() (sends, writes, rereg int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sends, a.writes, a.rereg
}

// TC-1299-43 (the api half): a compute that cannot converge gets exactly two
// event-pass sends for one outside event, one more for the next, one per
// refresh tick with a succeeding refresh job and no job-failed alert for it
// while its guard crit alert stands; once the cause is gone the next tick
// recovers it, the resulting updated event submits no pass, the alert
// clears, and a further tick changes nothing.
func TestNoRedeliveryLoopAndRecovery_TC1299_43(t *testing.T) {
	for _, reason := range []string{"write", "drift"} {
		t.Run(reason, func(t *testing.T) {
			old := []byte("rasputin-cluster-nodes 1\ncp controlplane 192.168.1.2\n")
			nodes := newFakeNodes(
				node("cp", proto.RoleControlPlane, "192.168.1.2", newAgent, proto.StatusOnline, nil),
				node("c", proto.RoleCompute, "192.168.1.21", newAgent, proto.StatusOnline, map[string]any{
					proto.MetadataClusterRoster: proto.RosterFingerprint(old), proto.MetadataSSHGuard: "applied"}),
			)
			r := newJobRig(t, nodes)
			ag := &stuckAgent{nodes: nodes, svc: r.svc, id: "c", reason: reason, failing: true, file: old,
				reported: [2]string{proto.RosterFingerprint(old), "applied"}}
			r.agent("c", ag.answer)
			ctx := context.Background()
			guardAlerts := func() []string {
				var out []string
				for _, id := range r.alertIDs() {
					if strings.HasPrefix(id, AlertIDPrefix) {
						out = append(out, id)
					}
				}
				return out
			}

			// One inventory event from another node: s1 joins.
			nodes.put(node("s1", proto.RoleStorage, "192.168.1.31", newAgent, proto.StatusOnline, nil))
			r.svc.Trigger(ctx)
			r.settle(2)
			ag.triggers.Wait()
			js := r.settle(2)
			sends, _, rereg := ag.counts()
			if sends != 2 || rereg != 1 {
				t.Fatalf("sends=%d rereg=%d, want 2 and 1", sends, rereg)
			}
			for _, j := range js {
				if modeOf(j) != ModeEvent || j.Status != jobs.StatusFailed {
					t.Errorf("job %s %s", modeOf(j), j.Status)
				}
			}

			// One more outside event: one more send, one more failed event job.
			nodes.put(node("s2", proto.RoleStorage, "192.168.1.32", newAgent, proto.StatusOnline, nil))
			r.svc.Trigger(ctx)
			js = r.settle(3)
			if sends, _, rereg = ag.counts(); sends != 3 || rereg != 1 || js[2].Status != jobs.StatusFailed || modeOf(js[2]) != ModeEvent {
				t.Fatalf("sends=%d rereg=%d job %s", sends, rereg, js[2].Status)
			}

			// A refresh tick: one send, a succeeding refresh job naming c,
			// no job-failed alert for it, one guard crit alert.
			before := strings.Count(r.logs.String(), "roster.install failed")
			r.refresh()
			js = r.settle(4)
			refreshJob := js[3]
			if sends, _, rereg = ag.counts(); sends != 4 || rereg != 1 {
				t.Errorf("tick: sends=%d rereg=%d", sends, rereg)
			}
			if refreshJob.Status != jobs.StatusSucceeded || modeOf(refreshJob) != ModeRefresh || r.result(refreshJob).Failed["c"] == "" {
				t.Errorf("refresh job %s, result %+v", refreshJob.Status, r.result(refreshJob))
			}
			if n := strings.Count(r.logs.String(), "roster.install failed") - before; n != 1 {
				t.Errorf("%d warn lines for the tick, want 1", n)
			}
			ids := r.alertIDs()
			if slices.Contains(ids, "job-failed:"+refreshJob.ID) {
				t.Error("job-failed alert for the refresh job")
			}
			if g := guardAlerts(); !slices.Equal(g, []string{AlertIDPrefix + "c"}) {
				t.Errorf("guard alerts = %v", g)
			}

			// The cause is removed; the next tick recovers with no other event.
			ag.mu.Lock()
			ag.failing = false
			ag.mu.Unlock()
			r.refresh()
			r.settle(5)
			sends, writes, rereg := ag.counts()
			if sends != 5 || writes != 1 || rereg != 2 {
				t.Errorf("recovery: sends=%d writes=%d rereg=%d", sends, writes, rereg)
			}
			b, err := r.svc.b.build(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := nodes.nodes["c"].Metadata[proto.MetadataClusterRoster].(string); got != b.Fingerprint {
				t.Errorf("c reports %s, want the built roster", got)
			}
			// The updated event from that re-registration submitted no pass.
			ag.triggers.Wait()
			r.settle(5)
			if g := guardAlerts(); len(g) != 0 {
				t.Errorf("guard alerts after recovery = %v", g)
			}

			// One more tick: one send, no write, no rereg.
			r.refresh()
			r.settle(6)
			if s2, w2, rr2 := ag.counts(); s2 != 6 || w2 != 1 || rr2 != 2 {
				t.Errorf("later tick: sends=%d writes=%d rereg=%d", s2, w2, rr2)
			}
		})
	}
}
