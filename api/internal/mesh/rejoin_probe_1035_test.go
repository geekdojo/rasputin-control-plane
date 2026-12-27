package mesh

// The guards on the rejoin probe (geekdojo/geekdojo-brain#1035): a healthy,
// disconnected or unknown member is never re-enrolled, an agent that sends no
// state is left alone, and probes cannot hold up the reconcile. The rig is in
// rejoin_1035_test.go.

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// noEnrol fails when the converge step submitted anything at all.
func noEnrol(t *testing.T, f *convergeFixture, run rejoinRun) {
	t.Helper()
	if len(run.Submitted) != 0 {
		t.Errorf("step output submitted = %v, want none", run.Submitted)
	}
	if got := f.submittedEnrolls(t); len(got) != 0 {
		t.Errorf("auto-enroll jobs = %v, want none", got)
	}
}

// TC-1035-39 (a): a node Headscale reports online is never asked, whether it
// holds one row or two of which one is online, and is not enrolled.
func TestReconcileConverge_OnlineMemberIsNeverAsked_TC1035_39(t *testing.T) {
	f := newConvergeFixture(t)
	now := time.Now().UTC()
	f.addNode(t, "one", proto.RoleCompute, now)
	f.listedRow(t, "hs-one", "one", true, nil)
	f.addNode(t, "two", proto.RoleCompute, now)
	f.listedRow(t, "hs-two-old", "two", false, nil)
	// The store refuses a second binding (ux_mesh_devices_bound_node); a
	// database from before that index can hold two, as seedLegacyBinding
	// seeds them.
	if _, err := f.store.db.ExecContext(f.ctx, `DROP INDEX IF EXISTS ux_mesh_devices_bound_node`); err != nil {
		t.Fatalf("drop index: %v", err)
	}
	if err := upsertDevice(f.ctx, f.store.db, &Device{HSID: "hs-two-new", Hostname: "two", TailnetIP: "100.64.0.2",
		Kind: "rasputin", RasputinNodeID: "two", Online: true, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatalf("seed hs-two-new: %v", err)
	}
	askedOne := f.fakeStatusAgent(t, "one", needsLoginAck)
	askedTwo := f.fakeStatusAgent(t, "two", needsLoginAck)

	run := runConverge(t, f)

	noEnrol(t, f, run)
	if askedOne.Load() != 0 || askedTwo.Load() != 0 {
		t.Errorf("status requests: one %d, two %d, want 0 and 0", askedOne.Load(), askedTwo.Load())
	}
}

// TC-1035-39 (b): a listed node that Headscale reports offline and whose
// agent answers anything but NeedsLogin, or cannot be read, is left alone.
func TestReconcileConverge_LoggedInOrUnreadableIsLeftAlone_TC1035_39(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		reply   string // "" with silent: never replies; "" without: no responder
		silent  bool
		skipKey string
		warnErr string // a word the probe_failed warn line carries
	}{
		{name: "Running", reply: `{"ok":true,"enrolled":true,"backendState":"Running","backend":"tailscale"}`, skipKey: "logged_in"},
		{name: "Starting", reply: `{"ok":true,"enrolled":false,"backendState":"Starting","backend":"tailscale"}`, skipKey: "logged_in"},
		{name: "Stopped", reply: `{"ok":true,"enrolled":false,"backendState":"Stopped","backend":"tailscale"}`, skipKey: "logged_in"},
		{name: "NoState", reply: `{"ok":true,"enrolled":false,"backendState":"NoState","backend":"tailscale"}`, skipKey: "logged_in"},
		{name: "ok false", reply: `{"ok":false,"detail":"tailscale status: exit 1","backend":"tailscale"}`, skipKey: "probe_failed", warnErr: "tailscale status: exit 1"},
		{name: "no responder", skipKey: "probe_failed", warnErr: "no responders"},
		{name: "never replies", silent: true, skipKey: "probe_failed", warnErr: "deadline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newConvergeFixture(t)
			f.addNode(t, "c1", proto.RoleCompute, time.Now().UTC())
			f.listedRow(t, "hs-c1", "c1", false, nil)
			if tc.reply != "" || tc.silent {
				f.fakeStatusAgent(t, "c1", tc.reply)
			}

			run := runConverge(t, f)

			noEnrol(t, f, run)
			if want := map[string]int{tc.skipKey: 1}; !maps.Equal(run.Skipped, want) {
				t.Errorf("skipped = %v, want %v", run.Skipped, want)
			}
			if tc.warnErr == "" {
				if run.warns() != 0 {
					t.Errorf("warn lines %v, want none", run.feed)
				}
			} else if w := run.warnsNaming("c1", tc.warnErr); len(w) != 1 || run.warns() != 1 {
				t.Errorf("warn lines naming c1 and %q = %v, want exactly one warn in %v", tc.warnErr, w, run.feed)
			}
			if tc.silent && run.elapsed > loginProbeTimeout+time.Second {
				t.Errorf("silent agent: step took %v, want at most %v", run.elapsed, loginProbeTimeout+time.Second)
			}
		})
	}
}

// TC-1035-39 (c): a listed node whose agent would answer NeedsLogin is not
// asked, and not enrolled, while it is offline on the bus, has an enrol in
// flight, or is inside its backoff.
func TestReconcileConverge_GuardsComeBeforeTheProbe_TC1035_39(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, skipKey string
		setup         func(t *testing.T, f *convergeFixture)
	}{
		{"offline", "offline", func(t *testing.T, f *convergeFixture) {
			f.addNode(t, "c1", proto.RoleCompute, now.Add(-time.Hour))
		}},
		{"inflight", "inflight", func(t *testing.T, f *convergeFixture) {
			f.addNode(t, "c1", proto.RoleCompute, now)
			f.addEnrollJob(t, "job-inflight", "c1", jobs.StatusQueued, now)
		}},
		{"backoff", "backoff", func(t *testing.T, f *convergeFixture) {
			f.addNode(t, "c1", proto.RoleCompute, now)
			f.addEnrollJob(t, "job-failed", "c1", jobs.StatusFailed, now.Add(-5*time.Second))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newConvergeFixture(t)
			tc.setup(t, f)
			f.listedRow(t, "hs-c1", "c1", false, nil)
			asked := f.fakeStatusAgent(t, "c1", needsLoginAck)

			run := runConverge(t, f)

			noEnrol(t, f, run)
			if asked.Load() != 0 {
				t.Errorf("status requests = %d, want 0", asked.Load())
			}
			if want := map[string]int{tc.skipKey: 1}; !maps.Equal(run.Skipped, want) {
				t.Errorf("skipped = %v, want %v", run.Skipped, want)
			}
		})
	}
}

// TC-1035-42: an agent that predates the field (the api runs ahead of its
// agents during an update) is left alone, never read as needing a login.
func TestReconcileConverge_AnAgentWithNoStateIsLeftAlone_TC1035_42(t *testing.T) {
	for i, reply := range []string{
		`{"ok":true,"enrolled":false,"backend":"tailscale"}`, // the pre-fix agent's exact answer
		`{"ok":true,"enrolled":false,"tailnetIp":"","backend":"tailscale"}`,
		`{"ok":true,"enrolled":false,"backendState":"","backend":"tailscale"}`,
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			f := newConvergeFixture(t)
			f.addNode(t, "c1", proto.RoleCompute, time.Now().UTC())
			f.listedRow(t, "hs-c1", "c1", false, nil)
			f.fakeStatusAgent(t, "c1", reply)

			run := runConverge(t, f)

			noEnrol(t, f, run)
			if want := map[string]int{"state_unreported": 1}; !maps.Equal(run.Skipped, want) {
				t.Errorf("skipped = %v, want %v", run.Skipped, want)
			}
			if run.warns() != 0 {
				t.Errorf("warn lines %v, want none", run.feed)
			}
			needs, reason, err := probeNeedsLogin(f.ctx, f.nc, "c1")
			if needs || reason != "state_unreported" || err != nil {
				t.Errorf("probeNeedsLogin = %v, %q, %v; want false, state_unreported, nil", needs, reason, err)
			}
		})
	}
}

// TC-1035-43: probes run at once and are bounded, so two silent agents do not
// spend the step's 10 s between them, and the reconcile goes on to its later
// steps.
func TestReconcileConverge_ProbesAreBounded_TC1035_43(t *testing.T) {
	t.Parallel()
	f := newConvergeFixture(t)
	now := time.Now().UTC()
	for _, id := range []string{"a", "b", "c"} {
		f.addNode(t, id, proto.RoleCompute, now)
		f.listedRow(t, "hs-"+id, id, false, nil)
	}
	f.fakeStatusAgent(t, "a", "")
	f.fakeStatusAgent(t, "b", "")
	f.fakeStatusAgent(t, "c", needsLoginAck)

	run := runConverge(t, f)

	if run.elapsed > loginProbeTimeout+2*time.Second {
		t.Errorf("converge_enrollment took %v, want at most %v", run.elapsed, loginProbeTimeout+2*time.Second)
	}
	if !slices.Equal(run.Submitted, []string{"c"}) {
		t.Errorf("submitted = %v, want [c]", run.Submitted)
	}
	if run.Skipped["probe_failed"] != 2 {
		t.Errorf("skipped = %v, want probe_failed 2", run.Skipped)
	}

	// The whole reconcile, on the same fixture, completes every step.
	f.runner.Register(ReconcileWorkflow(f.svc, f.inv, f.jstore, f.runner, f.nc))
	j, err := f.runner.Submit(f.ctx, "mesh.reconcile", struct{}{}, "test")
	if err != nil {
		t.Fatalf("submit mesh.reconcile: %v", err)
	}
	f.runner.Wait()
	steps, err := f.jstore.ListSteps(f.ctx, j.ID)
	if err != nil {
		t.Fatalf("ListSteps: %v", err)
	}
	status := map[string]jobs.StepStatus{}
	for _, s := range steps {
		status[s.Name] = s.Status
	}
	for _, name := range []string{"converge_enrollment", "converge_trust", "reconcile_app_dns"} {
		if status[name] != jobs.StepSucceeded {
			t.Errorf("mesh.reconcile step %s = %q, want succeeded (all steps %v)", name, status[name], status)
		}
	}
}
