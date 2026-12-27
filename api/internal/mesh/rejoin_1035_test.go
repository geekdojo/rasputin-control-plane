package mesh

// Rejoin after a wipe and restore (geekdojo/geekdojo-brain#1035): a node
// listed on the private network whose own tailscaled holds no login is
// re-enrolled. This file holds the shared rig and the regression case,
// TC-1035-38, and uses nothing the fix adds, so the same file run against
// the unfixed tree shows the regression failing. The guard cases are in
// rejoin_probe_1035_test.go.

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// feedLine is one line the converge step wrote to its job feed.
type feedLine struct{ level, msg string }

// rejoinRun is what one converge_enrollment call left behind.
type rejoinRun struct {
	Submitted []string       `json:"submitted"`
	Skipped   map[string]int `json:"skipped"`
	feed      []feedLine
	elapsed   time.Duration
}

// warnsNaming is every warn line in the feed that names each of words.
func (r rejoinRun) warnsNaming(words ...string) []string {
	var out []string
	for _, l := range r.feed {
		if l.level != "warn" {
			continue
		}
		all := true
		for _, w := range words {
			all = all && strings.Contains(l.msg, w)
		}
		if all {
			out = append(out, l.msg)
		}
	}
	return out
}

func (r rejoinRun) warns() int { return len(r.warnsNaming()) }

// runConverge runs converge_enrollment once on the fixture, with its feed
// captured. A step error fails the test: every case expects the step to
// succeed.
func runConverge(t *testing.T, f *convergeFixture) rejoinRun {
	t.Helper()
	var mu sync.Mutex
	var feed []feedLine
	sc := stepCtx(f.ctx, f.nc, struct{}{})
	sc.Log = func(level, msg string) {
		mu.Lock()
		defer mu.Unlock()
		feed = append(feed, feedLine{level, msg})
	}
	step := reconcileConvergeEnrollment(f.svc, f.inv, f.jstore, f.runner)
	start := time.Now()
	raw, err := step(sc)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("converge_enrollment: %v", err)
	}
	var run rejoinRun
	if err := json.Unmarshal(raw, &run); err != nil {
		t.Fatalf("decode step output %s: %v", raw, err)
	}
	mu.Lock()
	run.feed = slices.Clone(feed)
	mu.Unlock()
	run.elapsed = elapsed
	return run
}

// listedRow binds a rasputin device to nodeID, as a restore leaves it:
// listed under its old address, online as Headscale reports.
func (f *convergeFixture) listedRow(t *testing.T, hsID, nodeID string, online bool, routes []string) {
	t.Helper()
	now := time.Now().UTC()
	if err := f.store.UpsertDevice(f.ctx, &Device{
		HSID: hsID, User: "u", Hostname: nodeID, TailnetIP: "100.64.0.1", Kind: "rasputin",
		RasputinNodeID: nodeID, AdvertisedRoutes: routes, Online: online,
		FirstSeen: now.Add(-24 * time.Hour), LastSeen: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("UpsertDevice(%s): %v", hsID, err)
	}
}

// fakeStatusAgent answers mesh.status for nodeID on the fixture's bus with
// reply, or never answers when reply is "". It returns the number of
// requests it has received.
func (f *convergeFixture) fakeStatusAgent(t *testing.T, nodeID, reply string) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	sub, err := f.nc.Subscribe(proto.MeshStatusSubject(nodeID), func(m *nats.Msg) {
		n.Add(1)
		if reply != "" {
			_ = m.Respond([]byte(reply))
		}
	})
	if err != nil {
		t.Fatalf("subscribe %s: %v", nodeID, err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := f.nc.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	return &n
}

// autoEnrolSpecs is every enrol the converge step submitted for nodeID: the
// jobs created by auto-enroll, nothing a test seeded.
func (f *convergeFixture) autoEnrolSpecs(t *testing.T, nodeID string) []EnrollSpec {
	t.Helper()
	f.runner.Wait()
	all, err := f.jstore.ListAllJobsByKind(f.ctx, "mesh.enroll_node")
	if err != nil {
		t.Fatalf("ListAllJobsByKind: %v", err)
	}
	var out []EnrollSpec
	for _, j := range all {
		var spec EnrollSpec
		_ = json.Unmarshal(j.Spec, &spec)
		if j.CreatedBy == "auto-enroll" && spec.NodeID == nodeID {
			out = append(out, spec)
		}
	}
	return out
}

// needsLoginAck is the answer an agent carrying the fix gives when its
// tailscaled holds no login.
const needsLoginAck = `{"ok":true,"enrolled":false,"backendState":"NeedsLogin","backend":"tailscale"}`

// TC-1035-38: a control plane, a compute and a firewall, each listed on the
// private network by a restored row that Headscale reports offline, each
// online on the bus with its tailscaled reporting NeedsLogin, is re-enrolled
// once by auto-enroll, carrying the bound device's routes. Before the fix the
// listed row alone kept the node out of converge (jobs.go:470 at 700730e6),
// so nothing was submitted and the node stayed off its private network.
func TestReconcileConverge_ReenrolsAListedNodeThatNeedsLogin_TC1035_38(t *testing.T) {
	for _, tc := range []struct {
		node   string
		role   proto.NodeRole
		routes []string
	}{
		{"cp", proto.RoleControlPlane, nil},
		{"c1", proto.RoleCompute, nil},
		{"fw", proto.RoleFirewall, []string{"192.168.1.0/24"}},
	} {
		t.Run(tc.node, func(t *testing.T) {
			f := newConvergeFixture(t)
			f.addNode(t, tc.node, tc.role, time.Now().UTC())
			f.listedRow(t, "hs-"+tc.node, tc.node, false, tc.routes)
			asked := f.fakeStatusAgent(t, tc.node, needsLoginAck)

			run := runConverge(t, f)

			specs := f.autoEnrolSpecs(t, tc.node)
			if len(specs) != 1 {
				t.Fatalf("auto-enroll jobs for %s = %d (%+v), want exactly 1; feed %v", tc.node, len(specs), specs, run.feed)
			}
			if !slices.Equal(specs[0].AdvertiseRoutes, tc.routes) {
				t.Errorf("re-enrol routes = %v, want the bound device's %v", specs[0].AdvertiseRoutes, tc.routes)
			}
			if got := asked.Load(); got != 1 {
				t.Errorf("status requests to %s = %d, want 1", tc.node, got)
			}
			if w := run.warnsNaming(tc.node, "NeedsLogin"); len(w) != 1 || run.warns() != 1 {
				t.Errorf("warn lines naming %s and NeedsLogin = %v, want exactly one warn in the feed %v", tc.node, w, run.feed)
			}
			if !slices.Equal(run.Submitted, []string{tc.node}) {
				t.Errorf("step output submitted = %v, want [%s]", run.Submitted, tc.node)
			}
		})
	}
}
