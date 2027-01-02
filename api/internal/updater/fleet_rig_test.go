package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// fakeFleet is a child driver for the fleet hold's tests
// (geekdojo/geekdojo-brain#1229) that behaves as node.update does with the
// holds: a child takes an update hold on its board as validate does, and
// releases it when it ends, as its OnTerminal does. A child ending brings
// its board to the run's version, confirmed, unless the board rolls back.
type fakeFleet struct {
	holds *poolHolds

	mu        sync.Mutex
	started   []string // "<run>:<node>", in submit order
	nodes     map[string]*proto.Node
	latest    map[string]string
	submitErr map[string]bool
	block     map[string]chan struct{} // a child on the node runs until it is closed
	rollback  map[string]bool
	inFlight  map[string]int
	overlap   []string // boards that had two children at once
	nodeReads int
	latestCt  int
}

func newFakeFleet(h *poolHolds, ids ...string) *fakeFleet {
	f := &fakeFleet{holds: h, nodes: map[string]*proto.Node{}, latest: map[string]string{}, submitErr: map[string]bool{},
		block: map[string]chan struct{}{}, rollback: map[string]bool{}, inFlight: map[string]int{}}
	for _, id := range ids {
		f.nodes[id] = &proto.Node{ID: id, Role: proto.RoleCompute, ImageVersion: "2026.07.0", LastSeen: time.Now()}
	}
	return f
}

// blockChildren makes children on each node run until the returned func for
// it is called.
func (f *fakeFleet) blockChildren(ids ...string) map[string]func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]func(){}
	for _, id := range ids {
		ch := make(chan struct{})
		f.block[id] = ch
		var once sync.Once
		out[id] = func() { once.Do(func() { close(ch) }) }
	}
	return out
}

func (f *fakeFleet) startedList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.started...)
}

// count is how many children were submitted for node, by any run.
func (f *fakeFleet) count(node string) int {
	n := 0
	for _, s := range f.startedList() {
		if strings.HasSuffix(s, ":"+node) {
			n++
		}
	}
	return n
}

func (f *fakeFleet) setVersion(node, version string, confirmed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := *f.nodes[node]
	n.ImageVersion, n.ImageVersionConfirmedAt = version, nil
	if confirmed {
		now := time.Now()
		n.ImageVersionConfirmedAt = &now
	}
	f.nodes[node] = &n
}

func (f *fakeFleet) driver(version string) childDriver {
	return childDriver{
		submit: func(sc *jobs.StepCtx, t plannedTarget) (string, error) {
			f.mu.Lock()
			if f.submitErr[t.NodeID] {
				f.mu.Unlock()
				return "", fmt.Errorf("no runner")
			}
			f.started = append(f.started, sc.JobID+":"+t.NodeID)
			f.inFlight[t.NodeID]++
			if f.inFlight[t.NodeID] > 1 {
				f.overlap = append(f.overlap, t.NodeID)
			}
			f.mu.Unlock()
			child := sc.JobID + "-child-" + t.NodeID
			_, _ = f.holds.HoldForUpdate(sc.Ctx, t.NodeID, child)
			return child, nil
		},
		wait: func(sc *jobs.StepCtx, child string) (jobs.Status, error) {
			node := child[strings.LastIndex(child, "-child-")+len("-child-"):]
			f.mu.Lock()
			ch := f.block[node]
			f.mu.Unlock()
			if ch != nil {
				select {
				case <-ch:
				case <-sc.Ctx.Done():
				}
			}
			f.mu.Lock()
			f.inFlight[node]--
			rolled := f.rollback[node]
			f.latest[node] = child
			f.mu.Unlock()
			if !rolled {
				f.setVersion(node, version, true)
			}
			f.holds.Release(child)
			if rolled {
				return jobs.StatusFailed, nil
			}
			return jobs.StatusSucceeded, nil
		},
		node: func(_ context.Context, id string) (*proto.Node, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.nodeReads++
			n := *f.nodes[id]
			return &n, nil
		},
		latest: func(_ context.Context, id string) (*NodeUpdate, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.latestCt++
			return &NodeUpdate{JobID: f.latest[id]}, nil
		},
	}
}

// fleetRunner runs cascades over the real holds.
type fleetRunner struct {
	t     *testing.T
	holds PoolHolds
	log   *logCapture
}

// plan holds targets for runID as the plan step does and picks canaries.
func (r fleetRunner) plan(runID string, targets []plannedTarget, overrides ...string) []plannedTarget {
	r.t.Helper()
	out := append([]plannedTarget(nil), targets...)
	markPlan(context.Background(), r.holds, runID, true)(out)
	if err := assignCanaries(out, overrides); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// start runs the cascade step of runID in the background; ctx is its
// context.
func (r fleetRunner) start(ctx context.Context, runID, version string, targets []plannedTarget, spec proto.SystemUpdateSpec,
	drv childDriver) <-chan cascadeResult {
	r.t.Helper()
	planRaw, _ := json.Marshal(systemPlanState{BundleVer: version, Targets: targets})
	specRaw, _ := json.Marshal(spec)
	step := systemCascadeWith(nil, nil, nil, SystemUpdateConfig{Holds: r.holds, Log: r.log.logger()}, drv)
	out := make(chan cascadeResult, 1)
	go func() {
		raw, err := step(&jobs.StepCtx{Ctx: ctx, JobID: runID, Spec: specRaw,
			PriorResults: map[string]json.RawMessage{"plan": planRaw}, Log: func(string, string) {}})
		if err != nil {
			r.t.Errorf("cascade %s: %v", runID, err)
		}
		var res cascadeResult
		_ = json.Unmarshal(raw, &res)
		out <- res
	}()
	return out
}

// within fails the test unless cond holds inside 10 s.
func within(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// never fails the test if cond becomes true within d: the check that
// something does NOT happen while a board waits.
func never(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			t.Fatalf("happened: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func result(t *testing.T, ch <-chan cascadeResult) cascadeResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(20 * time.Second):
		t.Fatal("the cascade never returned")
	}
	return cascadeResult{}
}

func rowOf(r cascadeResult, node string) proto.NodeResult {
	for _, row := range r.Results {
		if row.NodeID == node {
			return row
		}
	}
	return proto.NodeResult{}
}

func computeTargets(ids ...string) []plannedTarget {
	out := make([]plannedTarget, len(ids))
	for i, id := range ids {
		out[i] = tgt(id, proto.RoleCompute, arm)
	}
	return out
}

func serialBudget(budget int) proto.SystemUpdateSpec {
	k, b := proto.Int(1), proto.Int(budget)
	return proto.SystemUpdateSpec{Version: "V", MaxInFlight: &k, MaxFailures: &b}
}
