package runnerworker

import (
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// waitBound is how long a test waits for a fact before it fails, naming
// what never happened (F-1220-34): a hang is a failure, never a timeout.
const waitBound = 5 * time.Second

// within reports whether cond held before waitBound ran out.
func within(cond func() bool) bool {
	deadline := time.Now().Add(waitBound)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// waitUntil fails the test unless cond holds within waitBound; what is the
// fact that never happened.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	if !within(cond) {
		t.Fatalf("after %v: %s", waitBound, what)
	}
}

// waitSent fails the test unless the publisher signals a publish within
// waitBound.
func waitSent(t *testing.T, sent <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-sent:
	case <-time.After(waitBound):
		t.Fatalf("after %v: %s", waitBound, what)
	}
}

// TC-1220-20: the Service's own refusal of an unsupported version carries
// SupportedVersions, for remove and for list, and no other refusal does
// (F-1220-33: list.go and remove.go, the SupportedVersions branch).
func TestTeardownServiceSupportedVersions(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*proto.RunnerWorkerRemoveCmd, *proto.RunnerWorkerListCmd)
		want proto.RunnerWorkerRefusal
		sup  []int
	}{
		"version 2": {func(r *proto.RunnerWorkerRemoveCmd, l *proto.RunnerWorkerListCmd) { r.Version, l.Version = 2, 2 },
			proto.RunnerWorkerUnsupportedVersion, []int{proto.RunnerWorkerOpVersion}},
		"wrong node": {func(r *proto.RunnerWorkerRemoveCmd, l *proto.RunnerWorkerListCmd) { r.NodeID, l.NodeID = "n2", "n2" },
			proto.RunnerWorkerWrongNode, nil},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			rc, lc := testRemove(5, false), testList()
			c.edit(&rc, &lc)
			r := h.svc.Remove(ctx, rc)
			l := h.svc.List(ctx, lc)
			if r.OK || r.Refusal != c.want || l.OK || l.Refusal != c.want {
				t.Fatalf("remove %+v, list %+v, want %s", r, l, c.want)
			}
			if !slices.Equal(r.SupportedVersions, c.sup) || !slices.Equal(l.SupportedVersions, c.sup) {
				t.Errorf("SupportedVersions: remove %v, list %v, want %v", r.SupportedVersions, l.SupportedVersions, c.sup)
			}
		})
	}
}
