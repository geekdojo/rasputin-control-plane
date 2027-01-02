package runnerstart

import (
	"errors"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1220-25 (c, d), F-1220-33: Release of a running worker whose stop
// remove fails reports the node's own refusal, and never a released node.
// The first remove answers running; the second, with StopRunning, does not
// answer OK.
func TestReleaseStopRemoveFails(t *testing.T) {
	for name, c := range map[string]struct {
		runnerID int64
		second   any
		code     Code
		corr     string
	}{
		"unresolved, no runner":   {0, unresolved, CodeCleanupUnresolved, "corr-node-77"},
		"unresolved, with runner": {tRunnerID, unresolved, CodeCleanupUnresolved, "corr-node-77"},
		"still running":           {0, nodeRunning, CodeNodeRefused, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := teardownRig(t, nodeRunning, c.second)
			res, err := r.svc.Release(ctx(), testTeardown(c.runnerID))
			if err == nil || res.NodeClean {
				t.Fatalf("a node reported released while its stop remove failed: result %+v, err %v", res, err)
			}
			ref := wantCode(t, err, c.code)
			if c.corr != "" && ref.CorrelationID != c.corr {
				t.Errorf("refusal %+v, want the node's correlation id %s", ref, c.corr)
			}
			if c.code == CodeNodeRefused && !strings.Contains(causeText(ref.Cause), string(proto.RunnerWorkerRunning)) {
				t.Errorf("the refusal's cause %q does not carry the node's answer", causeText(ref.Cause))
			}
			if !eqBools(r.stops(), []bool{false, true}) {
				t.Errorf("stops %v", r.stops())
			}
		})
	}
}

// TC-1220-29, F-1220-33: the refused-body bound is inclusive. A busy body
// of exactly refusedBodyBound bytes reads as busy, whole; one byte more is
// not busy.
func TestBusyBodyAtBound(t *testing.T) {
	const head = `{"typeKey":"TaskAgentJobStillRunningException","pad":"`
	at := head + strings.Repeat("x", refusedBodyBound-len(head)-2) + `"}`
	if len(at) != refusedBodyBound {
		t.Fatalf("the body is %d bytes, want %d", len(at), refusedBodyBound)
	}
	over := head + strings.Repeat("x", refusedBodyBound-len(head)-1) + `"}`
	for name, c := range map[string]struct {
		body   string
		isBusy bool
	}{"at the bound": {at, true}, "one over": {over, false}} {
		t.Run(name, func(t *testing.T) {
			r := teardownRig(t)
			r.gh.seq[opRemoveRunner] = []answer{{400, c.body}}
			res, err := r.svc.RemoveRegistration(ctx(), testTeardown(tRunnerID))
			if c.isBusy {
				if err != nil || !res.RegistrationBusy {
					t.Fatalf("a %d-byte busy body: result %+v, err %v", len(c.body), res, err)
				}
				return
			}
			wantCode(t, err, CodeGitHubUnavailable)
			if errors.Is(err, ErrRunnerBusy) || res.RegistrationBusy {
				t.Errorf("a %d-byte body read as busy: result %+v, err %v", len(c.body), res, err)
			}
		})
	}
}
