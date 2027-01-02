package runnerstart

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// TC-1220-30 has no test of its own: Start's existing tests in
// service_test.go, github_test.go and functional_test.go, unchanged by this
// change, prove that issueTarget, open and request left Start's behaviour
// as it was.

// GitHub's answers to the DELETE, from the 2027-01-01 capture
// (verification/live-removal-2027-01-01.md); only the runner id and
// message wording are synthetic.
const (
	tBusyBody = `{"$id":"1","innerException":null,"message":"The agent RRP1219MARKER is running a job and cannot be deleted.",` +
		`"typeName":"Microsoft.TeamFoundation.DistributedTask.WebApi.TaskAgentJobStillRunningException, Microsoft.TeamFoundation.DistributedTask.WebApi",` +
		`"typeKey":"TaskAgentJobStillRunningException","errorCode":0,"eventId":3000}`
	tVirtualBody = `{"$id":"1","innerException":null,"message":"RRP1219MARKER cannot modify virtual runner groups.",` +
		`"typeName":"GitHub.DistributedTask.WebApi.CannotModifyVirtualRunnerGroupsException, GitHub.DistributedTask.WebApi",` +
		`"typeKey":"CannotModifyVirtualRunnerGroupsException","errorCode":0,"eventId":3000}`
	tRunnerID = int64(9123)
)

var (
	busy    = answer{400, tBusyBody}
	removed = answer{204, ""}
)

func testTeardown(runnerID int64) TeardownRequest {
	return TeardownRequest{AppID: tApp, PoolID: tPool, NodeID: tNode, AttemptID: tAttempt, TargetKey: "group:11",
		CorrelationID: "corr-t", Generation: 5, RunnerID: runnerID}
}

var (
	removeOK    = proto.RunnerWorkerRemoveAck{OK: true, CorrelationID: "corr-t", Exit: &proto.RunnerWorkerExit{ExitCode: 0}}
	nodeRunning = proto.RunnerWorkerRemoveAck{Refusal: proto.RunnerWorkerRunning, CorrelationID: "corr-t"}
	unresolved  = proto.RunnerWorkerRemoveAck{Refusal: proto.RunnerWorkerCleanupUnresolved, CorrelationID: "corr-node-77",
		Message: proto.RunnerWorkerCleanupUnresolvedMessage}
)

// teardownRig is a rig whose bus answers replies in turn and notes how
// many GitHub calls came before each node request.
func teardownRig(t *testing.T, replies ...any) *rig {
	t.Helper()
	r := newRig(t, orgScope())
	r.bus.replies = replies
	r.bus.gh = r.gh
	return r
}

// removes is each node remove the bus carried.
func (r *rig) removes() []proto.RunnerWorkerRemoveCmd {
	r.t.Helper()
	var out []proto.RunnerWorkerRemoveCmd
	for i, subj := range r.bus.subj {
		if subj != proto.RunnerWorkerRemoveSubject(tNode) {
			r.t.Fatalf("a request on %s", subj)
		}
		var c proto.RunnerWorkerRemoveCmd
		if err := json.Unmarshal(r.bus.copy[i], &c); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// stops is StopRunning of each node remove.
func (r *rig) stops() []bool {
	var out []bool
	for _, c := range r.removes() {
		out = append(out, c.StopRunning)
	}
	return out
}

func (r *rig) deletes() []string {
	var out []string
	for _, c := range r.gh.snapshot() {
		if c.method == "DELETE" {
			u, _ := url.Parse(c.url)
			out = append(out, u.Path)
		}
	}
	return out
}

func eqBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TC-1220-24: Retire is GitHub-first, and GitHub's record never stands in
// for stopping the worker.
func TestRetire(t *testing.T) {
	t.Run("no runner", func(t *testing.T) {
		r := teardownRig(t)
		_, err := r.svc.Retire(ctx(), testTeardown(0))
		wantCode(t, err, CodeMalformed)
		if len(r.gh.snapshot())+len(r.bus.subj) != 0 || r.tokens.calls != 0 {
			t.Errorf("calls: gh %v, bus %v", r.gh.ops(), r.bus.subj)
		}
	})
	for name, c := range map[string]struct {
		a    answer
		code Code
	}{
		"busy":                {busy, CodeConflict},
		"virtual group 400":   {answer{400, tVirtualBody}, CodeGitHubUnavailable},
		"500":                 {answer{500, ""}, CodeGitHubUnavailable},
		"busy, no body match": {answer{400, `{"typeKey":"Other"}`}, CodeGitHubUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			r := teardownRig(t, removeOK)
			r.gh.seq[opRemoveRunner] = []answer{c.a}
			res, err := r.svc.Retire(ctx(), testTeardown(tRunnerID))
			wantCode(t, err, c.code)
			if len(r.bus.subj) != 0 || res.NodeClean || res.RegistrationRemoved || res.RegistrationBusy {
				t.Errorf("result %+v, node requests %d", res, len(r.bus.subj))
			}
			r.noMarker(err.Error())
			r.allDestroyed()
		})
	}
	for _, status := range []int{204, 404} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			for _, node := range []struct {
				ack   any
				clean bool
				code  Code
			}{{removeOK, true, ""}, {unresolved, false, CodeCleanupUnresolved}} {
				r := teardownRig(t, node.ack)
				r.gh.seq[opRemoveRunner] = []answer{{status, ""}}
				res, err := r.svc.Retire(ctx(), testTeardown(tRunnerID))
				if node.code == "" && err != nil {
					t.Fatal(err)
				}
				if node.code != "" {
					ref := wantCode(t, err, node.code)
					if ref.CorrelationID != "corr-node-77" || ref.Message != proto.RunnerWorkerCleanupUnresolvedMessage {
						t.Errorf("refusal %+v", ref)
					}
				}
				d := r.deletes()
				if len(d) != 1 || !strings.HasSuffix(d[0], "/_apis/distributedtask/pools/0/agents/9123") {
					t.Errorf("deletes %v", d)
				}
				// The DELETE came before the one node remove.
				if !eqBools(r.stops(), []bool{true}) || r.bus.ghSeen[0] != len(r.gh.snapshot()) {
					t.Errorf("stops %v, gh calls before the node %v", r.stops(), r.bus.ghSeen)
				}
				if !res.RegistrationRemoved || res.NodeClean != node.clean {
					t.Errorf("result %+v", res)
				}
				r.allDestroyed()
			}
		})
	}
}

func ctx() context.Context { return context.Background() }

// TC-1220-25: Release, by the node's answer.
func TestRelease(t *testing.T) {
	t.Run("a: OK with a runner", func(t *testing.T) {
		for name, c := range map[string]struct {
			a               answer
			removed, isBusy bool
			code            Code
		}{
			"204":   {removed, true, false, ""},
			"busy":  {busy, false, true, ""},
			"other": {answer{400, tVirtualBody}, false, false, CodeGitHubUnavailable},
		} {
			r := teardownRig(t, removeOK)
			r.gh.seq[opRemoveRunner] = []answer{c.a}
			res, err := r.svc.Release(ctx(), testTeardown(tRunnerID))
			if c.code == "" && err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if c.code != "" {
				wantCode(t, err, c.code)
			}
			if !res.NodeClean || res.RegistrationRemoved != c.removed || res.RegistrationBusy != c.isBusy || res.Exit == nil {
				t.Errorf("%s: result %+v", name, res)
			}
			if !eqBools(r.stops(), []bool{false}) || r.bus.ghSeen[0] != 0 || len(r.deletes()) != 1 {
				t.Errorf("%s: stops %v, deletes %v", name, r.stops(), r.deletes())
			}
		}
	})
	t.Run("b: OK with no runner", func(t *testing.T) {
		r := teardownRig(t, removeOK)
		res, err := r.svc.Release(ctx(), testTeardown(0))
		if err != nil || !res.NodeClean || len(r.gh.snapshot()) != 0 || r.tokens.calls != 0 {
			t.Errorf("result %+v, %v, gh %v", res, err, r.gh.ops())
		}
	})
	t.Run("c: running with a runner", func(t *testing.T) {
		r := teardownRig(t, nodeRunning)
		r.gh.seq[opRemoveRunner] = []answer{busy}
		res, err := r.svc.Release(ctx(), testTeardown(tRunnerID))
		wantCode(t, err, CodeConflict)
		if !eqBools(r.stops(), []bool{false}) || res.NodeClean || res.RegistrationBusy {
			t.Errorf("busy: stops %v, result %+v", r.stops(), res)
		}
		r = teardownRig(t, nodeRunning, removeOK)
		res, err = r.svc.Release(ctx(), testTeardown(tRunnerID))
		if err != nil || !eqBools(r.stops(), []bool{false, true}) || !res.NodeClean || !res.RegistrationRemoved {
			t.Fatalf("204: stops %v, result %+v, %v", r.stops(), res, err)
		}
		if r.bus.ghSeen[0] != 0 || r.bus.ghSeen[1] != len(r.gh.snapshot()) || len(r.deletes()) != 1 {
			t.Errorf("the DELETE is not between the removes: %v, %v", r.bus.ghSeen, r.gh.ops())
		}
	})
	t.Run("d: running with no runner", func(t *testing.T) {
		r := teardownRig(t, nodeRunning, removeOK)
		res, err := r.svc.Release(ctx(), testTeardown(0))
		if err != nil || !eqBools(r.stops(), []bool{false, true}) || !res.NodeClean || len(r.gh.snapshot()) != 0 {
			t.Errorf("stops %v, result %+v, %v, gh %v", r.stops(), res, err, r.gh.ops())
		}
	})
	t.Run("e: cleanup unresolved", func(t *testing.T) {
		r := teardownRig(t, unresolved)
		res, err := r.svc.Release(ctx(), testTeardown(tRunnerID))
		ref := wantCode(t, err, CodeCleanupUnresolved)
		if ref.CorrelationID != "corr-node-77" || res.NodeClean || len(r.gh.snapshot()) != 0 {
			t.Errorf("refusal %+v, result %+v, gh %v", ref, res, r.gh.ops())
		}
		if r.level("runnerstart.teardown_refused") != slog.LevelError {
			t.Error("not at ERROR")
		}
	})
}

// TC-1220-26: a silent node is never a removal.
func TestTeardownSilentNode(t *testing.T) {
	online := time.Now()
	for name, c := range map[string]struct {
		node *proto.Node
		code Code
		kind inventory.Silence
	}{
		"old agent":   {&proto.Node{ID: tNode, AgentVersion: "2026.12.1", LastSeen: online}, CodeUnsupported, inventory.SilenceOldAgent},
		"unexplained": {&proto.Node{ID: tNode, AgentVersion: "2026.12.2-dev.300", LastSeen: online}, CodeAgentUnavailable, inventory.SilenceUnexplained},
		"offline":     {&proto.Node{ID: tNode, AgentVersion: "2026.12.2-dev.300", LastSeen: online.Add(-time.Hour)}, CodeAgentUnavailable, inventory.SilenceOffline},
		"unknown":     {nil, CodeAgentUnavailable, inventory.SilenceNodeUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			for op, call := range map[string]func(*rig) (TeardownResult, error){
				"release": func(r *rig) (TeardownResult, error) { return r.svc.Release(ctx(), testTeardown(tRunnerID)) },
				"retire":  func(r *rig) (TeardownResult, error) { return r.svc.Retire(ctx(), testTeardown(tRunnerID)) },
			} {
				r := teardownRig(t)
				r.bus.err = nats.ErrNoResponders
				r.svc.d.Explain = fakeExplain{node: c.node}
				res, err := call(r)
				ref := wantCode(t, err, c.code)
				want := inventory.ExplainNoResponder(c.node, proto.RunnerWorkerRemoveSubject(tNode))
				// F-1229-64: the explainer's sentence, inside teardown's own.
				wantMsg := tdNodeFailed + ": " + want.String() + "." + tdNext
				if want.Kind != c.kind || ref.Message != wantMsg {
					t.Errorf("%s: kind %v, message %q, want %q", op, want.Kind, ref.Message, wantMsg)
				}
				if c.kind == inventory.SilenceOldAgent && !strings.Contains(ref.Message, "update the node") {
					t.Errorf("%s: %q", op, ref.Message)
				}
				// No GitHub call after the node's silence.
				if res.NodeClean || res.RegistrationBusy || r.bus.ghSeen[len(r.bus.ghSeen)-1] != len(r.gh.snapshot()) {
					t.Errorf("%s: result %+v, deletes %v", op, res, r.deletes())
				}
				if r.level("runnerstart.teardown_refused") != slog.LevelError {
					t.Errorf("%s: not at ERROR", op)
				}
			}
			r := teardownRig(t)
			r.bus.err = nats.ErrNoResponders
			r.svc.d.Explain = fakeExplain{node: c.node}
			owned, err := r.svc.List(ctx(), tNode)
			wantCode(t, err, c.code)
			if owned != nil || len(r.gh.snapshot()) != 0 || r.bus.subj[0] != proto.RunnerWorkerListSubject(tNode) {
				t.Errorf("list %v, gh %v", owned, r.gh.ops())
			}
		})
	}
}

// TC-1220-27: one DELETE, no node request, no timer.
func TestRemoveRegistration(t *testing.T) {
	for name, c := range map[string]struct {
		a               answer
		removed, isBusy bool
		code            Code
		event           string
		level           slog.Level
	}{
		"204":   {removed, true, false, "", "runnerstart.registration_busy", 0},
		"busy":  {busy, false, true, "", "runnerstart.registration_busy", slog.LevelInfo},
		"other": {answer{400, tVirtualBody}, false, false, CodeGitHubUnavailable, "runnerstart.deregister_failed", slog.LevelError},
		"500":   {answer{500, tBusyBody[:40]}, false, false, CodeGitHubUnavailable, "runnerstart.deregister_failed", slog.LevelError},
	} {
		t.Run(name, func(t *testing.T) {
			r := teardownRig(t)
			r.gh.seq[opRemoveRunner] = []answer{c.a}
			res, err := r.svc.RemoveRegistration(ctx(), testTeardown(tRunnerID))
			if c.code == "" && err != nil {
				t.Fatal(err)
			}
			msg := ""
			if c.code != "" {
				msg = wantCode(t, err, c.code).Message + err.Error()
			}
			d := r.deletes()
			if len(d) != 1 || !strings.HasSuffix(d[0], "/agents/9123") || len(r.bus.subj) != 0 || len(r.sleep.waits) != 0 {
				t.Errorf("deletes %v, bus %v, sleeps %v", d, r.bus.subj, r.sleep.waits)
			}
			if res.RegistrationRemoved != c.removed || res.RegistrationBusy != c.isBusy || res.NodeClean {
				t.Errorf("result %+v", res)
			}
			if c.level != 0 || name == "busy" {
				if r.level(c.event) != c.level {
					t.Errorf("%s at %v", c.event, r.level(c.event))
				}
				for _, rec := range r.rec.Records() {
					if a := attrs(rec); a["event"] == c.event && a["runner_id"] != "9123" {
						t.Errorf("runner_id %q", a["runner_id"])
					}
				}
			}
			b, _ := json.Marshal(res)
			for _, s := range []string{msg, string(b), r.rec.Text()} {
				for _, body := range []string{"is running a job", "virtual runner groups", "innerException"} {
					if strings.Contains(s, body) {
						t.Errorf("GitHub's body is in %q", s)
					}
				}
			}
			r.noMarker(msg)
		})
	}
	r := teardownRig(t)
	_, err := r.svc.RemoveRegistration(ctx(), testTeardown(0))
	wantCode(t, err, CodeMalformed)
	if len(r.gh.snapshot()) != 0 {
		t.Errorf("gh %v", r.gh.ops())
	}
}

// TC-1220-28: the node is the subject's.
func TestDecodeExited(t *testing.T) {
	r := teardownRig(t)
	scope := proto.RunnerWorkerScope{PoolID: tPool, Generation: 5, AttemptID: tAttempt}
	body := func(node string) []byte {
		b, _ := json.Marshal(proto.RunnerWorkerExited{Version: 1, NodeID: node, Scope: scope, CorrelationID: "corr-1",
			Exit: proto.RunnerWorkerExit{ExitCode: 137, OOMKilled: true}})
		return b
	}
	rep, err := r.svc.DecodeExited(proto.RunnerWorkerExitedSubject(tNode), body(tNode))
	want := ExitReport{NodeID: tNode, Scope: scope, CorrelationID: "corr-1", Exit: proto.RunnerWorkerExit{ExitCode: 137, OOMKilled: true}}
	if err != nil || rep != want {
		t.Fatalf("%+v, %v", rep, err)
	}
	noScope, _ := json.Marshal(proto.RunnerWorkerExited{Version: 1, NodeID: tNode, CorrelationID: "c"})
	for name, c := range map[string]struct {
		subject string
		data    []byte
	}{
		"another node":    {proto.RunnerWorkerExitedSubject(tNode), body("c-2")},
		"malformed":       {proto.RunnerWorkerExitedSubject(tNode), []byte("{")},
		"no scope":        {proto.RunnerWorkerExitedSubject(tNode), noScope},
		"another subject": {proto.NodeEvtSubject(tNode, "runner.worker.started"), body(tNode)},
		"a cmd subject":   {proto.RunnerWorkerRemoveSubject(tNode), body(tNode)},
	} {
		if rep, err := r.svc.DecodeExited(c.subject, c.data); err == nil || rep != (ExitReport{}) {
			t.Errorf("%s: %+v, %v", name, rep, err)
		} else {
			wantCode(t, err, CodeMalformed)
		}
	}
}

// TC-1220-29: busy whatever the status; nothing else is.
func TestBusyDetection(t *testing.T) {
	long := `{"typeKey":"TaskAgentJobStillRunningException","pad":"` + strings.Repeat("x", refusedBodyBound) + `"}`
	for name, c := range map[string]struct {
		a      answer
		isBusy bool
	}{
		"captured 400": {busy, true},
		"409 typeName": {answer{409, `{"typeName":"X.JobStillRunningException, Y"}`}, true},
		"virtual 400":  {answer{400, tVirtualBody}, false},
		"over bound":   {answer{400, long}, false},
		"not JSON":     {answer{400, "TaskAgentJobStillRunningException"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := teardownRig(t)
			r.gh.seq[opRemoveRunner] = []answer{c.a}
			res, err := r.svc.RemoveRegistration(ctx(), testTeardown(tRunnerID))
			if c.isBusy {
				if err != nil || !res.RegistrationBusy {
					t.Fatalf("%+v, %v", res, err)
				}
				return
			}
			ref := wantCode(t, err, CodeGitHubUnavailable)
			var le *LookupError
			if !errors.As(err, &le) || le.Status != c.a.status || errors.Is(err, ErrRunnerBusy) {
				t.Errorf("cause %v", ref.Cause)
			}
			if r.level("runnerstart.deregister_failed") != slog.LevelError {
				t.Error("not at ERROR")
			}
			for _, s := range []string{err.Error(), causeText(ref.Cause)} {
				if strings.Contains(s, "typeKey") || strings.Contains(s, "virtual") || strings.Contains(s, "xxxx") {
					t.Errorf("body text in %q", s)
				}
			}
		})
	}
	// The unit: removeRunner's own error.
	r := teardownRig(t)
	r.gh.seq[opRemoveRunner] = []answer{busy}
	admin, _ := url.Parse(tAdminURL)
	err := r.svc.gh.removeRunner(ctx(), admin, newSecret([]byte("tok")), tRunnerID)
	var le *LookupError
	if !errors.Is(err, ErrRunnerBusy) || !errors.As(err, &le) || le.Status != 400 || strings.Contains(err.Error(), "running a job") {
		t.Errorf("%v", err)
	}
}

// TC-1220-31: every teardown record carries the fields, at its level, and
// no token.
func TestTeardownLogFields(t *testing.T) {
	check := func(t *testing.T, rec *logkittest.Recorder, event string, level slog.Level) {
		t.Helper()
		found := false
		for _, r := range rec.Records() {
			a := attrs(r)
			if a["event"] != event {
				continue
			}
			found = true
			if r.Level != level {
				t.Errorf("%s at %v, want %v", event, r.Level, level)
			}
			for k, v := range map[string]string{"component": "runnerstart", "app_id": tApp, "pool_id": tPool, "attempt_id": tAttempt,
				"node_id": tNode, "correlation_id": "corr-t", "target_key": "group:11", "runner_id": "9123"} {
				if a[k] != v {
					t.Errorf("%s: %s = %q, want %q", event, k, a[k], v)
				}
			}
			if _, ok := a["set_kind"]; !ok {
				t.Errorf("%s: no set_kind", event)
			}
		}
		if !found {
			t.Errorf("no %s record:\n%s", event, rec.Text())
		}
	}
	for name, c := range map[string]struct {
		replies []any
		gh      []answer
		call    func(*Service) error
		events  map[string]slog.Level
	}{
		"conflict": {nil, []answer{busy}, func(s *Service) error { _, err := s.Retire(ctx(), testTeardown(tRunnerID)); return err },
			map[string]slog.Level{"runnerstart.teardown_refused": slog.LevelWarn, "runnerstart.registration_busy": slog.LevelInfo}},
		"busy": {nil, []answer{busy}, func(s *Service) error { _, err := s.RemoveRegistration(ctx(), testTeardown(tRunnerID)); return err },
			map[string]slog.Level{"runnerstart.registration_busy": slog.LevelInfo, "runnerstart.remove_registration_done": slog.LevelInfo}},
		"unresolved": {[]any{unresolved}, nil, func(s *Service) error { _, err := s.Release(ctx(), testTeardown(tRunnerID)); return err },
			map[string]slog.Level{"runnerstart.teardown_refused": slog.LevelError}},
		"deregister failed": {nil, []answer{{500, ""}}, func(s *Service) error { _, err := s.RemoveRegistration(ctx(), testTeardown(tRunnerID)); return err },
			map[string]slog.Level{"runnerstart.deregister_failed": slog.LevelError}},
		"released": {[]any{removeOK}, []answer{removed}, func(s *Service) error { _, err := s.Release(ctx(), testTeardown(tRunnerID)); return err },
			map[string]slog.Level{"runnerstart.release_done": slog.LevelInfo}},
	} {
		t.Run(name, func(t *testing.T) {
			r := teardownRig(t, c.replies...)
			r.gh.seq[opRemoveRunner] = c.gh
			_ = c.call(r.svc)
			for e, l := range c.events {
				check(t, r.rec, e, l)
			}
			r.noMarker()
			r.allDestroyed()
		})
	}
	// unsupported and agent_unavailable, ERROR.
	for _, v := range []string{"2026.12.1", "2026.12.2-dev.300"} {
		r := teardownRig(t)
		r.bus.err = nats.ErrNoResponders
		r.svc.d.Explain = fakeExplain{node: &proto.Node{ID: tNode, AgentVersion: v, LastSeen: time.Now()}}
		_, _ = r.svc.Release(ctx(), testTeardown(tRunnerID))
		check(t, r.rec, "runnerstart.teardown_refused", slog.LevelError)
	}
	if !errorCodes[CodeAgentUnavailable] || errorCodes[CodeConflict] {
		t.Error("levels")
	}
}

// TC-1220-23: the api's sentence is the agent's remedy, word for word.
func TestCleanupUnresolvedSentence(t *testing.T) {
	const want = "Rasputin could not verify that this runner worker was removed, so the board stays out of the pool. Find this correlation ID in the node's agent log, remove the containers or networks it names, then restart the node's agent; the removal is retried when the node comes back."
	if sentences[CodeCleanupUnresolved] != want || proto.RunnerWorkerCleanupUnresolvedMessage != want {
		t.Errorf("%q", sentences[CodeCleanupUnresolved])
	}
}

// TC-1220-41, the api half: Explain reads an online node that draws no
// responder on either new verb by the floor.
func TestTeardownVerbFloorExplain(t *testing.T) {
	for _, subject := range []string{proto.RunnerWorkerRemoveSubject(tNode), proto.RunnerWorkerListSubject(tNode)} {
		for v, want := range map[string]inventory.Silence{
			"2026.12.2-dev.254": inventory.SilenceOldAgent, "2026.12.1": inventory.SilenceOldAgent, "2026.12.0": inventory.SilenceOldAgent,
			"2026.12.2-dev.255": inventory.SilenceUnexplained, "2026.12.2-dev.256": inventory.SilenceUnexplained,
			"2027.01.0-dev.255": inventory.SilenceUnexplained, "2027.01.0-dev.256": inventory.SilenceUnexplained, "2027.01.0": inventory.SilenceUnexplained,
		} {
			n := inventory.ExplainNoResponder(&proto.Node{ID: tNode, AgentVersion: v, LastSeen: time.Now()}, subject)
			if n.Kind != want {
				t.Errorf("%s at %s: %v, want %v", subject, v, n.Kind, want)
			}
		}
	}
}

// List answers the node's owned attempts and refuses a refusing node.
func TestList(t *testing.T) {
	owned := []proto.RunnerWorkerOwned{{Scope: proto.RunnerWorkerScope{PoolID: tPool, Generation: 5, AttemptID: tAttempt}, CorrelationID: "c", State: proto.RunnerWorkerOwnedExited}}
	r := teardownRig(t, proto.RunnerWorkerListAck{OK: true, Owned: owned})
	got, err := r.svc.List(ctx(), tNode)
	if err != nil || len(got) != 1 || got[0].State != proto.RunnerWorkerOwnedExited {
		t.Fatalf("%+v, %v", got, err)
	}
	var cmd proto.RunnerWorkerListCmd
	if json.Unmarshal(r.bus.copy[0], &cmd) != nil || cmd.Validate() != nil || cmd.NodeID != tNode {
		t.Errorf("command %s", r.bus.copy[0])
	}
	r = teardownRig(t, proto.RunnerWorkerListAck{Refusal: proto.RunnerWorkerRuntimeError})
	_, err = r.svc.List(ctx(), tNode)
	wantCode(t, err, CodeNodeRefused)
	_, err = r.svc.List(ctx(), "")
	wantCode(t, err, CodeMalformed)
}

// TC-1229-67: Stop is the node's remove with StopRunning, then one DELETE
// of the recorded runner, through the same nodeRemove and deregister as
// Release and Retire.
func TestStop_TC1229_67(t *testing.T) {
	t.Run("removed", func(t *testing.T) {
		r := teardownRig(t, removeOK)
		r.gh.seq[opRemoveRunner] = []answer{removed}
		res, err := r.svc.Stop(ctx(), testTeardown(tRunnerID))
		if err != nil || !res.NodeClean || !res.RegistrationRemoved || res.RegistrationBusy {
			t.Fatalf("result %+v, %v", res, err)
		}
		d := r.deletes()
		if !eqBools(r.stops(), []bool{true}) || r.bus.ghSeen[0] != 0 || len(d) != 1 ||
			!strings.HasSuffix(d[0], "/_apis/distributedtask/pools/0/agents/9123") {
			t.Errorf("stops %v, gh calls before the node %v, deletes %v", r.stops(), r.bus.ghSeen, d)
		}
		r.allDestroyed()
	})
	t.Run("busy DELETE", func(t *testing.T) {
		r := teardownRig(t, removeOK)
		r.gh.seq[opRemoveRunner] = []answer{busy}
		res, err := r.svc.Stop(ctx(), testTeardown(tRunnerID))
		if err != nil || !res.NodeClean || !res.RegistrationBusy || res.RegistrationRemoved || len(r.deletes()) != 1 {
			t.Errorf("result %+v, %v, deletes %v", res, err, r.deletes())
		}
	})
	t.Run("cleanup unresolved", func(t *testing.T) {
		r := teardownRig(t, unresolved)
		res, err := r.svc.Stop(ctx(), testTeardown(tRunnerID))
		ref := wantCode(t, err, CodeCleanupUnresolved)
		if ref.CorrelationID != "corr-node-77" || res.NodeClean || len(r.gh.snapshot()) != 0 {
			t.Errorf("refusal %+v, result %+v, gh %v", ref, res, r.gh.ops())
		}
	})
	t.Run("no runner", func(t *testing.T) {
		r := teardownRig(t, removeOK)
		res, err := r.svc.Stop(ctx(), testTeardown(0))
		if err != nil || !res.NodeClean || len(r.gh.snapshot()) != 0 || r.tokens.calls != 0 || !eqBools(r.stops(), []bool{true}) {
			t.Errorf("result %+v, %v, gh %v, stops %v", res, err, r.gh.ops(), r.stops())
		}
	})
	t.Run("one request path", func(t *testing.T) {
		src, err := os.ReadFile("teardown.go")
		if err != nil {
			t.Fatal(err)
		}
		body := string(src)
		i := strings.Index(body, "func (t *teardown) stop(")
		if i < 0 {
			t.Fatal("no stop")
		}
		fn := body[i : i+strings.Index(body[i:], "\n}\n")]
		if !strings.Contains(fn, "t.nodeRemove(ctx, true, res)") || !strings.Contains(fn, "t.deregister(ctx, res)") ||
			strings.Contains(fn, "s.request(") || strings.Contains(fn, "removeRunner(") {
			t.Errorf("stop does not reuse nodeRemove and deregister alone:\n%s", fn)
		}
	})
}

// F-1229-64: every code a teardown returns carries teardown's own sentence,
// saying what failed and what happens next, never the start path's.
func TestTeardownSentences_F1229_64(t *testing.T) {
	const next = " The pool's reservation is kept, and the removal is tried again at the next job completion, node registration or api start."
	const ghFail = "Rasputin could not remove the runner from GitHub." + next
	cases := map[string]struct {
		rig  func(t *testing.T) *rig
		call func(*rig) (TeardownResult, error)
		code Code
		want string
	}{
		"malformed": {func(t *testing.T) *rig { return teardownRig(t) },
			func(r *rig) (TeardownResult, error) { return r.svc.RemoveRegistration(ctx(), testTeardown(0)) }, CodeMalformed,
			"The request to remove the runner is malformed, so nothing was sent to GitHub or the node. The pool's reservation is kept."},
		"github unavailable, remove registration": {func(t *testing.T) *rig {
			r := teardownRig(t)
			r.gh.seq[opRemoveRunner] = []answer{{500, ""}}
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.RemoveRegistration(ctx(), testTeardown(tRunnerID)) }, CodeGitHubUnavailable, ghFail},
		"github unavailable, retire": {func(t *testing.T) *rig {
			r := teardownRig(t)
			r.gh.seq[opRemoveRunner] = []answer{{400, tVirtualBody}}
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.Retire(ctx(), testTeardown(tRunnerID)) }, CodeGitHubUnavailable, ghFail},
		"github unavailable, release after a clean node": {func(t *testing.T) *rig {
			r := teardownRig(t, removeOK)
			r.gh.seq[opRemoveRunner] = []answer{{500, ""}}
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.Release(ctx(), testTeardown(tRunnerID)) }, CodeGitHubUnavailable, ghFail},
		"app unreadable": {func(t *testing.T) *rig {
			r := teardownRig(t)
			r.svc.d.Apps = fakeApps{err: errors.New("db gone")}
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.RemoveRegistration(ctx(), testTeardown(tRunnerID)) }, CodeAppUnreadable,
			"Rasputin could not remove the runner from GitHub. The pool's app record could not be read." + next},
		"node refused": {func(t *testing.T) *rig {
			return teardownRig(t, proto.RunnerWorkerRemoveAck{Refusal: "scope_mismatch", CorrelationID: "corr-t"})
		}, func(r *rig) (TeardownResult, error) { return r.svc.Release(ctx(), testTeardown(tRunnerID)) }, CodeNodeRefused,
			"The node refused to stop and remove the runner's worker." + next},
		"agent unavailable": {func(t *testing.T) *rig {
			r := teardownRig(t)
			r.bus.err = errors.New("bus closed")
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.Stop(ctx(), testTeardown(tRunnerID)) }, CodeAgentUnavailable,
			"The node's agent did not answer the request to stop and remove the runner's worker." + next},
		"conflict": {func(t *testing.T) *rig {
			r := teardownRig(t)
			r.gh.seq[opRemoveRunner] = []answer{busy}
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.Retire(ctx(), testTeardown(tRunnerID)) }, CodeConflict,
			"GitHub still counts a job on this runner, so its worker was left running; it is removed after the job ends."},
		"cleanup unresolved": {func(t *testing.T) *rig { return teardownRig(t, unresolved) },
			func(r *rig) (TeardownResult, error) { return r.svc.Stop(ctx(), testTeardown(tRunnerID)) }, CodeCleanupUnresolved,
			proto.RunnerWorkerCleanupUnresolvedMessage},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := c.rig(t)
			_, err := c.call(r)
			ref := wantCode(t, err, c.code)
			if ref.Message != c.want {
				t.Errorf("message %q, want %q", ref.Message, c.want)
			}
			if strings.Contains(ref.Message, "the start") || strings.Contains(ref.Message, "register the runner") {
				t.Errorf("a start sentence: %q", ref.Message)
			}
		})
	}
	// CodeEncodeFailed cannot be provoked: the remove command always encodes.
	tr := &teardown{}
	if got := tr.sentence(refusal(CodeEncodeFailed, false, nil)); got !=
		"The api could not encode the request to stop and remove the runner's worker, so the node was not asked."+next {
		t.Errorf("encode failed: %q", got)
	}
}

// F-1229-64: a stop the node does not verify is never a removal. A node that
// answers a stop request with its worker still running is CodeNodeRefused,
// with NodeClean false and nothing sent to GitHub, for every op that stops.
func TestFailedStopIsNeverReleased_F1229_64(t *testing.T) {
	for op, c := range map[string]struct {
		rig  func(t *testing.T) *rig
		call func(*rig) (TeardownResult, error)
		ghOK int // GitHub calls made before the stop
	}{
		"stop": {func(t *testing.T) *rig { return teardownRig(t, nodeRunning) },
			func(r *rig) (TeardownResult, error) { return r.svc.Stop(ctx(), testTeardown(tRunnerID)) }, 0},
		"release": {func(t *testing.T) *rig {
			r := teardownRig(t, nodeRunning, nodeRunning)
			r.gh.seq[opRemoveRunner] = []answer{removed}
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.Release(ctx(), testTeardown(tRunnerID)) }, 1},
		"retire": {func(t *testing.T) *rig {
			r := teardownRig(t, nodeRunning)
			r.gh.seq[opRemoveRunner] = []answer{removed}
			return r
		}, func(r *rig) (TeardownResult, error) { return r.svc.Retire(ctx(), testTeardown(tRunnerID)) }, 1},
	} {
		t.Run(op, func(t *testing.T) {
			r := c.rig(t)
			res, err := c.call(r)
			wantCode(t, err, CodeNodeRefused)
			if res.NodeClean || len(r.deletes()) != c.ghOK {
				t.Errorf("result %+v, deletes %v", res, r.deletes())
			}
			if s := r.stops(); len(s) == 0 || !s[len(s)-1] {
				t.Errorf("the last remove was not a stop: %v", s)
			}
		})
	}
}
