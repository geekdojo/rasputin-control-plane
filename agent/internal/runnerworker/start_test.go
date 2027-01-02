package runnerworker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// tMarker is the synthetic registration: base64 of a per-test marker.
const tMarker = "UkFTUFVUSU4tUlcxMjE5LU1BUktFUg=="

func testStart(gen uint64) proto.RunnerWorkerStartCmd {
	return proto.RunnerWorkerStartCmd{Version: 1, Admission: testCmd(gen), EncodedJITConfig: tMarker}
}

func wantStartRefusal(t *testing.T, ack proto.RunnerWorkerStartAck, code proto.RunnerWorkerRefusal) {
	t.Helper()
	if ack.OK || ack.Refusal != code {
		t.Fatalf("ack = %+v, want refusal %s", ack, code)
	}
}

// noMarker fails if the marker is in the harness's log records or in s.
func (h *harness) noMarker(t *testing.T, s ...string) {
	t.Helper()
	h.recsMu.Lock()
	all := fmt.Sprint(h.recs)
	h.recsMu.Unlock()
	for _, x := range append(s, all) {
		if strings.Contains(x, tMarker) {
			t.Fatalf("the registration leaked: %s", x)
		}
	}
}

// TC-1219-15: a start runs its steps in order and writes the registration
// once, on the worker's stdin.
func TestStartOrder(t *testing.T) {
	h := newHarness(t)
	h.persistWorker(5)
	ack := h.svc.Start(ctx, testStart(5))
	if !ack.OK {
		t.Fatalf("ack %+v", ack)
	}
	order := []string{"Load", "Info", "Containers", "DiskFree(" + tRoot + ")", "Lookup", "Inspect(" + tWorker + ")", "Verify",
		"Save(5)", "StartWithStdin(" + tWorker + ")"}
	last := -1
	calls := h.log.snapshot()
	for _, step := range order {
		i := slices.IndexFunc(calls[last+1:], func(c string) bool { return c == step || strings.HasPrefix(c, step+"(") })
		if i < 0 {
			t.Fatalf("step %s missing after position %d: %v", step, last, calls)
		}
		last += i + 1
	}
	if len(h.rt.started) != 1 || h.rt.started[0].line != tMarker || h.rt.started[0].ready != proto.RunnerWorkerShimReadyLine {
		t.Fatalf("started %+v", h.rt.started)
	}
	if rec := h.store.get(); !rec.Started || !rec.holds(testCmd(5).Scope) {
		t.Errorf("the start was not recorded: %+v", rec)
	}
	if h.log.has("Create") || h.log.has("Remove") || h.log.has("Prepare") {
		t.Errorf("a start created, removed or prepared: %v", calls)
	}
	h.noMarker(t, fmt.Sprint(ack))
}

// TC-1219-15: every refusal stops before the write, with its code's
// sentence and no registration anywhere.
func TestStartRefusals(t *testing.T) {
	rows := []struct {
		name string
		mod  func(h *harness, c *proto.RunnerWorkerStartCmd)
		want proto.RunnerWorkerRefusal
	}{
		{"version", func(_ *harness, c *proto.RunnerWorkerStartCmd) { c.Version = 2 }, proto.RunnerWorkerUnsupportedVersion},
		{"malformed registration", func(_ *harness, c *proto.RunnerWorkerStartCmd) { c.EncodedJITConfig = tMarker + "\n" }, proto.RunnerWorkerMalformed},
		{"malformed admission", func(_ *harness, c *proto.RunnerWorkerStartCmd) { c.Admission.Reach.EgressMode = "" }, proto.RunnerWorkerMalformed},
		{"wrong node", func(_ *harness, c *proto.RunnerWorkerStartCmd) { c.Admission.NodeID = "n2" }, proto.RunnerWorkerWrongNode},
		{"stale fence", func(h *harness, _ *proto.RunnerWorkerStartCmd) { h.store.rec.Generation = 6 }, proto.RunnerWorkerStaleGeneration},
		{"other attempt's fence", func(h *harness, _ *proto.RunnerWorkerStartCmd) { h.store.rec.AttemptID = tOther }, proto.RunnerWorkerStaleGeneration},
		{"already started", func(h *harness, _ *proto.RunnerWorkerStartCmd) { h.store.rec.Started = true }, proto.RunnerWorkerAlreadyStarted},
		{"unreadable fence", func(h *harness, _ *proto.RunnerWorkerStartCmd) { h.store.loadErr = errors.New("eio") },
			proto.RunnerWorkerGenerationRecordUnreadable},
		{"recheck conflict", func(h *harness, _ *proto.RunnerWorkerStartCmd) {
			h.rt.lists[0] = append(h.rt.lists[0], docker.WorkerContainer{ID: "w-old",
				Labels: workerLabels(tNode, proto.RunnerWorkerScope{PoolID: tPool, Generation: 3, AttemptID: tOther})})
		}, proto.RunnerWorkerConflict},
		{"capacity", func(h *harness, _ *proto.RunnerWorkerStartCmd) { h.rt.info.MemTotal = 1 << 20 }, proto.RunnerWorkerInsufficientCapacity},
		{"limit", func(h *harness, _ *proto.RunnerWorkerStartCmd) {
			h.rt.mutate = func(o *docker.ObservedWorker) { o.Privileged = true }
		}, proto.RunnerWorkerLimitNotEnforced},
		{"network verify", func(h *harness, _ *proto.RunnerWorkerStartCmd) { h.net.verifyErr = errors.New("rule gone") },
			proto.RunnerWorkerNetworkPolicyUnavailable},
		{"save", func(h *harness, _ *proto.RunnerWorkerStartCmd) { h.store.saveErr = errors.New("eio") }, proto.RunnerWorkerRuntimeError},
		{"start failed", func(h *harness, _ *proto.RunnerWorkerStartCmd) {
			h.rt.startErr = fmt.Errorf("%w: exited first", docker.ErrWorkerNotReady)
		}, proto.RunnerWorkerStartFailed},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			h.persistWorker(5)
			c := testStart(5)
			r.mod(h, &c)
			ack := h.svc.Start(ctx, c)
			wantStartRefusal(t, ack, r.want)
			if ack.Message != messages[r.want] && r.want != proto.RunnerWorkerRuntimeError {
				t.Errorf("message %q, want %q", ack.Message, messages[r.want])
			}
			if !sentence.MatchString(ack.Message) {
				t.Errorf("message %q is not a sentence", ack.Message)
			}
			wantStarts := 0
			if r.want == proto.RunnerWorkerStartFailed {
				wantStarts = 1
			}
			if n := h.log.count("StartWithStdin"); n != wantStarts {
				t.Errorf("StartWithStdin called %d times, want %d", n, wantStarts)
			}
			if r.want == proto.RunnerWorkerUnsupportedVersion && !slices.Equal(ack.SupportedVersions, []int{1}) {
				t.Errorf("SupportedVersions %v", ack.SupportedVersions)
			}
			if r.want == proto.RunnerWorkerStaleGeneration && ack.CurrentGeneration != h.store.get().Generation {
				t.Errorf("CurrentGeneration %d", ack.CurrentGeneration)
			}
			if recs := h.records("runnerworker.refused"); len(recs) != 1 || recs[0].attrs["reason"] != string(r.want) {
				t.Errorf("refusal records %v", recs)
			}
			h.noMarker(t, fmt.Sprint(ack))
		})
	}
}

// TC-1219-16: a started worker answers already_started across a restart,
// and the record holds no registration.
func TestStartOnceAcrossRestart(t *testing.T) {
	h := newHarness(t)
	h.persistWorker(5)
	dir := filepath.Join(t.TempDir(), "runner-worker")
	store := NewFileGenerationStore(dir)
	if err := store.Save(h.store.rec); err != nil {
		t.Fatal(err)
	}
	h.svc.o.Store = store
	if ack := h.svc.Start(ctx, testStart(5)); !ack.OK {
		t.Fatalf("first start %+v", ack)
	}
	o := h.svc.o
	o.Store = NewFileGenerationStore(dir)
	again, err := NewService(o)
	if err != nil {
		t.Fatal(err)
	}
	wantStartRefusal(t, again.Start(ctx, testStart(5)), proto.RunnerWorkerAlreadyStarted)
	wantStartRefusal(t, h.svc.Start(ctx, testStart(5)), proto.RunnerWorkerAlreadyStarted)
	if n := len(h.rt.started); n != 1 {
		t.Fatalf("%d StartWithStdin calls, want 1", n)
	}
	b, err := os.ReadFile(filepath.Join(dir, reservationFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(tMarker)) || !bytes.Contains(b, []byte(`"started":true`)) {
		t.Fatalf("reservation.json = %s", b)
	}
}

// TC-1230-26 (rebuild half; replaces TC-1219-17's recheck half, whose
// free-memory check is gone): admission, replay, recheck and start all
// rebuild the spec from the same info, so the worker an admission created
// verifies clean at each, at the worker's OOM score.
func TestRebuildsTheSameSpec(t *testing.T) {
	h := newHarness(t)
	cmd := testCmd(5)
	if ack := h.svc.Admit(ctx, cmd); !ack.OK {
		t.Fatalf("admit %+v", ack)
	}
	created := h.rt.created[0]
	h.rt.inspect = func(string) (docker.ObservedWorker, error) { return goodObserved(created, tWorker), nil }
	if ack := h.svc.Admit(ctx, cmd); !ack.OK || !ack.Replayed {
		t.Fatalf("replay %+v", ack)
	}
	if err := h.svc.Recheck(ctx, cmd); err != nil {
		t.Fatalf("Recheck = %v", err)
	}
	if ack := h.svc.Start(ctx, testStart(5)); !ack.OK {
		t.Fatalf("start %+v", ack)
	}
	if h.log.has("Remove") {
		t.Errorf("a rebuild removed the worker: %v", h.log.snapshot())
	}
}

// TC-1219-18: start bodies that do not decode are refused, and no ack or
// log record carries the registration.
func TestHandleStartDecode(t *testing.T) {
	good, err := json.Marshal(testStart(5))
	if err != nil {
		t.Fatal(err)
	}
	g := string(good)
	rows := []struct {
		name, body string
		want       proto.RunnerWorkerRefusal
	}{
		{"unknown field", strings.TrimSuffix(g, "}") + `,"privileged":true}`, proto.RunnerWorkerMalformed},
		{"trailing data", g + `{"x":"` + tMarker + `"}`, proto.RunnerWorkerMalformed},
		{"version 2", strings.Replace(g, `"version":1,"admission"`, `"version":2,"admission"`, 1), proto.RunnerWorkerUnsupportedVersion},
		{"no version", strings.Replace(g, `"version":1,"admission"`, `"admission"`, 1), proto.RunnerWorkerUnsupportedVersion},
		{"numeric registration", strings.Replace(g, `"`+tMarker+`"`, `12345`, 1), proto.RunnerWorkerMalformed},
		{"unterminated string", `{"version":1,"encodedJITConfig":"` + tMarker, proto.RunnerWorkerMalformed},
		{"bad escape after the marker", `{"version":1,"encodedJITConfig":"` + tMarker + `\q"}`, proto.RunnerWorkerMalformed},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var buf bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&buf, nil))
			v := &recordingVerbs{}
			ack := handleStart(ctx, tNode, v, log, []byte(r.body))
			wantStartRefusal(t, ack, r.want)
			if len(v.starts) != 0 {
				t.Fatal("the service was called")
			}
			if r.want == proto.RunnerWorkerUnsupportedVersion && !slices.Equal(ack.SupportedVersions, []int{1}) {
				t.Errorf("SupportedVersions %v", ack.SupportedVersions)
			}
			out, _ := json.Marshal(ack)
			if strings.Contains(buf.String(), tMarker[:12]) || strings.Contains(string(out), tMarker[:12]) {
				t.Fatalf("the registration leaked: %s %s", buf.String(), out)
			}
		})
	}
	v := &recordingVerbs{}
	if ack := handleStart(ctx, tNode, v, discardLog(), good); !ack.OK || len(v.starts) != 1 || v.starts[0].EncodedJITConfig != tMarker {
		t.Fatalf("a valid body: %+v, %v", ack, v.starts)
	}
}

// TC-1219-19: the worker's own proxy, carrying its exact scope labels,
// passes both scans; a proxy with another generation's labels conflicts.
func TestExclusivityWithTheProxy(t *testing.T) {
	cmd := testCmd(5)
	proxy := func(scope proto.RunnerWorkerScope) docker.WorkerContainer {
		l := proto.RunnerWorkerScopeLabels(tNode, scope)
		l["com.docker.compose.project"] = "rrp-5"
		l["rasputin.runnernet"] = "5"
		return docker.WorkerContainer{ID: "proxy1", Name: "rrp-5-proxy", Labels: l}
	}
	h := newHarness(t)
	h.rt.lists = [][]docker.WorkerContainer{{proxy(cmd.Scope)}}
	if ack := h.svc.Admit(ctx, cmd); !ack.OK {
		t.Fatalf("beside its own proxy: %+v", ack)
	}
	if n := h.log.count("Containers"); n != 2 {
		t.Errorf("%d scans, want both", n)
	}
	h = newHarness(t)
	other := cmd.Scope
	other.Generation = 4
	h.rt.lists = [][]docker.WorkerContainer{{proxy(other)}}
	ack := h.svc.Admit(ctx, cmd)
	wantRefusal(t, ack, proto.RunnerWorkerConflict)
	if recs := h.records("runnerworker.refused"); len(recs) != 1 || !slices.Equal(recs[0].attrs["conflicts"].([]string), []string{"proxy1"}) {
		t.Errorf("conflict records %v", recs)
	}
}

// TC-1219-14: verify requires the networks, the attachment environment and
// the image's hook environment, and names each mismatch.
func TestVerifyNetworksAndHookEnv(t *testing.T) {
	att := testAtt()
	att.Networks = []string{"rrpi5", "rrps5"}
	spec := buildSpec(tNode, testCmd(5), testBudget(), att)
	if bad := verify(spec, goodObserved(spec, tWorker)); len(bad) != 0 {
		t.Fatalf("a faithful worker: %v", bad)
	}
	hook := "ACTIONS_RUNNER_HOOK_JOB_STARTED"
	setEnv := func(o *docker.ObservedWorker, key, value string, drop bool) {
		o.Env = slices.DeleteFunc(slices.Clone(o.Env), func(e string) bool { return strings.HasPrefix(e, key+"=") })
		if !drop {
			o.Env = append(o.Env, key+"="+value)
		}
	}
	rows := []struct {
		name, field string
		mod         func(o *docker.ObservedWorker)
	}{
		{"NetworkMode not the first network", "NetworkMode", func(o *docker.ObservedWorker) { o.NetworkMode = "rrps5" }},
		{"an extra network", "Networks", func(o *docker.ObservedWorker) { o.Networks = append(o.Networks, "bridge") }},
		{"a missing network", "Networks", func(o *docker.ObservedWorker) { o.Networks = []string{"rrpi5"} }},
		{"an attachment variable missing", "Config.Env[HTTP_PROXY]", func(o *docker.ObservedWorker) { setEnv(o, "HTTP_PROXY", "", true) }},
		{"an attachment variable changed", "Config.Env[https_proxy]", func(o *docker.ObservedWorker) { setEnv(o, "https_proxy", "http://evil:1", false) }},
		{"the hook missing", "Config.Env[" + hook + "]", func(o *docker.ObservedWorker) { setEnv(o, hook, "", true) }},
		{"the hook changed", "Config.Env[" + hook + "]", func(o *docker.ObservedWorker) { setEnv(o, hook, "/tmp/x.sh", false) }},
		{"jobgate container flag missing", "Config.Env[RASPUTIN_JOBGATE_CONTAINER]", func(o *docker.ObservedWorker) {
			setEnv(o, "RASPUTIN_JOBGATE_CONTAINER", "", true)
		}},
		{"jobgate container flag not 1", "Config.Env[RASPUTIN_JOBGATE_CONTAINER]", func(o *docker.ObservedWorker) {
			setEnv(o, "RASPUTIN_JOBGATE_CONTAINER", "0", false)
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			o := goodObserved(spec, tWorker)
			r.mod(&o)
			if bad := verify(spec, o); !slices.Contains(bad, r.field) {
				t.Fatalf("verify = %v, want %s named", bad, r.field)
			}
		})
	}
	// Admission of a hookless image is refused and rolled back.
	h := newHarness(t)
	h.rt.mutate = func(o *docker.ObservedWorker) { setEnv(o, hook, "", true) }
	wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerLimitNotEnforced)
	if !slices.Equal(h.rt.removed, []string{tWorker}) || !h.log.has("Release") {
		t.Fatalf("rollback: removed %v, calls %v", h.rt.removed, h.log.snapshot())
	}
}

// TC-1219-47: an attachment environment key that is not exactly one of the
// six proxy variables is refused before Create, and before the write.
func TestAttachmentEnvAllowlist(t *testing.T) {
	refused := []string{"ACTIONS_RUNNER_HOOK_JOB_STARTED", "ACTIONS_RUNNER_FOO", "RASPUTIN_JOBGATE_CONTAINER",
		"actions_runner_hook_job_started", "Http_Proxy", "PATH"}
	for _, k := range refused {
		t.Run("admit "+k, func(t *testing.T) {
			h := newHarness(t)
			h.net.att.Env = map[string]string{"HTTP_PROXY": "http://rrp-proxy:3128", k: "x"}
			wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerNetworkPolicyUnavailable)
			if h.log.has("Create") || !h.log.has("Release") {
				t.Fatalf("calls %v", h.log.snapshot())
			}
		})
		t.Run("start "+k, func(t *testing.T) {
			h := newHarness(t)
			h.persistWorker(5)
			h.net.lookup.Env = map[string]string{"HTTP_PROXY": "http://rrp-proxy:3128", k: "x"}
			wantStartRefusal(t, h.svc.Start(ctx, testStart(5)), proto.RunnerWorkerNetworkPolicyUnavailable)
			if h.log.has("StartWithStdin") {
				t.Fatal("the registration was written")
			}
		})
	}
	h := newHarness(t)
	h.net.att.Env = map[string]string{}
	for k := range allowedAttachmentEnv {
		h.net.att.Env[k] = "http://rrp-proxy:3128"
	}
	if len(h.net.att.Env) != 6 {
		t.Fatalf("%d allowed keys, want 6", len(h.net.att.Env))
	}
	if ack := h.svc.Admit(ctx, testCmd(1)); !ack.OK {
		t.Fatalf("the six proxy variables: %+v", ack)
	}
	if got := h.rt.created[0].Env; len(got) != 6 {
		t.Errorf("Create env %v", got)
	}
	h = newHarness(t)
	h.net.att = NetworkAttachment{}
	wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerNetworkPolicyUnavailable)
}

// TC-1219-23: a record from the previous release reads as not started, and
// the previous release reads a started record.
func TestReservationUpgradeAndDowngrade(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runner-worker")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := `{"poolId":"` + tPool + `","generation":7,"attemptId":"` + tAttempt + `"}`
	if err := os.WriteFile(filepath.Join(dir, reservationFile), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewFileGenerationStore(dir).Load()
	if err != nil || r.Started || r.Generation != 7 {
		t.Fatalf("previous release's record = %+v, %v", r, err)
	}
	r.Started = true
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	// The previous release's Reservation, field for field.
	var prev struct {
		PoolID     string `json:"poolId"`
		Generation uint64 `json:"generation"`
		AttemptID  string `json:"attemptId"`
	}
	if err := json.Unmarshal(b, &prev); err != nil || prev.Generation != 7 || prev.AttemptID != tAttempt {
		t.Fatalf("the previous release reads %+v, %v", prev, err)
	}
}
