package proto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	rwTestPool    = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	rwTestAttempt = "01BX5ZZKBKACTAV9WEVGEMMVRZ"
	rwTestDigest  = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func validAdmitCmd() RunnerWorkerAdmitCmd {
	return RunnerWorkerAdmitCmd{
		Version: RunnerWorkerOpVersion, NodeID: "n1", CorrelationID: "corr-1",
		Scope: RunnerWorkerScope{PoolID: rwTestPool, Generation: 5, AttemptID: rwTestAttempt},
		Image: RunnerWorkerImage{Repository: RunnerWorkerRepository, Arch: "arm64", Digest: rwTestDigest},
		Budget: RunnerWorkerBudget{
			CPUMillis: 1000, MemoryBytes: 512 << 20, Pids: 256, MinFreeDiskBytes: 1 << 30,
			Scratch: RunnerWorkerScratch{HomeBytes: 64 << 20, WorkBytes: 128 << 20, TmpBytes: 64 << 20, DiagBytes: 16 << 20, CredBytes: 1 << 20},
		},
		Reach: RunnerWorkerReach{EgressMode: "github"},
	}
}

func validPreloadCmd() RunnerWorkerPreloadCmd {
	return RunnerWorkerPreloadCmd{
		Version: RunnerWorkerOpVersion, NodeID: "n1", CorrelationID: "corr-1",
		Image:            RunnerWorkerImage{Repository: RunnerWorkerRepository, Arch: "amd64", Digest: rwTestDigest},
		MinFreeDiskBytes: 2 << 30,
	}
}

// TC-1217-01: every broken field of the admit command is refused, and the
// valid command passes.
func TestRunnerWorkerAdmitCmdValidate(t *testing.T) {
	if err := validAdmitCmd().Validate(); err != nil {
		t.Fatalf("valid command refused: %v", err)
	}
	rows := []struct {
		name   string
		break_ func(*RunnerWorkerAdmitCmd)
	}{
		{"pool not a ULID", func(c *RunnerWorkerAdmitCmd) { c.Scope.PoolID = "pool-1" }},
		{"attempt not a ULID", func(c *RunnerWorkerAdmitCmd) { c.Scope.AttemptID = "01BX5ZZKBKACTAV9WEVGEMMVR!" }},
		{"generation 0", func(c *RunnerWorkerAdmitCmd) { c.Scope.Generation = 0 }},
		{"repository with a tag", func(c *RunnerWorkerAdmitCmd) { c.Image.Repository = RunnerWorkerRepository + ":latest" }},
		{"empty repository", func(c *RunnerWorkerAdmitCmd) { c.Image.Repository = "" }},
		{"digest not sha256", func(c *RunnerWorkerAdmitCmd) { c.Image.Digest = "md5:0123" }},
		{"digest uppercase hex", func(c *RunnerWorkerAdmitCmd) { c.Image.Digest = strings.ToUpper(rwTestDigest) }},
		{"digest short", func(c *RunnerWorkerAdmitCmd) { c.Image.Digest = rwTestDigest[:70] }},
		{"arch 386", func(c *RunnerWorkerAdmitCmd) { c.Image.Arch = "386" }},
		{"cpuMillis 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.CPUMillis = 0 }},
		{"memoryBytes 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.MemoryBytes = 0 }},
		{"pids 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.Pids = 0 }},
		{"minFreeDiskBytes 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.MinFreeDiskBytes = 0 }},
		{"homeBytes 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.Scratch.HomeBytes = 0 }},
		{"workBytes 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.Scratch.WorkBytes = 0 }},
		{"tmpBytes 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.Scratch.TmpBytes = 0 }},
		{"diagBytes 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.Scratch.DiagBytes = 0 }},
		{"credBytes 0", func(c *RunnerWorkerAdmitCmd) { c.Budget.Scratch.CredBytes = 0 }},
		{"pids 4097", func(c *RunnerWorkerAdmitCmd) { c.Budget.Pids = 4097 }},
		{"scratch under 1 MiB", func(c *RunnerWorkerAdmitCmd) { c.Budget.Scratch.CredBytes = 1<<20 - 1 }},
		{"scratch sum above memory", func(c *RunnerWorkerAdmitCmd) { c.Budget.MemoryBytes = 273<<20 - 1 }},
		{"scratch sum wraps", func(c *RunnerWorkerAdmitCmd) {
			c.Budget.MemoryBytes = ^uint64(0)
			c.Budget.Scratch.WorkBytes = ^uint64(0) - 10
		}},
		{"correlation id empty", func(c *RunnerWorkerAdmitCmd) { c.CorrelationID = "" }},
		{"correlation id 129 chars", func(c *RunnerWorkerAdmitCmd) { c.CorrelationID = strings.Repeat("a", 129) }},
		{"correlation id with a space", func(c *RunnerWorkerAdmitCmd) { c.CorrelationID = "corr 1" }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			c := validAdmitCmd()
			r.break_(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("Validate accepted the broken command")
			}
		})
	}
	t.Run("boundaries pass", func(t *testing.T) {
		c := validAdmitCmd()
		c.Budget.Pids = 4096
		c.CorrelationID = strings.Repeat("A", 128)
		c.Budget.MemoryBytes = 273 << 20 // exactly the scratch sum
		if err := c.Validate(); err != nil {
			t.Fatalf("boundary command refused: %v", err)
		}
	})
}

// TC-1217-01 (preload rows, plan-r2 F-1217-15).
func TestRunnerWorkerPreloadCmdValidate(t *testing.T) {
	if err := validPreloadCmd().Validate(); err != nil {
		t.Fatalf("valid preload refused: %v", err)
	}
	rows := []struct {
		name   string
		break_ func(*RunnerWorkerPreloadCmd)
	}{
		{"repository with a tag", func(c *RunnerWorkerPreloadCmd) { c.Image.Repository += ":1" }},
		{"digest malformed", func(c *RunnerWorkerPreloadCmd) { c.Image.Digest = "sha256:xyz" }},
		{"arch 386", func(c *RunnerWorkerPreloadCmd) { c.Image.Arch = "386" }},
		{"correlation id empty", func(c *RunnerWorkerPreloadCmd) { c.CorrelationID = "" }},
		{"minFreeDiskBytes 0", func(c *RunnerWorkerPreloadCmd) { c.MinFreeDiskBytes = 0 }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			c := validPreloadCmd()
			r.break_(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("Validate accepted the broken preload")
			}
		})
	}
	t.Run("minFreeDiskBytes absent from the JSON", func(t *testing.T) {
		var c RunnerWorkerPreloadCmd
		body := `{"version":1,"nodeId":"n1","correlationId":"c","image":{"repository":"` + RunnerWorkerRepository + `","arch":"arm64","digest":"` + rwTestDigest + `"}}`
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err == nil {
			t.Fatal("Validate accepted a preload with no disk floor")
		}
	})
	t.Run("registry with a port is not a tag", func(t *testing.T) {
		c := validPreloadCmd()
		c.Image.Repository = "localhost:5000/runner"
		if err := c.Validate(); err != nil {
			t.Fatalf("refused: %v", err)
		}
	})
}

// TC-1217-02: the assigned IDs and constants, pinned literally (ARCH-ID).
func TestRunnerWorkerLiterals(t *testing.T) {
	refusals := map[RunnerWorkerRefusal]string{
		RunnerWorkerMalformed:                  "runner_worker.malformed",
		RunnerWorkerUnsupportedVersion:         "runner_worker.unsupported_version",
		RunnerWorkerWrongNode:                  "runner_worker.wrong_node",
		RunnerWorkerImageNotAllowed:            "runner_worker.image_not_allowed",
		RunnerWorkerArchMismatch:               "runner_worker.arch_mismatch",
		RunnerWorkerStaleGeneration:            "runner_worker.stale_generation",
		RunnerWorkerGenerationRecordUnreadable: "runner_worker.generation_record_unreadable",
		RunnerWorkerIsolationUnavailable:       "runner_worker.isolation_unavailable",
		RunnerWorkerConflict:                   "runner_worker.conflict",
		RunnerWorkerInsufficientCapacity:       "runner_worker.insufficient_capacity",
		RunnerWorkerInsufficientDisk:           "runner_worker.insufficient_disk",
		RunnerWorkerImageNotPresent:            "runner_worker.image_not_present",
		RunnerWorkerNetworkPolicyUnavailable:   "runner_worker.network_policy_unavailable",
		RunnerWorkerLimitNotEnforced:           "runner_worker.limit_not_enforced",
		RunnerWorkerRuntimeError:               "runner_worker.runtime_error",
	}
	if len(refusals) != 15 {
		t.Fatalf("%d distinct refusals, want 15", len(refusals))
	}
	for got, want := range refusals {
		if string(got) != want {
			t.Errorf("refusal %q, want %q", got, want)
		}
	}
	if CapabilityRunnerWorker != "runner-worker.v1" {
		t.Errorf("CapabilityRunnerWorker = %q", CapabilityRunnerWorker)
	}
	if RunnerWorkerOpVersion != 1 {
		t.Errorf("RunnerWorkerOpVersion = %d", RunnerWorkerOpVersion)
	}
	if RunnerWorkerRepository != "ghcr.io/geekdojo/rasputin-runner-pool-runner" {
		t.Errorf("RunnerWorkerRepository = %q", RunnerWorkerRepository)
	}
	if RunnerWorkerLabel+"="+RunnerWorkerLabelValue != "io.rasputin.runner.worker=v1" {
		t.Errorf("worker label = %s=%s", RunnerWorkerLabel, RunnerWorkerLabelValue)
	}
	if want := []string{"rasp_obs-collector"}; !reflect.DeepEqual(PlatformComposeProjects, want) {
		t.Errorf("PlatformComposeProjects = %v, want %v", PlatformComposeProjects, want)
	}
	got := RunnerWorkerScopeLabels("node-7", RunnerWorkerScope{PoolID: rwTestPool, Generation: 42, AttemptID: rwTestAttempt})
	want := map[string]string{
		"io.rasputin.runner.pool":       rwTestPool,
		"io.rasputin.runner.generation": "42",
		"io.rasputin.runner.attempt":    rwTestAttempt,
		"io.rasputin.runner.node":       "node-7",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("RunnerWorkerScopeLabels = %v, want %v", got, want)
	}
	if BusReplyGrantTTL <= RunnerWorkerAdmitWork {
		t.Errorf("BusReplyGrantTTL %s must outlive RunnerWorkerAdmitWork %s", BusReplyGrantTTL, RunnerWorkerAdmitWork)
	}
}

// jsonFields lists every JSON field name of t, recursively, as dotted paths.
func jsonFields(t reflect.Type, prefix string) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		out = append(out, prefix+name)
		if f.Type.Kind() == reflect.Struct {
			out = append(out, jsonFields(f.Type, prefix+name+".")...)
		}
	}
	sort.Strings(out)
	return out
}

// TC-1217-03: the commands can carry exactly the planned fields and nothing
// that names a command, mount, device, port, network, user, privilege or
// host namespace.
func TestRunnerWorkerCommandFieldSet(t *testing.T) {
	admit := jsonFields(reflect.TypeOf(RunnerWorkerAdmitCmd{}), "")
	wantAdmit := []string{
		"budget", "budget.cpuMillis", "budget.memoryBytes", "budget.minFreeDiskBytes", "budget.pids",
		"budget.scratch", "budget.scratch.credBytes", "budget.scratch.diagBytes", "budget.scratch.homeBytes",
		"budget.scratch.tmpBytes", "budget.scratch.workBytes",
		"correlationId", "image", "image.arch", "image.digest", "image.repository", "nodeId",
		// TC-1219-01: the #1217 list plus exactly the reach paths.
		"reach", "reach.console", "reach.egressEntries", "reach.egressMode", "reach.home", "reach.homeEntries",
		"reach.mesh", "reach.meshEntries",
		"scope", "scope.attemptId", "scope.generation", "scope.poolId", "version",
	}
	if !reflect.DeepEqual(admit, wantAdmit) {
		t.Errorf("admit fields\n got %v\nwant %v", admit, wantAdmit)
	}
	preload := jsonFields(reflect.TypeOf(RunnerWorkerPreloadCmd{}), "")
	wantPreload := []string{"correlationId", "image", "image.arch", "image.digest", "image.repository", "minFreeDiskBytes", "nodeId", "version"}
	if !reflect.DeepEqual(preload, wantPreload) {
		t.Errorf("preload fields\n got %v\nwant %v", preload, wantPreload)
	}
	forbidden := []string{"command", "cmd", "entrypoint", "env", "mount", "bind", "volume", "device", "port",
		"network", "user", "privileged", "pidmode", "ipcmode", "utsmode", "usernsmode", "cgroupnsmode"}
	for _, f := range append(admit, preload...) {
		leaf := strings.ToLower(f[strings.LastIndex(f, ".")+1:])
		for _, bad := range forbidden {
			if strings.Contains(leaf, bad) {
				t.Errorf("field %s can carry %s", f, bad)
			}
		}
	}
}

// TC-1217-04 and TC-1219-05: the subjects, their parse, and one
// next-release floor shared by all three verbs.
func TestRunnerWorkerSubjects(t *testing.T) {
	cases := map[string]struct{ subject, verb string }{
		"preload": {RunnerWorkerPreloadSubject("node-1"), RunnerWorkerPreloadVerb},
		"admit":   {RunnerWorkerAdmitSubject("node-1"), RunnerWorkerAdmitVerb},
		"start":   {RunnerWorkerStartSubject("node-1"), RunnerWorkerStartVerb},
	}
	if cases["preload"].subject != "rasputin.node.node-1.cmd.runner.worker.preload" ||
		cases["admit"].subject != "rasputin.node.node-1.cmd.runner.worker.admit" ||
		cases["start"].subject != "rasputin.node.node-1.cmd.runner.worker.start" {
		t.Fatalf("subjects = %v", cases)
	}
	for name, c := range cases {
		node, verb, ok := CmdSubjectVerb(c.subject)
		if !ok || node != "node-1" || verb != c.verb {
			t.Errorf("%s: CmdSubjectVerb = (%q, %q, %v)", name, node, verb, ok)
		}
		if v, ok := VerbMinAgentVersion(c.verb); !ok || v != "2026.12.2-dev.255" {
			t.Errorf("%s: floor = %q, %v; want the next release, 2026.12.2-dev.255", name, v, ok)
		}
	}
}

func TestRunnerWorkerImageRef(t *testing.T) {
	i := RunnerWorkerImage{Repository: "r", Digest: rwTestDigest}
	if i.Ref() != "r@"+rwTestDigest {
		t.Errorf("Ref = %q", i.Ref())
	}
}

// TC-1219-01: the start verb's literals and field set.
func TestRunnerWorkerStartLiterals(t *testing.T) {
	if RunnerWorkerStartVerb != "runner.worker.start" {
		t.Errorf("RunnerWorkerStartVerb = %q", RunnerWorkerStartVerb)
	}
	if got := RunnerWorkerStartSubject("n9"); got != NodeCmdSubject("n9", RunnerWorkerStartVerb) {
		t.Errorf("RunnerWorkerStartSubject = %q", got)
	}
	if RunnerWorkerAlreadyStarted != "runner_worker.already_started" || RunnerWorkerStartFailed != "runner_worker.start_failed" {
		t.Errorf("start refusals = %q, %q", RunnerWorkerAlreadyStarted, RunnerWorkerStartFailed)
	}
	if RunnerWorkerStartWork != 2*time.Minute {
		t.Errorf("RunnerWorkerStartWork = %s", RunnerWorkerStartWork)
	}
	if RunnerWorkerShimReadyLine != "rasputin-runner-pool: rrp-shim: registration received" {
		t.Errorf("RunnerWorkerShimReadyLine = %q", RunnerWorkerShimReadyLine)
	}
	typ := reflect.TypeOf(RunnerWorkerStartCmd{})
	var top []string
	for i := 0; i < typ.NumField(); i++ {
		top = append(top, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
	}
	sort.Strings(top)
	if want := []string{"admission", "encodedJITConfig", "version"}; !reflect.DeepEqual(top, want) {
		t.Errorf("start fields = %v, want %v", top, want)
	}
	if BusReplyGrantTTL <= RunnerWorkerStartWork {
		t.Errorf("BusReplyGrantTTL %s must outlive RunnerWorkerStartWork %s", BusReplyGrantTTL, RunnerWorkerStartWork)
	}
}

const rwMarker = "UkFTUFVUSU4tTUFSS0VSLTEyMTk=" // base64 of a synthetic marker

// TC-1219-02: the registration renders nowhere but JSON.
func TestRunnerJITRedaction(t *testing.T) {
	j := RunnerJIT(rwMarker)
	cmd := RunnerWorkerStartCmd{Version: 1, Admission: validAdmitCmd(), EncodedJITConfig: j}
	var outs []string
	for _, f := range []string{"%v", "%s", "%+v", "%#v", "%q", "%x", "%d"} {
		outs = append(outs, fmt.Sprintf(f, j), fmt.Sprintf(f, cmd), fmt.Sprintf(f, &cmd))
	}
	outs = append(outs, j.String(), j.GoString())
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
		l := slog.New(h)
		l.Info("jit", "jit", j)
		l.Info("cmd", "cmd", cmd)
		l.Info("cmdptr", "cmd", &cmd)
		l.Info("any", slog.Any("jit", j))
	}
	outs = append(outs, buf.String())
	for _, o := range outs {
		if strings.Contains(o, rwMarker) {
			t.Fatalf("the marker leaked: %s", o)
		}
	}
	b, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	var back RunnerWorkerStartCmd
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.EncodedJITConfig.Reveal() != rwMarker {
		t.Fatalf("JSON round trip = %q", back.EncodedJITConfig.Reveal())
	}
}

// TC-1219-03: the start command's registration shape.
func TestRunnerWorkerStartValidate(t *testing.T) {
	long := strings.Repeat("QUFB", RunnerJITMaxLen/4) + "QQ=="
	rows := []struct {
		name string
		jit  string
		ok   bool
	}{
		{"empty", "", false},
		{"64 KiB + 1", long[:RunnerJITMaxLen+1], false},
		{"64 KiB + 4, valid base64", long, false},
		{"URL alphabet", "-_-_", false},
		{"unpadded", "QQ", false},
		{"holds a newline", "QUFB\nQUFB", false},
		{"holds a carriage return", "QUFB\rQUFB", false},
		{"one byte", "QQ==", true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			err := RunnerWorkerStartCmd{Version: 1, Admission: validAdmitCmd(), EncodedJITConfig: RunnerJIT(r.jit)}.Validate()
			if r.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), "encodedJITConfig") {
				t.Errorf("error %q does not name the field", err)
			}
			if r.jit != "" && strings.Contains(err.Error(), r.jit[:min(len(r.jit), 8)]) {
				t.Errorf("error %q holds the registration", err)
			}
		})
	}
	c := RunnerWorkerStartCmd{Version: 1, Admission: validAdmitCmd(), EncodedJITConfig: "QQ=="}
	c.Admission.CorrelationID = ""
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "admission") {
		t.Errorf("a bad admission = %v", err)
	}
}

// TC-1219-04: the reach's shape, naming the field and never the entry.
func TestRunnerWorkerReachValidate(t *testing.T) {
	many := make([]string, RunnerWorkerMaxReachEntries+1)
	for i := range many {
		many[i] = "10.0.0.1"
	}
	secretish := strings.Repeat("z", RunnerWorkerMaxReachEntryLen+1)
	rows := []struct {
		name, field string
		break_      func(*RunnerWorkerReach)
	}{
		{"empty mode", "reach.egressMode", func(r *RunnerWorkerReach) { r.EgressMode = "" }},
		{"65 home entries", "reach.homeEntries", func(r *RunnerWorkerReach) { r.HomeEntries = many }},
		{"65 mesh entries", "reach.meshEntries", func(r *RunnerWorkerReach) { r.MeshEntries = many }},
		{"65 egress entries", "reach.egressEntries", func(r *RunnerWorkerReach) { r.EgressEntries = many }},
		{"a 65-character entry", "reach.egressEntries", func(r *RunnerWorkerReach) { r.EgressEntries = []string{secretish} }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			c := validAdmitCmd()
			r.break_(&c.Reach)
			err := c.Validate()
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), r.field) || strings.Contains(err.Error(), "10.0.0.1") || strings.Contains(err.Error(), secretish) {
				t.Errorf("error %q: want the field %s and no entry value", err, r.field)
			}
		})
	}
	c := validAdmitCmd()
	c.Reach = RunnerWorkerReach{Home: true, HomeEntries: many[:64], EgressEntries: []string{strings.Repeat("a", 64)}, EgressMode: "open"}
	if err := c.Validate(); err != nil {
		t.Errorf("a valid reach was refused: %v", err)
	}
}

// geekdojo/geekdojo-brain#1220: the teardown verbs' subjects, the exit
// event's subject and its parse, the new refusals and owned states as
// permanent literals (ARCH-ID), and the commands' shape checks.
func TestRunnerWorkerTeardownLiterals(t *testing.T) {
	if RunnerWorkerRemoveSubject("n1") != "rasputin.node.n1.cmd.runner.worker.remove" ||
		RunnerWorkerListSubject("n1") != "rasputin.node.n1.cmd.runner.worker.list" {
		t.Errorf("subjects %q %q", RunnerWorkerRemoveSubject("n1"), RunnerWorkerListSubject("n1"))
	}
	if RunnerWorkerExitedSubject("n1") != "rasputin.node.n1.evt.runner.worker.exited" ||
		RunnerWorkerExitedFilter != "rasputin.node.*.evt.runner.worker.exited" {
		t.Errorf("exited %q, filter %q", RunnerWorkerExitedSubject("n1"), RunnerWorkerExitedFilter)
	}
	if n, ok := RunnerWorkerExitedNode(RunnerWorkerExitedSubject("compute-1")); !ok || n != "compute-1" {
		t.Errorf("RunnerWorkerExitedNode = %q, %v", n, ok)
	}
	for _, bad := range []string{"", "rasputin.node..evt.runner.worker.exited", "rasputin.node.evt.runner.worker.exited",
		"rasputin.node.a.b.evt.runner.worker.exited", "rasputin.node.n1.evt.runner.worker.started",
		RunnerWorkerRemoveSubject("n1"), "x.rasputin.node.n1.evt.runner.worker.exited"} {
		if n, ok := RunnerWorkerExitedNode(bad); ok {
			t.Errorf("%q parsed as node %q", bad, n)
		}
	}
	for got, want := range map[RunnerWorkerRefusal]string{
		RunnerWorkerCleanupUnresolved: "runner_worker.cleanup_unresolved",
		RunnerWorkerRunning:           "runner_worker.running",
	} {
		if string(got) != want {
			t.Errorf("refusal %q, want %q", got, want)
		}
	}
	for got, want := range map[RunnerWorkerOwnedState]string{
		RunnerWorkerOwnedCreated: "created", RunnerWorkerOwnedRunning: "running", RunnerWorkerOwnedExited: "exited",
		RunnerWorkerOwnedAbsent: "absent", RunnerWorkerOwnedQuarantined: "quarantined",
	} {
		if string(got) != want {
			t.Errorf("state %q, want %q", got, want)
		}
	}
	if RunnerWorkerRemoveWork != 5*time.Minute || BusReplyGrantTTL <= RunnerWorkerRemoveWork {
		t.Errorf("RunnerWorkerRemoveWork %s, BusReplyGrantTTL %s", RunnerWorkerRemoveWork, BusReplyGrantTTL)
	}
	remove := jsonFields(reflect.TypeOf(RunnerWorkerRemoveCmd{}), "")
	if want := []string{"correlationId", "nodeId", "scope", "scope.attemptId", "scope.generation", "scope.poolId", "stopRunning", "version"}; !reflect.DeepEqual(remove, want) {
		t.Errorf("remove fields %v", remove)
	}
	list := jsonFields(reflect.TypeOf(RunnerWorkerListCmd{}), "")
	if want := []string{"correlationId", "nodeId", "version"}; !reflect.DeepEqual(list, want) {
		t.Errorf("list fields %v", list)
	}
	b, _ := json.Marshal(RunnerWorkerExited{Version: 1, NodeID: "n1", Scope: RunnerWorkerScope{PoolID: "P", Generation: 3, AttemptID: "A"},
		CorrelationID: "c", Exit: RunnerWorkerExit{ExitCode: 137, RefusalReason: JobEventRefused, RefusalEvent: "issue_comment"}})
	if want := `{"version":1,"nodeId":"n1","scope":{"poolId":"P","generation":3,"attemptId":"A"},"correlationId":"c","exit":{"exitCode":137,"oomKilled":false,"refusalReason":"event_refused","refusalEvent":"issue_comment"}}`; string(b) != want {
		t.Errorf("exited body %s", b)
	}
}

func TestRunnerWorkerTeardownValidate(t *testing.T) {
	good := RunnerWorkerRemoveCmd{Version: 1, CorrelationID: "corr-1", NodeID: "n1",
		Scope: RunnerWorkerScope{PoolID: rwTestPool, Generation: 5, AttemptID: rwTestAttempt}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*RunnerWorkerRemoveCmd){
		"no correlation id":  func(c *RunnerWorkerRemoveCmd) { c.CorrelationID = "" },
		"pool not a ULID":    func(c *RunnerWorkerRemoveCmd) { c.Scope.PoolID = "p" },
		"attempt not a ULID": func(c *RunnerWorkerRemoveCmd) { c.Scope.AttemptID = "a" },
		"generation 0":       func(c *RunnerWorkerRemoveCmd) { c.Scope.Generation = 0 },
	} {
		c := good
		f(&c)
		if c.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
	}
	if err := (RunnerWorkerListCmd{Version: 1, CorrelationID: "corr-1", NodeID: "n1"}).Validate(); err != nil {
		t.Error(err)
	}
	if (RunnerWorkerListCmd{Version: 1, CorrelationID: "bad id", NodeID: "n1"}).Validate() == nil {
		t.Error("a list with a bad correlation id is valid")
	}
}
