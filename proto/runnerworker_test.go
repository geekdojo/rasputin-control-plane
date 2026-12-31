package proto

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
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

// TC-1217-04: the subjects, their parse, and no floor in this story.
func TestRunnerWorkerSubjects(t *testing.T) {
	cases := map[string]struct{ subject, verb string }{
		"preload": {RunnerWorkerPreloadSubject("node-1"), RunnerWorkerPreloadVerb},
		"admit":   {RunnerWorkerAdmitSubject("node-1"), RunnerWorkerAdmitVerb},
	}
	if cases["preload"].subject != "rasputin.node.node-1.cmd.runner.worker.preload" ||
		cases["admit"].subject != "rasputin.node.node-1.cmd.runner.worker.admit" {
		t.Fatalf("subjects = %v", cases)
	}
	for name, c := range cases {
		node, verb, ok := CmdSubjectVerb(c.subject)
		if !ok || node != "node-1" || verb != c.verb {
			t.Errorf("%s: CmdSubjectVerb = (%q, %q, %v)", name, node, verb, ok)
		}
		if v, ok := VerbMinAgentVersion(c.verb); ok {
			t.Errorf("%s: a floor %q exists; #1218 adds it", name, v)
		}
	}
}

func TestRunnerWorkerImageRef(t *testing.T) {
	i := RunnerWorkerImage{Repository: "r", Digest: rwTestDigest}
	if i.Ref() != "r@"+rwTestDigest {
		t.Errorf("Ref = %q", i.Ref())
	}
}
