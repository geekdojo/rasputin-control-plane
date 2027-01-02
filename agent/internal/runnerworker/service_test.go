package runnerworker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

var ctx = context.Background()

func wantRefusal(t *testing.T, ack proto.RunnerWorkerAdmitAck, code proto.RunnerWorkerRefusal) {
	t.Helper()
	if ack.OK || ack.Refusal != code {
		t.Fatalf("ack = %+v, want refusal %s", ack, code)
	}
}

func TestNewServiceRequiresEveryOption(t *testing.T) {
	if _, err := NewService(Options{}); err == nil {
		t.Fatal("NewService accepted no options")
	}
	// TC-1230-27: the proxy image is required, since preload pulls it.
	h := newHarness(t)
	o := h.svc.o
	if _, err := NewService(o); err != nil {
		t.Fatalf("NewService with every option: %v", err)
	}
	o.ProxyImage = ""
	if _, err := NewService(o); err == nil {
		t.Fatal("NewService accepted no ProxyImage")
	}
}

// A clean admission: the order of the calls, and the spec Create gets.
func TestAdmitCleanNode(t *testing.T) {
	h := newHarness(t)
	ack := h.svc.Admit(ctx, testCmd(1))
	if !ack.OK || ack.ContainerID != tWorker || ack.Replayed {
		t.Fatalf("ack = %+v", ack)
	}
	want := []string{"Load", "Save(1)", "Info", "Containers", "DiskFree(" + tRoot + ")",
		"ImagePresent(" + testCmd(1).Image.Ref() + ")", "Save(1)", "Prepare", "Create", "Inspect(" + tWorker + ")", "Containers"}
	if got := h.log.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("calls\n got %v\nwant %v", got, want)
	}
	if got := h.rt.created[0]; !slices.Equal(got.Networks, []string{tNet}) || got.Name != "rasputin-runner-01arz3ndektsv4rrffq69g5fav-1" ||
		got.Image != proto.RunnerWorkerRepository+"@"+tDigest || got.NanoCPUs != 3.5e9 || got.MemoryBytes != testBudget().MemoryBytes {
		t.Errorf("spec %+v", got)
	}
}

// TC-1217-07: node, repository and arch refusals read and touch nothing.
func TestAdmitScopeRefusals(t *testing.T) {
	rows := []struct {
		name string
		mod  func(*proto.RunnerWorkerAdmitCmd)
		want proto.RunnerWorkerRefusal
	}{
		{"another node", func(c *proto.RunnerWorkerAdmitCmd) { c.NodeID = "n2" }, proto.RunnerWorkerWrongNode},
		{"another repository", func(c *proto.RunnerWorkerAdmitCmd) { c.Image.Repository = "docker.io/library/busybox" }, proto.RunnerWorkerImageNotAllowed},
		{"another arch", func(c *proto.RunnerWorkerAdmitCmd) { c.Image.Arch = "amd64" }, proto.RunnerWorkerArchMismatch},
		{"malformed", func(c *proto.RunnerWorkerAdmitCmd) { c.Scope.Generation = 0 }, proto.RunnerWorkerMalformed},
		{"version", func(c *proto.RunnerWorkerAdmitCmd) { c.Version = 2 }, proto.RunnerWorkerUnsupportedVersion},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			c := testCmd(1)
			r.mod(&c)
			wantRefusal(t, h.svc.Admit(ctx, c), r.want)
			if calls := h.log.snapshot(); len(calls) != 0 {
				t.Fatalf("calls %v, want none", calls)
			}
		})
	}
}

// TC-1217-08: the generation fence.
func TestAdmitGenerationFence(t *testing.T) {
	notCurrent := messages[proto.RunnerWorkerStaleGeneration]
	stale := []struct {
		name string
		cmd  func() proto.RunnerWorkerAdmitCmd
		msg  string
	}{
		{"lower generation", func() proto.RunnerWorkerAdmitCmd { return testCmd(4) }, notCurrent},
		{"same generation, other attempt", func() proto.RunnerWorkerAdmitCmd { c := testCmd(5); c.Scope.AttemptID = tOther; return c }, "Another reservation already holds this generation on this node; reissue it at a new generation."},
		{"same generation, other pool", func() proto.RunnerWorkerAdmitCmd { c := testCmd(5); c.Scope.PoolID = tOther; return c }, "Another reservation already holds this generation on this node; reissue it at a new generation."},
		// F-1217-17: the generation is current here; the attempt has no worker.
		{"same reservation, no worker", func() proto.RunnerWorkerAdmitCmd { return testCmd(5) },
			"No worker on this node carries this reservation's attempt; reissue it at a new generation."},
	}
	for _, r := range stale {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			h.store.rec = Reservation{PoolID: tPool, Generation: 5, AttemptID: tAttempt}
			ack := h.svc.Admit(ctx, r.cmd())
			wantRefusal(t, ack, proto.RunnerWorkerStaleGeneration)
			if ack.CurrentGeneration != 5 || h.log.has("Create") || h.log.has("Prepare") || h.log.has("Save") {
				t.Fatalf("ack %+v, calls %v", ack, h.log.snapshot())
			}
			if ack.Message != r.msg {
				t.Errorf("message %q, want %q", ack.Message, r.msg)
			}
		})
	}
	t.Run("higher generation is saved first and stays saved", func(t *testing.T) {
		h := newHarness(t)
		h.store.rec = Reservation{PoolID: tPool, Generation: 5, AttemptID: tAttempt}
		h.rt.info.MemTotal = 100 << 20
		wantRefusal(t, h.svc.Admit(ctx, testCmd(6)), proto.RunnerWorkerInsufficientCapacity)
		save := h.log.index("Save(6)")
		for _, later := range []string{"Info", "Containers"} {
			if i := h.log.index(later); save < 0 || i < save {
				t.Errorf("Save(6) at %d, %s at %d: %v", save, later, i, h.log.snapshot())
			}
		}
		if h.log.has("Prepare") {
			t.Error("Prepare was called")
		}
		if got := h.store.get(); got.Generation != 6 {
			t.Fatalf("persisted %+v, want generation 6", got)
		}
		ack := h.svc.Admit(ctx, testCmd(5))
		wantRefusal(t, ack, proto.RunnerWorkerStaleGeneration)
		if ack.CurrentGeneration != 6 {
			t.Errorf("CurrentGeneration %d, want 6", ack.CurrentGeneration)
		}
	})
	t.Run("a failed save refuses before Info", func(t *testing.T) {
		h := newHarness(t)
		h.store.saveErr = errors.New("disk full")
		ack := h.svc.Admit(ctx, testCmd(6))
		wantRefusal(t, ack, proto.RunnerWorkerRuntimeError)
		// F-1217-17: the agent's own record failed, not the container runtime.
		if want := "This node could not save its reservation record."; ack.Message != want {
			t.Errorf("message %q, want %q", ack.Message, want)
		}
		if h.log.has("Info") || h.log.has("Create") {
			t.Fatalf("calls %v", h.log.snapshot())
		}
	})
}

// TC-1217-09: an unreadable fence refuses every admission, at ERROR, until
// it can be read.
func TestAdmitUnreadableFence(t *testing.T) {
	h := newHarness(t)
	h.store.loadErr = errors.New("parse reservation record: unexpected end of JSON input")
	for _, g := range []uint64{6, 7, 8} {
		wantRefusal(t, h.svc.Admit(ctx, testCmd(g)), proto.RunnerWorkerGenerationRecordUnreadable)
	}
	if h.log.has("Save") || h.log.has("Create") || h.log.has("Prepare") {
		t.Fatalf("calls %v", h.log.snapshot())
	}
	recs := h.records("runnerworker.refused")
	if len(recs) != 3 {
		t.Fatalf("%d refusal records", len(recs))
	}
	for _, r := range recs {
		if r.level != slog.LevelError {
			t.Errorf("level %s, want ERROR", r.level)
		}
	}
	h.store.loadErr = nil
	if ack := h.svc.Admit(ctx, testCmd(9)); !ack.OK {
		t.Fatalf("after the record reads again: %+v", ack)
	}
}

// TC-1217-10: a replay hands back the existing worker only after it passes
// again, and a failed replay removes nothing.
func TestAdmitReplay(t *testing.T) {
	t.Run("passes", func(t *testing.T) {
		h := newHarness(t)
		cmd := h.persistWorker(5)
		ack := h.svc.Admit(ctx, cmd)
		if !ack.OK || !ack.Replayed || ack.ContainerID != tWorker {
			t.Fatalf("ack %+v", ack)
		}
		if h.log.has("Create") || h.log.has("Save") || h.log.has("Prepare") || !h.log.has("Lookup") {
			t.Fatalf("calls %v", h.log.snapshot())
		}
		if recs := h.records("runnerworker.replayed"); len(recs) != 1 || recs[0].level != slog.LevelInfo {
			t.Fatalf("replayed records %v", recs)
		}
	})
	fails := []struct {
		name string
		mod  func(*harness)
		want proto.RunnerWorkerRefusal
	}{
		{"verify fails", func(h *harness) {
			h.rt.mutate = func(o *docker.ObservedWorker) { o.PidsLimit = nil }
		}, proto.RunnerWorkerLimitNotEnforced},
		{"network differs from the policy's", func(h *harness) { h.net.lookup = NetworkAttachment{Networks: []string{"other"}, Env: testAtt().Env} },
			proto.RunnerWorkerLimitNotEnforced},
		{"policy lookup fails", func(h *harness) { h.net.lookupErr = errors.New("no") }, proto.RunnerWorkerNetworkPolicyUnavailable},
		{"another attempt's proxy", func(h *harness) {
			h.rt.lists[0] = append(h.rt.lists[0], docker.WorkerContainer{ID: "proxy-old",
				Labels: proto.RunnerWorkerScopeLabels(tNode, proto.RunnerWorkerScope{PoolID: tPool, Generation: 3, AttemptID: tOther})})
		}, proto.RunnerWorkerConflict},
		{"cgroup v1", func(h *harness) { h.rt.info.CgroupVersion = "1" }, proto.RunnerWorkerIsolationUnavailable},
		{"listing fails", func(h *harness) { h.rt.listErr = errors.New("daemon gone") }, proto.RunnerWorkerRuntimeError},
		{"two workers", func(h *harness) { h.rt.lists[0] = append(h.rt.lists[0], h.rt.lists[0][0]) }, proto.RunnerWorkerConflict},
	}
	for _, f := range fails {
		t.Run(f.name, func(t *testing.T) {
			h := newHarness(t)
			cmd := h.persistWorker(5)
			f.mod(h)
			wantRefusal(t, h.svc.Admit(ctx, cmd), f.want)
			if h.log.has("Create") || h.log.has("Save") || h.log.has("Remove") {
				t.Fatalf("calls %v", h.log.snapshot())
			}
		})
	}
}

// TC-1217-11: a runtime that cannot isolate a worker.
func TestAdmitIsolation(t *testing.T) {
	rows := []struct {
		name string
		mod  func(*docker.WorkerInfo)
		err  error
		want proto.RunnerWorkerRefusal
	}{
		{"cgroup v1", func(i *docker.WorkerInfo) { i.CgroupVersion = "1" }, nil, proto.RunnerWorkerIsolationUnavailable},
		{"no seccomp", func(i *docker.WorkerInfo) { i.SecurityOptions = []string{"name=cgroupns"} }, nil, proto.RunnerWorkerIsolationUnavailable},
		{"seccomp unconfined", func(i *docker.WorkerInfo) { i.SecurityOptions = []string{"name=seccomp,profile=unconfined"} }, nil, proto.RunnerWorkerIsolationUnavailable},
		{"info error", func(*docker.WorkerInfo) {}, errors.New("cannot connect"), proto.RunnerWorkerRuntimeError},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			r.mod(&h.rt.info)
			h.rt.infoErr = r.err
			wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), r.want)
			if h.log.has("Prepare") || h.log.has("Create") {
				t.Fatalf("calls %v", h.log.snapshot())
			}
		})
	}
}

// TC-1230-25 (was TC-1217-12): only another job blocks, before and after
// create. An app's compose container, an unlabelled container, the
// coordinator's container and this attempt's own proxy pass; a worker, and
// another attempt's proxy (its scope labels without the worker label), are
// refused conflict; a node still owning another attempt is refused
// cleanup_unresolved. The real-Docker counterpart is TC-1230-29.
func TestAdmitExclusivity(t *testing.T) {
	other := proto.RunnerWorkerScope{PoolID: tPool, Generation: 3, AttemptID: tOther}
	compose := func(id, project string) docker.WorkerContainer {
		return docker.WorkerContainer{ID: id, Labels: map[string]string{"com.docker.compose.project": project}}
	}
	blocked := []struct {
		name string
		c    docker.WorkerContainer
	}{
		{"another attempt's worker", docker.WorkerContainer{ID: "w-old", Labels: workerLabels(tNode, other)}},
		{"a worker label alone", docker.WorkerContainer{ID: "w-bare", Labels: map[string]string{proto.RunnerWorkerLabel: proto.RunnerWorkerLabelValue}}},
		{"another attempt's proxy", docker.WorkerContainer{ID: "proxy-old", Labels: proto.RunnerWorkerScopeLabels(tNode, other)}},
		{"another attempt's proxy with its runnernet label", docker.WorkerContainer{ID: "proxy-net", Labels: func() map[string]string {
			l := proto.RunnerWorkerScopeLabels(tNode, other)
			l["rasputin.runnernet"] = "rrp-old"
			return l
		}()}},
		{"one scope label of another attempt", docker.WorkerContainer{ID: "part", Labels: map[string]string{
			proto.RunnerWorkerAttemptLabel: tOther}}},
	}
	for _, r := range blocked {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			h.rt.lists = [][]docker.WorkerContainer{{r.c}}
			ack := h.svc.Admit(ctx, testCmd(5))
			wantRefusal(t, ack, proto.RunnerWorkerConflict)
			if h.log.has("Create") || h.log.has("Prepare") {
				t.Fatalf("calls %v", h.log.snapshot())
			}
			if strings.Contains(ack.Message, r.c.ID) {
				t.Errorf("the ack names the container: %q", ack.Message)
			}
			recs := h.records("runnerworker.refused")
			if len(recs) != 1 || recs[0].level != slog.LevelWarn || !slices.Contains(recs[0].attrs["conflicts"].([]string), r.c.ID) {
				t.Errorf("WARN record %v", recs)
			}
		})
	}
	passes := []struct {
		name string
		cs   []docker.WorkerContainer
	}{
		{"an app's compose container", []docker.WorkerContainer{appContainer("app1")}},
		{"an unlabelled container", []docker.WorkerContainer{{ID: "bare"}}},
		{"the coordinator's container", []docker.WorkerContainer{compose("coord", "rasp_runner-pool")}},
		{"the platform collector", []docker.WorkerContainer{compose("obs", "rasp_obs-collector")}},
		{"this attempt's own proxy", []docker.WorkerContainer{{ID: "proxy", Labels: proto.RunnerWorkerScopeLabels(tNode, testCmd(5).Scope)}}},
		{"all of them", []docker.WorkerContainer{appContainer("app1"), {ID: "bare"}, compose("coord", "rasp_runner-pool"),
			{ID: "proxy", Labels: proto.RunnerWorkerScopeLabels(tNode, testCmd(5).Scope)}}},
	}
	for _, r := range passes {
		t.Run(r.name+" passes", func(t *testing.T) {
			h := newHarness(t)
			h.rt.lists = [][]docker.WorkerContainer{r.cs, r.cs}
			if ack := h.svc.Admit(ctx, testCmd(5)); !ack.OK {
				t.Fatalf("ack %+v", ack)
			}
		})
	}
	t.Run("the worker's own proxy after create proceeds", func(t *testing.T) {
		h := newHarness(t)
		proxy := docker.WorkerContainer{ID: "proxy", Labels: proto.RunnerWorkerScopeLabels(tNode, testCmd(5).Scope)}
		h.rt.lists = [][]docker.WorkerContainer{{}, {proxy}}
		if ack := h.svc.Admit(ctx, testCmd(5)); !ack.OK {
			t.Fatalf("ack %+v", ack)
		}
	})
	t.Run("a node still owning another attempt", func(t *testing.T) {
		h := newHarness(t)
		other := proto.RunnerWorkerScope{PoolID: tPool, Generation: 4, AttemptID: tOther}
		h.store.rec = Reservation{PoolID: tPool, Generation: 4, AttemptID: tOther, Owned: []OwnedAttempt{{Scope: other, CorrelationID: "c-old"}}}
		h.rt.lists = [][]docker.WorkerContainer{{appContainer("app1")}}
		wantRefusal(t, h.svc.Admit(ctx, testCmd(5)), proto.RunnerWorkerCleanupUnresolved)
		if h.log.has("Create") || h.log.has("Prepare") {
			t.Fatalf("calls %v", h.log.snapshot())
		}
	})
	t.Run("a failed listing refuses", func(t *testing.T) {
		h := newHarness(t)
		h.rt.listErr = errors.New("docker container inspect: Error: No such container: gone")
		wantRefusal(t, h.svc.Admit(ctx, testCmd(5)), proto.RunnerWorkerRuntimeError)
		if h.log.has("Create") {
			t.Fatal("Create was called")
		}
	})
}

// TC-1230-24 (was TC-1217-13): there is no free-memory check; the node's
// totals decide the budget, and free disk under the 1 GiB floor is refused.
// Options has no MemAvailable (a compile-time fact: the harness and the
// agent wiring build without it).
func TestAdmitCapacity(t *testing.T) {
	rows := []struct {
		name string
		mod  func(*harness)
		ok   bool
		want proto.RunnerWorkerRefusal
		msg  string // the ack sentence, when the code's own would misdescribe it (F-1217-17)
	}{
		// Apps using nearly all the memory change nothing: only the total counts.
		{"apps hold nearly all the memory", func(*harness) {}, true, "", ""},
		{"a total too small for a job", func(h *harness) { h.rt.info.MemTotal = 512<<20 + tNetMem + 256<<20 - 1 }, false, proto.RunnerWorkerInsufficientCapacity, ""},
		{"a total that just fits", func(h *harness) { h.rt.info.MemTotal = 512<<20 + tNetMem + 256<<20 }, true, "", ""},
		{"no CPUs", func(h *harness) { h.rt.info.NCPU = 0 }, false, proto.RunnerWorkerInsufficientCapacity, ""},
		{"disk one byte under 1 GiB", func(h *harness) { h.disk = 1<<30 - 1 }, false, proto.RunnerWorkerInsufficientDisk, ""},
		{"disk exactly 1 GiB", func(h *harness) { h.disk = 1 << 30 }, true, "", ""},
		{"disk reading fails", func(h *harness) { h.diskErr = errors.New("statfs") }, false, proto.RunnerWorkerRuntimeError,
			"This node could not read the free disk space under its container runtime's root."},
		{"no docker root", func(h *harness) { h.rt.info.DockerRootDir = "" }, false, proto.RunnerWorkerRuntimeError, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			r.mod(h)
			ack := h.svc.Admit(ctx, testCmd(1))
			if r.ok {
				if !ack.OK {
					t.Fatalf("ack %+v", ack)
				}
				return
			}
			wantRefusal(t, ack, r.want)
			if r.msg != "" && ack.Message != r.msg {
				t.Errorf("message %q, want %q", ack.Message, r.msg)
			}
			if h.log.has("Create") {
				t.Fatal("Create was called")
			}
		})
	}
	h := newHarness(t)
	h.svc.Admit(ctx, testCmd(1))
	if h.diskArg != tRoot {
		t.Errorf("DiskFree(%q), want Docker's root %q", h.diskArg, tRoot)
	}
}

// TC-1217-14: the image must be present and really built for linux/<arch>.
func TestAdmitImage(t *testing.T) {
	rows := []struct {
		name    string
		present bool
		arch    string
		os      string
		err     error
		want    proto.RunnerWorkerRefusal
		msg     string
	}{
		{"absent", false, "", "", nil, proto.RunnerWorkerImageNotPresent, messages[proto.RunnerWorkerImageNotPresent]},
		{"other arch", true, "amd64", "linux", nil, proto.RunnerWorkerArchMismatch, messages[proto.RunnerWorkerArchMismatch]},
		{"windows", true, tArch, "windows", nil, proto.RunnerWorkerArchMismatch, "The image is not built for Linux."},
		{"error", false, "", "", errors.New("daemon"), proto.RunnerWorkerRuntimeError, messages[proto.RunnerWorkerRuntimeError]},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			h.rt.present, h.rt.imgArch, h.rt.imgOS, h.rt.imgErr = r.present, r.arch, r.os, r.err
			ack := h.svc.Admit(ctx, testCmd(1))
			wantRefusal(t, ack, r.want)
			if ack.Message != r.msg {
				t.Errorf("message %q, want %q", ack.Message, r.msg)
			}
			if h.log.has("Prepare") || h.log.has("Create") {
				t.Fatalf("calls %v", h.log.snapshot())
			}
		})
	}
}

// TC-1217-15: the network seam gates creation.
func TestAdmitNetworkSeam(t *testing.T) {
	h := newHarness(t)
	h.net.prepareErr = errors.New("no network")
	wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerNetworkPolicyUnavailable)
	if h.log.has("Create") {
		t.Fatal("Create was called")
	}

	h = newHarness(t)
	h.svc.o.Network = Unavailable{}
	wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerNetworkPolicyUnavailable)
	if h.log.has("Create") {
		t.Fatal("Create was called under Unavailable")
	}

	h = newHarness(t)
	h.net.att = NetworkAttachment{Networks: []string{"n1"}}
	h.rt.mutate = func(o *docker.ObservedWorker) { o.NetworkMode = "bridge" }
	wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerLimitNotEnforced)
	if !slices.Equal(h.rt.created[0].Networks, []string{"n1"}) {
		t.Errorf("Create got networks %q", h.rt.created[0].Networks)
	}
}

func TestUnavailablePolicy(t *testing.T) {
	var u Unavailable
	if _, err := u.Prepare(ctx, WorkerRef{}); err == nil {
		t.Error("Prepare succeeded")
	}
	if _, err := u.Lookup(ctx, WorkerRef{}); err == nil {
		t.Error("Lookup succeeded")
	}
	if err := u.Release(ctx, WorkerRef{}); err != nil {
		t.Error(err)
	}
}

// TC-1217-17: every wrong read-back value rolls the worker back.
func TestAdmitVerifyRollback(t *testing.T) {
	ref := testCmd(1).Image.Ref()
	rows := map[string]func(o *docker.ObservedWorker){
		"PidsLimit nil":      func(o *docker.ObservedWorker) { o.PidsLimit = nil },
		"PidsLimit other":    func(o *docker.ObservedWorker) { v := int64(1); o.PidsLimit = &v },
		"Memory 0":           func(o *docker.ObservedWorker) { o.Memory = 0 },
		"MemorySwap differs": func(o *docker.ObservedWorker) { o.MemorySwap = -1 },
		"NanoCpus differs":   func(o *docker.ObservedWorker) { o.NanoCPUs++ },
		"Binds":              func(o *docker.ObservedWorker) { o.Binds = []string{"/:/host"} },
		"HostConfig.Mounts":  func(o *docker.ObservedWorker) { o.HostMounts = []json.RawMessage{json.RawMessage(`{}`)} },
		"Mounts":             func(o *docker.ObservedWorker) { o.Mounts = []json.RawMessage{json.RawMessage(`{}`)} },
		"Devices":            func(o *docker.ObservedWorker) { o.Devices = []json.RawMessage{json.RawMessage(`{}`)} },
		"VolumesFrom":        func(o *docker.ObservedWorker) { o.VolumesFrom = []string{"x"} },
		"PortBindings":       func(o *docker.ObservedWorker) { o.PortBindings = map[string]json.RawMessage{"80/tcp": nil} },
		"Privileged":         func(o *docker.ObservedWorker) { o.Privileged = true },
		// TC-1230-26: the OOM score is read back; 0 and 1000 are each refused.
		"OomScoreAdj 0":        func(o *docker.ObservedWorker) { o.OOMScoreAdj = 0 },
		"OomScoreAdj 1000":     func(o *docker.ObservedWorker) { o.OOMScoreAdj = 1000 },
		"CapAdd":               func(o *docker.ObservedWorker) { o.CapAdd = []string{"NET_ADMIN"} },
		"CapDrop without ALL":  func(o *docker.ObservedWorker) { o.CapDrop = []string{"NET_RAW"} },
		"SecurityOpt without":  func(o *docker.ObservedWorker) { o.SecurityOpt = []string{"seccomp=unconfined"} },
		"ReadonlyRootfs false": func(o *docker.ObservedWorker) { o.ReadonlyRootfs = false },
		"tmpfs size":           func(o *docker.ObservedWorker) { o.Tmpfs["/tmp"] = "exec,size=1" },
		"tmpfs option":         func(o *docker.ObservedWorker) { o.Tmpfs["/rrp/cred"] = "exec,size=1048576,mode=0700,uid=1001" },
		"tmpfs missing":        func(o *docker.ObservedWorker) { delete(o.Tmpfs, "/opt/runner/_diag") },
		"PidMode host":         func(o *docker.ObservedWorker) { o.PidMode = "host" },
		"IpcMode host":         func(o *docker.ObservedWorker) { o.IpcMode = "host" },
		"UTSMode host":         func(o *docker.ObservedWorker) { o.UTSMode = "host" },
		"UsernsMode host":      func(o *docker.ObservedWorker) { o.UsernsMode = "host" },
		"CgroupnsMode host":    func(o *docker.ObservedWorker) { o.CgroupnsMode = "host" },
		"NetworkMode wrong":    func(o *docker.ObservedWorker) { o.NetworkMode = "host" },
		"LogConfig wrong":      func(o *docker.ObservedWorker) { o.LogConfig = map[string]string{"max-size": "1g"} },
		"restart always":       func(o *docker.ObservedWorker) { o.RestartPolicy = "always" },
		"core ulimit missing":  func(o *docker.ObservedWorker) { o.Ulimits = nil },
		"ipv6 sysctl missing":  func(o *docker.ObservedWorker) { o.Sysctls = nil },
		"user empty":           func(o *docker.ObservedWorker) { o.User = "" },
		"user 0":               func(o *docker.ObservedWorker) { o.User = "0" },
		"user root":            func(o *docker.ObservedWorker) { o.User = "root" },
		"image differs":        func(o *docker.ObservedWorker) { o.Image = strings.Replace(ref, "0123", "3210", 1) },
		"stdin closed":         func(o *docker.ObservedWorker) { o.OpenStdin = false },
		"scope label differs":  func(o *docker.ObservedWorker) { o.Labels[proto.RunnerWorkerAttemptLabel] = tOther },
		"name differs":         func(o *docker.ObservedWorker) { o.Name = "x" },
	}
	for name, mod := range rows {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.rt.mutate = mod
			wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerLimitNotEnforced)
			calls := h.log.snapshot()
			n := len(calls)
			// The clean rollback then drops the owned entry (TC-1220-10).
			if n < 3 || calls[n-3] != "Remove("+tWorker+")" || calls[n-2] != "Release" || calls[n-1] != "Save(1)" || len(h.store.get().Owned) != 0 {
				t.Fatalf("calls %v, owned %+v, want Remove, Release, then the entry dropped", calls, h.store.get().Owned)
			}
			recs := h.records("runnerworker.refused")
			if len(recs) != 1 || recs[0].level != slog.LevelError || recs[0].attrs["container_id"] != tWorker {
				t.Fatalf("records %v", recs)
			}
		})
	}
	t.Run("a failed remove still refuses and is logged", func(t *testing.T) {
		h := newHarness(t)
		h.rt.mutate = rows["Privileged"]
		h.rt.removeErr = errors.New("busy")
		wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerLimitNotEnforced)
		recs := h.records("runnerworker.rollback_failed")
		if len(recs) != 1 || recs[0].level != slog.LevelError || recs[0].attrs["container_id"] != tWorker {
			t.Fatalf("rollback records %v", recs)
		}
	})
	t.Run("a failed release is logged", func(t *testing.T) {
		h := newHarness(t)
		h.rt.mutate = rows["Privileged"]
		h.net.releaseErr = errors.New("busy")
		wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerLimitNotEnforced)
		if recs := h.records("runnerworker.rollback_failed"); len(recs) != 1 {
			t.Fatalf("rollback records %v", recs)
		}
	})
	t.Run("an inspect error rolls back", func(t *testing.T) {
		h := newHarness(t)
		h.rt.inspect = func(string) (docker.ObservedWorker, error) { return docker.ObservedWorker{}, errors.New("gone") }
		// F-1217-16: a failed read is a runtime error, not an unenforced limit.
		wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerRuntimeError)
		if !h.log.has("Remove(" + tWorker + ")") {
			t.Fatal("no Remove")
		}
	})
}

// TC-1217-18: a failed create removes by name; a post-create conflict
// removes the worker.
func TestAdmitCreateFailureAndLateConflict(t *testing.T) {
	name := "rasputin-runner-01arz3ndektsv4rrffq69g5fav-1"
	// Remove by name answers nil whether the named container was there or
	// not (the adapter maps "No such container" to success, TC-1217-23), so
	// this one case is both rows at this layer.
	{
		h := newHarness(t)
		h.rt.createErr = errors.New("Conflict. The container name is already in use")
		wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerRuntimeError)
		calls := h.log.snapshot()
		n := len(calls)
		if calls[n-3] != "Remove("+name+")" || calls[n-2] != "Release" || calls[n-1] != "Save(1)" {
			t.Fatalf("calls %v", calls)
		}
		if recs := h.records("runnerworker.rollback_failed"); len(recs) != 0 {
			t.Errorf("rollback_failed logged %v", recs)
		}
	}
	h := newHarness(t)
	h.rt.lists = [][]docker.WorkerContainer{{}, {{ID: "late", Labels: workerLabels(tNode, proto.RunnerWorkerScope{PoolID: tPool, Generation: 3, AttemptID: tOther})}}}
	ack := h.svc.Admit(ctx, testCmd(1))
	wantRefusal(t, ack, proto.RunnerWorkerConflict)
	calls := h.log.snapshot()
	n := len(calls)
	if calls[n-3] != "Remove("+tWorker+")" || calls[n-2] != "Release" || calls[n-1] != "Save(1)" {
		t.Fatalf("calls %v", calls)
	}
	h = newHarness(t)
	h.rt.lists = [][]docker.WorkerContainer{{}}
	h.rt.mutate = nil
	// A listing that fails after create also rolls back.
	h.rt.inspect = func(id string) (docker.ObservedWorker, error) {
		h.rt.listErr = errors.New("daemon gone")
		return goodObserved(h.rt.created[0], id), nil
	}
	wantRefusal(t, h.svc.Admit(ctx, testCmd(1)), proto.RunnerWorkerRuntimeError)
	if !h.log.has("Remove(" + tWorker + ")") {
		t.Fatal("no Remove")
	}
}

// TC-1217-19: two racing admissions create one worker.
func TestAdmitSerialised(t *testing.T) {
	for _, first := range []uint64{6, 7} {
		h := newHarness(t)
		gate := make(chan struct{})
		h.rt.createGate = gate
		second := uint64(13) - first
		var wg sync.WaitGroup
		var firstAck, secondAck proto.RunnerWorkerAdmitAck
		wg.Add(1)
		go func() { defer wg.Done(); firstAck = h.svc.Admit(ctx, testCmd(first)) }()
		for h.log.count("Create") == 0 { // the first admission is inside Create
			runtime.Gosched()
		}
		wg.Add(1)
		go func() { defer wg.Done(); secondAck = h.svc.Admit(ctx, testCmd(second)) }()
		close(gate)
		wg.Wait()
		if !firstAck.OK {
			t.Fatalf("first %+v", firstAck)
		}
		if h.log.count("Create") != 1 || h.log.overlap {
			t.Fatalf("Create %d times, overlap %v", h.log.count("Create"), h.log.overlap)
		}
		// The first attempt is owned until a remove verifies it, so a later
		// generation is refused before it looks at the node
		// (geekdojo/geekdojo-brain#1220).
		want := proto.RunnerWorkerCleanupUnresolved
		if second == 6 {
			want = proto.RunnerWorkerStaleGeneration
		}
		wantRefusal(t, secondAck, want)
	}
}

// TC-1217-20 and TC-1230-27: preload verifies the runner image and the
// proxy image, and checks free space on Docker's root only before it pulls.
func TestPreload(t *testing.T) {
	ref := testPreload().Image.Ref()
	absent := func(h *harness, refs ...string) {
		h.rt.images = map[string]fakeImage{}
		for _, r := range refs {
			h.rt.images[r] = fakeImage{}
		}
		// The pull lands the image as linux/this arch, unless a test says otherwise.
		h.puller.then = func() {
			h.rt.mu.Lock()
			defer h.rt.mu.Unlock()
			for _, r := range refs {
				h.rt.images[r] = fakeImage{present: true, arch: tArch, os: "linux"}
			}
		}
	}
	t.Run("both present: no pull and no disk check", func(t *testing.T) {
		h := newHarness(t)
		h.disk = testPreload().MinFreeDiskBytes - 1 // under the floor, above 1 GiB
		if ack := h.svc.Preload(ctx, testPreload()); !ack.OK {
			t.Fatalf("ack %+v", ack)
		}
		want := []string{"ImagePresent(" + ref + ")", "ImagePresent(" + tProxy + ")"}
		if got := h.log.snapshot(); !slices.Equal(got, want) {
			t.Fatalf("calls %v", got)
		}
		if recs := h.records("runnerworker.preloaded"); len(recs) != 1 || recs[0].level != slog.LevelInfo || recs[0].attrs["pulled"] != false {
			t.Fatalf("records %v", recs)
		}
	})
	wantCompose := "services:\n  runner-worker:\n    image: \"" + proto.RunnerWorkerRepository + "@" + tDigest + "\"\n" +
		"  runner-worker-proxy:\n    image: \"" + tProxy + "\"\n"
	for name, missing := range map[string][]string{"runner image absent": {ref}, "proxy absent": {tProxy}, "both absent": {ref, tProxy}} {
		t.Run(name+": one compose of both is pulled", func(t *testing.T) {
			h := newHarness(t)
			absent(h, missing...)
			if ack := h.svc.Preload(ctx, testPreload()); !ack.OK {
				t.Fatalf("ack %+v", ack)
			}
			if n := h.log.count("Pull"); n != 1 || !h.log.has("DiskFree("+tRoot+")") {
				t.Fatalf("calls %v", h.log.snapshot())
			}
			if h.puller.appID != "runner-worker" || h.puller.compose != wantCompose {
				t.Fatalf("Pull(%q, %q)", h.puller.appID, h.puller.compose)
			}
			if i, j := h.log.index("DiskFree("+tRoot+")"), h.log.index("Pull"); i > j {
				t.Errorf("the disk check came after the pull: %v", h.log.snapshot())
			}
			if recs := h.records("runnerworker.preloaded"); len(recs) != 1 || recs[0].attrs["pulled"] != true {
				t.Fatalf("records %v", recs)
			}
		})
	}
	for name, which := range map[string]string{"runner": ref, "proxy": tProxy} {
		t.Run("a pulled "+name+" image of another architecture", func(t *testing.T) {
			h := newHarness(t)
			absent(h, which)
			h.puller.then = func() {
				h.rt.mu.Lock()
				defer h.rt.mu.Unlock()
				h.rt.images[which] = fakeImage{present: true, arch: "amd64", os: "linux"}
			}
			if ack := h.svc.Preload(ctx, testPreload()); ack.OK || ack.Refusal != proto.RunnerWorkerArchMismatch {
				t.Fatalf("ack %+v, want arch_mismatch", ack)
			}
		})
	}
	t.Run("a proxy still absent after the pull", func(t *testing.T) {
		h := newHarness(t)
		absent(h, tProxy)
		h.puller.then = nil
		ack := h.svc.Preload(ctx, testPreload())
		if ack.OK || ack.Refusal != proto.RunnerWorkerImageNotPresent || ack.Message != proxyNotPresent {
			t.Fatalf("ack %+v", ack)
		}
	})
	rows := []struct {
		name string
		mod  func(*harness, *proto.RunnerWorkerPreloadCmd)
		want proto.RunnerWorkerRefusal
	}{
		{"version", func(_ *harness, c *proto.RunnerWorkerPreloadCmd) { c.Version = 2 }, proto.RunnerWorkerUnsupportedVersion},
		{"node", func(_ *harness, c *proto.RunnerWorkerPreloadCmd) { c.NodeID = "n2" }, proto.RunnerWorkerWrongNode},
		{"repository", func(_ *harness, c *proto.RunnerWorkerPreloadCmd) { c.Image.Repository = "docker.io/library/busybox" }, proto.RunnerWorkerImageNotAllowed},
		{"arch", func(_ *harness, c *proto.RunnerWorkerPreloadCmd) { c.Image.Arch = "amd64" }, proto.RunnerWorkerArchMismatch},
		{"zero floor", func(_ *harness, c *proto.RunnerWorkerPreloadCmd) { c.MinFreeDiskBytes = 0 }, proto.RunnerWorkerMalformed},
		// A pull is needed from here on.
		{"low disk", func(h *harness, c *proto.RunnerWorkerPreloadCmd) { absent(h, ref); h.disk = c.MinFreeDiskBytes - 1 }, proto.RunnerWorkerInsufficientDisk},
		{"disk error", func(h *harness, _ *proto.RunnerWorkerPreloadCmd) { absent(h, tProxy); h.diskErr = errors.New("statfs") }, proto.RunnerWorkerRuntimeError},
		{"info error", func(h *harness, _ *proto.RunnerWorkerPreloadCmd) { absent(h, ref); h.rt.infoErr = errors.New("daemon") }, proto.RunnerWorkerRuntimeError},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			c := testPreload()
			r.mod(h, &c)
			ack := h.svc.Preload(ctx, c)
			if ack.OK || ack.Refusal != r.want {
				t.Fatalf("ack %+v, want %s", ack, r.want)
			}
			if h.log.has("Pull") {
				t.Fatal("Pull was called")
			}
			if r.want == proto.RunnerWorkerUnsupportedVersion && !slices.Equal(ack.SupportedVersions, []int{1}) {
				t.Errorf("SupportedVersions %v", ack.SupportedVersions)
			}
		})
	}
	t.Run("a failed pull hides Docker's output", func(t *testing.T) {
		h := newHarness(t)
		absent(h, ref)
		h.puller.detail, h.puller.err = "docker compose pull: exit status 1 — manifest unknown", errors.New("exit status 1")
		ack := h.svc.Preload(ctx, testPreload())
		if ack.OK || ack.Refusal != proto.RunnerWorkerRuntimeError || ack.Message != pullFailedMessage {
			t.Fatalf("ack %+v", ack)
		}
		if strings.Contains(ack.Message, "manifest") {
			t.Error("Docker's output reached the ack")
		}
		if recs := h.records("runnerworker.refused"); len(recs) != 1 || !strings.Contains(recs[0].attrs["detail"].(string), "manifest") {
			t.Errorf("the log lacks the pull detail: %v", recs)
		}
	})
}

var sentence = regexp.MustCompile(`^[A-Z][^\n]*\.$`)

// TC-1217-21: logging and safe messages.
func TestLoggingAndMessages(t *testing.T) {
	for code, msg := range messages {
		if !sentence.MatchString(msg) {
			t.Errorf("%s: %q is not a sentence", code, msg)
		}
	}
	if len(messages) != 19 {
		t.Errorf("%d messages for 19 refusals", len(messages))
	}
	if !sentence.MatchString(pullFailedMessage) {
		t.Errorf("%q is not a sentence", pullFailedMessage)
	}
	h := newHarness(t)
	h.rt.mutate = func(o *docker.ObservedWorker) { o.Privileged = true }
	ack := h.svc.Admit(ctx, testCmd(1))
	if strings.Contains(ack.Message, tWorker) || !sentence.MatchString(ack.Message) {
		t.Errorf("message %q", ack.Message)
	}
	h.rt.mutate = nil
	h.svc.Admit(ctx, testCmd(2))
	for _, event := range []string{"runnerworker.refused", "runnerworker.admitted"} {
		recs := h.records(event)
		if len(recs) != 1 {
			t.Fatalf("%s: %d records", event, len(recs))
		}
		for _, k := range []string{"event", "node_id", "pool_id", "generation", "attempt_id", "correlation_id", "reason", "container_id"} {
			if _, ok := recs[0].attrs[k]; !ok {
				t.Errorf("%s lacks %s: %v", event, k, recs[0].attrs)
			}
		}
	}
	if recs := h.records("runnerworker.admitted"); recs[0].level != slog.LevelInfo {
		t.Errorf("admitted at %s", recs[0].level)
	}
	for code, want := range map[proto.RunnerWorkerRefusal]bool{
		proto.RunnerWorkerConflict: false, proto.RunnerWorkerInsufficientDisk: false, proto.RunnerWorkerStaleGeneration: false,
		proto.RunnerWorkerLimitNotEnforced: true, proto.RunnerWorkerGenerationRecordUnreadable: true, proto.RunnerWorkerRuntimeError: true,
	} {
		if errorLevel(code) != want {
			t.Errorf("errorLevel(%s) = %v", code, !want)
		}
	}
	if (&Refusal{Code: proto.RunnerWorkerConflict, Detail: "d"}).Error() != "runner_worker.conflict: d" {
		t.Error("Refusal.Error")
	}
}

// TC-1217-36: Recheck before start.
func TestRecheck(t *testing.T) {
	t.Run("clean node", func(t *testing.T) {
		h := newHarness(t)
		cmd := h.persistWorker(5)
		proxy := docker.WorkerContainer{ID: "proxy", Labels: proto.RunnerWorkerScopeLabels(tNode, cmd.Scope)}
		h.rt.lists[0] = append(h.rt.lists[0], proxy)
		if err := h.svc.Recheck(ctx, cmd); err != nil {
			t.Fatal(err)
		}
		for _, c := range []string{"Save", "Create", "Prepare", "Remove"} {
			if h.log.has(c) {
				t.Errorf("%s was called: %v", c, h.log.snapshot())
			}
		}
		if !h.log.has("Lookup") || !h.log.has("DiskFree("+tRoot+")") || !h.log.has("Inspect("+tWorker+")") {
			t.Errorf("calls %v", h.log.snapshot())
		}
	})
	rows := []struct {
		name string
		mod  func(*harness, *proto.RunnerWorkerAdmitCmd)
		want proto.RunnerWorkerRefusal
	}{
		{"another attempt's worker", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) {
			h.rt.lists[0] = append(h.rt.lists[0], docker.WorkerContainer{ID: "w-old",
				Labels: workerLabels(tNode, proto.RunnerWorkerScope{PoolID: tPool, Generation: 3, AttemptID: tOther})})
		}, proto.RunnerWorkerConflict},
		{"disk drops", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.disk = 1<<30 - 1 }, proto.RunnerWorkerInsufficientDisk},
		// The node's total changed: the budget differs from the worker's.
		{"memory total changes", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.rt.info.MemTotal += 1 << 20 }, proto.RunnerWorkerLimitNotEnforced},
		{"disk reading fails", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.diskErr = errors.New("x") }, proto.RunnerWorkerRuntimeError},
		{"cgroup v1", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.rt.info.CgroupVersion = "1" }, proto.RunnerWorkerIsolationUnavailable},
		{"pids drift", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) {
			h.rt.mutate = func(o *docker.ObservedWorker) { o.PidsLimit = nil }
		}, proto.RunnerWorkerLimitNotEnforced},
		{"network other than the policy's", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) {
			h.net.lookup = NetworkAttachment{Networks: []string{"other"}, Env: testAtt().Env}
		}, proto.RunnerWorkerLimitNotEnforced},
		{"worker gone", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.rt.lists = nil }, proto.RunnerWorkerRuntimeError},
		// F-1217-16: an inspect that fails is a failed read, not an unenforced limit.
		{"inspect fails", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) {
			h.rt.inspect = func(string) (docker.ObservedWorker, error) { return docker.ObservedWorker{}, errors.New("gone") }
		}, proto.RunnerWorkerRuntimeError},
		{"store at generation 6", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.store.rec.Generation = 6 }, proto.RunnerWorkerStaleGeneration},
		{"store for another attempt", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.store.rec.AttemptID = tOther }, proto.RunnerWorkerStaleGeneration},
		{"store unreadable", func(h *harness, _ *proto.RunnerWorkerAdmitCmd) { h.store.loadErr = errors.New("x") }, proto.RunnerWorkerGenerationRecordUnreadable},
		{"command for another node", func(_ *harness, c *proto.RunnerWorkerAdmitCmd) { c.NodeID = "n2" }, proto.RunnerWorkerWrongNode},
	}
	// Rows whose refusal carries its own sentence, not the code's.
	recheckSentences := map[string]string{"worker gone": "No worker on this node carries this reservation."}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newHarness(t)
			cmd := h.persistWorker(5)
			r.mod(h, &cmd)
			err := h.svc.Recheck(ctx, cmd)
			var ref *Refusal
			if !errors.As(err, &ref) || ref.Code != r.want {
				t.Fatalf("Recheck = %v, want %s", err, r.want)
			}
			if want, ok := recheckSentences[r.name]; ok && ref.message() != want {
				t.Errorf("message %q, want %q", ref.message(), want)
			}
			if h.log.has("Remove") || h.log.has("Save") || h.log.has("Create") {
				t.Fatalf("calls %v", h.log.snapshot())
			}
		})
	}
	t.Run("serialised with an admission", func(t *testing.T) {
		h := newHarness(t)
		cmd := h.persistWorker(5)
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(2)
			go func() { defer wg.Done(); _ = h.svc.Recheck(ctx, cmd) }()
			go func() { defer wg.Done(); h.svc.Admit(ctx, testCmd(4)) }()
		}
		wg.Wait()
		if h.log.overlap {
			t.Fatal("calls overlapped")
		}
	})
}
