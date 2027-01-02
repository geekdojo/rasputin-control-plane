package runnerworker

import (
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/runnernet"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1230-23: budgetFor gives the one budget a node's totals allow, and
// refuses a node too small for a job, with the total and the reserve in the
// log detail and never in the ack.
func TestBudgetFor_TC1230_23(t *testing.T) {
	proxy := uint64(runnernet.ProxyMemoryBytes)
	var last uint64
	for _, total := range []int64{4 * gib, 16 * gib, 64 * gib} {
		b, r := budgetFor(docker.WorkerInfo{NCPU: 4, MemTotal: total}, proxy)
		if r != nil {
			t.Fatalf("total %d: %v", total, r)
		}
		mem := uint64(total) - 512<<20 - proxy
		rest := mem - 1<<20 - 64<<20
		want := Budget{CPUMillis: 3500, MemoryBytes: mem, Pids: 4096, MinFreeDiskBytes: 1 << 30,
			Scratch: Scratch{CredBytes: 1 << 20, DiagBytes: 64 << 20, WorkBytes: rest / 2, TmpBytes: rest / 4, HomeBytes: rest / 4}}
		if b != want {
			t.Errorf("total %d:\n got %+v\nwant %+v", total, b, want)
		}
		sc := b.Scratch
		if sum := sc.CredBytes + sc.DiagBytes + sc.WorkBytes + sc.TmpBytes + sc.HomeBytes; sum > b.MemoryBytes {
			t.Errorf("total %d: scratch %d exceeds memory %d", total, sum, b.MemoryBytes)
		}
		if b.MemoryBytes <= last {
			t.Errorf("total %d: memory %d is not larger than the smaller total's %d", total, b.MemoryBytes, last)
		}
		last = b.MemoryBytes
	}
	if b, _ := budgetFor(docker.WorkerInfo{NCPU: 8, MemTotal: 4 * gib}, proxy); b.CPUMillis != 7500 {
		t.Errorf("8 CPUs give %d millis, want 7500", b.CPUMillis)
	}
	for _, c := range []struct {
		name string
		info docker.WorkerInfo
	}{
		{"904 MB", docker.WorkerInfo{NCPU: 4, MemTotal: 904_000_000}},
		{"MemTotal 0", docker.WorkerInfo{NCPU: 4}},
		{"MemTotal negative", docker.WorkerInfo{NCPU: 4, MemTotal: -1}},
		{"NCPU 0", docker.WorkerInfo{MemTotal: 4 * gib}},
		{"under the reserve, no wrap", docker.WorkerInfo{NCPU: 4, MemTotal: 100 << 20}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, r := budgetFor(c.info, proxy); r == nil || r.Code != proto.RunnerWorkerInsufficientCapacity {
				t.Fatalf("budgetFor = %v, want insufficient_capacity", r)
			}
		})
	}
	t.Run("the log carries the total and reserve; the ack does not", func(t *testing.T) {
		h := newHarness(t)
		h.rt.info.MemTotal = 904_000_000
		ack := h.svc.Admit(ctx, testCmd(1))
		wantRefusal(t, ack, proto.RunnerWorkerInsufficientCapacity)
		reserve := strconv.FormatUint(512<<20+tNetMem, 10)
		recs := h.records("runnerworker.refused")
		if len(recs) != 1 {
			t.Fatalf("records %v", recs)
		}
		detail, _ := recs[0].attrs["detail"].(string)
		if !strings.Contains(detail, "904000000") || !strings.Contains(detail, reserve) {
			t.Errorf("detail %q lacks the total or the reserve", detail)
		}
		if strings.Contains(ack.Message, "904000000") || strings.Contains(ack.Message, reserve) {
			t.Errorf("the ack carries the figures: %q", ack.Message)
		}
	})
}

// validate refuses each malformed shape (the checks moved from proto).
func TestBudgetValidate(t *testing.T) {
	good := testBudget()
	for name, mod := range map[string]func(*Budget){
		"zero cpu":              func(b *Budget) { b.CPUMillis = 0 },
		"pids above 4096":       func(b *Budget) { b.Pids = 4097 },
		"scratch under 1 MiB":   func(b *Budget) { b.Scratch.CredBytes = 1<<20 - 1 },
		"scratch above memory":  func(b *Budget) { b.Scratch.WorkBytes = b.MemoryBytes },
		"a size wraps the sum":  func(b *Budget) { b.Scratch.TmpBytes = ^uint64(0) },
		"zero minFreeDiskBytes": func(b *Budget) { b.MinFreeDiskBytes = 0 },
	} {
		b := good
		mod(&b)
		if b.validate() == nil {
			t.Errorf("%s: validate passed", name)
		}
	}
	if err := good.validate(); err != nil {
		t.Fatalf("the test budget: %v", err)
	}
}
