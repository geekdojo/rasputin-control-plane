package runnerworker

import (
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Scratch sizes the worker's five tmpfs mounts, in bytes. Their pages count
// against the worker's memory limit (measured in the #1213 spike), so their
// sum may not exceed Budget.MemoryBytes.
type Scratch struct {
	HomeBytes uint64
	WorkBytes uint64
	TmpBytes  uint64
	DiagBytes uint64
	CredBytes uint64
}

// Budget is the worker's local limits: CPU in thousandths of a CPU, memory
// (and swap, which equals it) in bytes, a pids limit, the free space
// Docker's root must keep, and the scratch sizes. The agent works it out
// from its own node's totals (budgetFor); it is never on the wire
// (geekdojo/geekdojo-brain#1230).
type Budget struct {
	CPUMillis        uint64
	MemoryBytes      uint64
	Pids             uint64
	MinFreeDiskBytes uint64
	Scratch          Scratch
}

// The figures budgetFor works from.
const (
	// osReserve is what the operating system and the agent keep of the
	// node's total memory.
	osReserve = 512 << 20
	// minJobMemory is the least memory a job is given; a node with less left
	// takes no worker.
	minJobMemory = 256 << 20
	// cpuReserveMillis is the CPU the node keeps for itself.
	cpuReserveMillis = 500
	// workerPids is every worker's pids limit, and the most a budget holds.
	workerPids = 4096
	// credBytes and diagBytes are the credential and diagnostic tmpfs
	// sizes; the rest of the memory is split ½ work, ¼ tmp and ¼ home.
	credBytes = 1 << 20
	diagBytes = 64 << 20
	// minScratchBytes is the smallest tmpfs a budget holds.
	minScratchBytes = 1 << 20
	// minFreeDisk is the free space Docker's root must keep at admission.
	minFreeDisk = 1 << 30
)

// budgetFor is the one budget a node's totals give a worker: memory is the
// total less osReserve and the worker network's own (networkMemory), CPU is
// every CPU less cpuReserveMillis. A node with no memory total or CPU count,
// or with under minJobMemory left, is refused insufficient_capacity; the
// total and the reserve go to the log detail, never to the ack. Admission,
// replay, recheck and start all call it with the same totals, so each
// rebuilds the same spec.
func budgetFor(info docker.WorkerInfo, networkMemory uint64) (Budget, *Refusal) {
	if info.MemTotal <= 0 || info.NCPU <= 0 {
		return Budget{}, refuse(proto.RunnerWorkerInsufficientCapacity, "docker info reports %d bytes of memory and %d CPUs", info.MemTotal, info.NCPU)
	}
	total := uint64(info.MemTotal)
	reserve := osReserve + networkMemory // networkMemory is a compile-time constant far below the wrap
	if total < reserve || total-reserve < minJobMemory {
		return Budget{}, refuse(proto.RunnerWorkerInsufficientCapacity,
			"memory total %d less the reserve %d leaves under %d for a job", total, reserve, minJobMemory)
	}
	mem := total - reserve
	rest := mem - credBytes - diagBytes
	b := Budget{
		CPUMillis:        uint64(info.NCPU)*1000 - cpuReserveMillis,
		MemoryBytes:      mem,
		Pids:             workerPids,
		MinFreeDiskBytes: minFreeDisk,
		Scratch: Scratch{WorkBytes: rest / 2, TmpBytes: rest / 4, HomeBytes: rest / 4,
			DiagBytes: diagBytes, CredBytes: credBytes},
	}
	if err := b.validate(); err != nil {
		return Budget{}, refuse(proto.RunnerWorkerInsufficientCapacity, "the budget for memory total %d is invalid: %s", total, err.Error())
	}
	return b, nil
}

// validate checks the budget's shape: every field set, pids at most
// workerPids, every scratch size at least minScratchBytes, and the scratch
// sizes adding up to no more than the memory.
func (b Budget) validate() error {
	fields := []struct {
		name string
		v    uint64
	}{
		{"cpuMillis", b.CPUMillis}, {"memoryBytes", b.MemoryBytes}, {"pids", b.Pids},
		{"minFreeDiskBytes", b.MinFreeDiskBytes},
		{"scratch.homeBytes", b.Scratch.HomeBytes}, {"scratch.workBytes", b.Scratch.WorkBytes},
		{"scratch.tmpBytes", b.Scratch.TmpBytes}, {"scratch.diagBytes", b.Scratch.DiagBytes},
		{"scratch.credBytes", b.Scratch.CredBytes},
	}
	for _, f := range fields {
		if f.v == 0 {
			return fmt.Errorf("budget.%s is zero", f.name)
		}
	}
	if b.Pids > workerPids {
		return fmt.Errorf("budget.pids is above %d", workerPids)
	}
	var sum uint64
	for _, f := range fields[4:] {
		if f.v < minScratchBytes {
			return fmt.Errorf("budget.%s is under 1 MiB", f.name)
		}
		// Each size is at most memoryBytes once the sum check below has
		// passed for the ones before it, so the sum cannot wrap: stop as soon
		// as it passes memoryBytes.
		sum += f.v
		if sum > b.MemoryBytes || sum < f.v {
			return errors.New("budget.scratch adds up to more than budget.memoryBytes")
		}
	}
	return nil
}
