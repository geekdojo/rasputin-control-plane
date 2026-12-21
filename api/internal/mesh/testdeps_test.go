package mesh

import (
	"context"
	"io"
	"log/slog"
	"sync"
)

// recordingGate is a DataGate that records the slot version of every call
// and answers err.
type recordingGate struct {
	mu    sync.Mutex
	slots []string
	err   error
	// onCall, when set, runs inside BeforeStart, so a test can note the gate
	// in a shared call log.
	onCall func()
}

func (g *recordingGate) BeforeStart(_ context.Context, slot string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.slots = append(g.slots, slot)
	if g.onCall != nil {
		g.onCall()
	}
	return g.err
}

func (g *recordingGate) calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.slots)
}

// discardLog drops every record.
func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// newSup is NewDockerSupervisor with a passing gate and a discarding logger
// when the test supplies neither: the many tests that predate the gate
// exercise other parts of the supervisor.
func newSup(cfg DockerSupervisorConfig) (*DockerSupervisor, error) {
	if cfg.DataGate == nil {
		cfg.DataGate = &recordingGate{}
	}
	if cfg.Log == nil {
		cfg.Log = discardLog()
	}
	return NewDockerSupervisor(cfg)
}
