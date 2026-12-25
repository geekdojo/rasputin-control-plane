package main

import (
	"context"
	"log/slog"
	"sync"
)

// storePasses is the store's first-ready hook as main hands it to the passes
// that load sign-in secrets once: the catalog apps' and the outside apps'
// vault entries, and the RADIUS converge. The secret store's roll-forward
// starts on the same reading as they do, and its Hold refuses a pass that
// runs under it, so rerun runs them again when the roll-forward ends
// (geekdojo/geekdojo-brain#1189).
type storePasses struct {
	first firstReader
	log   *slog.Logger

	mu     sync.Mutex
	passes []*storePass
}

// storePass is one registration.
type storePass struct {
	ctx     context.Context
	run     func(context.Context)
	started bool
}

func newStorePasses(first firstReader, log *slog.Logger) *storePasses {
	return &storePasses{first: first, log: log}
}

// OnFirstReady registers fn on the store's first ready reading, and keeps it
// with its own ctx for rerun.
func (p *storePasses) OnFirstReady(ctx context.Context, fn func(context.Context)) {
	s := &storePass{ctx: ctx, run: fn}
	p.mu.Lock()
	p.passes = append(p.passes, s)
	p.mu.Unlock()
	p.first.OnFirstReady(ctx, func(ctx context.Context) {
		p.mu.Lock()
		s.started = true
		p.mu.Unlock()
		fn(ctx)
	})
}

// rerun runs every pass that has started again, each in a goroutine of its
// own with the ctx it was registered with, as the first run did. The caller
// calls it only once the Hold is off: a pass that has not started yet then
// finds the Hold off in its first run, so it is left to that one.
func (p *storePasses) rerun() {
	p.mu.Lock()
	var again []*storePass
	for _, s := range p.passes {
		if s.started {
			again = append(again, s)
		}
	}
	p.mu.Unlock()
	if len(again) == 0 {
		return
	}
	p.log.Info("secret store upgrade ended: loading the sign-in secrets again",
		"component", "secretstore", "event", "secretstore.signin_passes_rerun", "count", len(again))
	for _, s := range again {
		go s.run(s.ctx)
	}
}
