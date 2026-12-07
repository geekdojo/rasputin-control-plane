package aliastune

import (
	"context"
	"errors"
	"log/slog"
	"sync"
)

// GateDeps is the gate's collaborators. NewGate refuses a nil one.
type GateDeps struct {
	// Submit submits the tune job.
	Submit func(ctx context.Context) error
	Log    *slog.Logger
}

// Gate submits the tune once per api process, when two facts both hold
// (F-1173-01): the store is ready (StoreReady, from the store's first-ready
// check), and the tune leaf is usable (LeafUsable, from the startup sweep's
// report or the leaf's reload on a fresh mint). The facts may arrive in
// either order, from any goroutine, any number of times. There is no timer:
// a store whose leaf is never minted is never tuned, and says so in the
// sweep's own records.
type Gate struct {
	d GateDeps

	mu                              sync.Mutex
	storeReady, leafUsable, decided bool
}

// NewGate checks d and returns a Gate holding neither fact.
func NewGate(d GateDeps) (*Gate, error) {
	switch {
	case d.Submit == nil:
		return nil, errors.New("aliastune: NewGate: GateDeps.Submit is nil")
	case d.Log == nil:
		return nil, errors.New("aliastune: NewGate: GateDeps.Log is nil")
	}
	return &Gate{d: d}, nil
}

// StoreReady records that the store read ready.
func (g *Gate) StoreReady(ctx context.Context) {
	g.record(ctx, func() { g.storeReady = true })
}

// LeafUsable records that the tune leaf is usable.
func (g *Gate) LeafUsable(ctx context.Context) {
	g.record(ctx, func() { g.leafUsable = true })
}

// record sets one fact and, the first time both hold, submits the tune. The
// submit runs outside the lock, once: a refused submit is logged and not
// tried again in this process.
func (g *Gate) record(ctx context.Context, set func()) {
	g.mu.Lock()
	set()
	fire := g.storeReady && g.leafUsable && !g.decided
	if fire {
		g.decided = true
	}
	g.mu.Unlock()
	if !fire {
		return
	}
	if err := g.d.Submit(ctx); err != nil {
		g.d.Log.LogAttrs(ctx, slog.LevelError, "secret store cert sign-in tune not submitted; it is tried again at the next api start",
			slog.String("component", "secretstore"), slog.String("event", "secretstore.cert_alias_tune_submit_failed"),
			slog.String("err", err.Error()))
	}
}
