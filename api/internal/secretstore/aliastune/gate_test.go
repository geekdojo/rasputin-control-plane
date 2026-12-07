package aliastune

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

func newTestGate(t *testing.T, submitErr error) (*Gate, *atomic.Int32, *logkittest.Recorder) {
	t.Helper()
	log, rec := logkittest.New()
	var n atomic.Int32
	g, err := NewGate(GateDeps{Submit: func(context.Context) error { n.Add(1); return submitErr }, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return g, &n, rec
}

// TC-1173-14 (F-1173-01), the gate itself: one fact alone submits nothing;
// the second, in either order, submits exactly once; repeats submit nothing
// more.
func TestGate_BothFactsInEitherOrder(t *testing.T) {
	for name, order := range map[string][2]func(*Gate, context.Context){
		"store ready first": {(*Gate).StoreReady, (*Gate).LeafUsable},
		"leaf usable first": {(*Gate).LeafUsable, (*Gate).StoreReady},
	} {
		t.Run(name, func(t *testing.T) {
			g, n, rec := newTestGate(t, nil)
			order[0](g, t.Context())
			order[0](g, t.Context())
			if got := n.Load(); got != 0 {
				t.Fatalf("%d submits with one fact, want 0", got)
			}
			order[1](g, t.Context())
			if got := n.Load(); got != 1 {
				t.Fatalf("%d submits with both facts, want 1", got)
			}
			order[0](g, t.Context())
			order[1](g, t.Context())
			if got := n.Load(); got != 1 {
				t.Errorf("%d submits after repeats, want 1", got)
			}
			if len(rec.AtLevel(slog.LevelError)) != 0 {
				t.Errorf("ERROR records: %s", rec.Text())
			}
		})
	}
}

// TC-1173-14: each fact repeated many times from concurrent goroutines gives
// exactly one submit in total (run under -race).
func TestGate_ConcurrentFacts(t *testing.T) {
	for range 20 {
		g, n, _ := newTestGate(t, nil)
		var wg sync.WaitGroup
		for i := range 64 {
			wg.Go(func() {
				if i%2 == 0 {
					g.StoreReady(t.Context())
				} else {
					g.LeafUsable(t.Context())
				}
			})
		}
		wg.Wait()
		if got := n.Load(); got != 1 {
			t.Fatalf("%d submits, want exactly 1", got)
		}
	}
}

// TC-1173-16, the gate's part: a refused submit is one ERROR record with err,
// and is not tried again in the process.
func TestGate_SubmitRefused(t *testing.T) {
	g, n, rec := newTestGate(t, errors.New("runner refused"))
	g.StoreReady(t.Context())
	g.LeafUsable(t.Context())
	g.LeafUsable(t.Context())
	if got := n.Load(); got != 1 {
		t.Errorf("%d submits, want 1 and no retry", got)
	}
	r := one(t, rec, slog.LevelError, "secretstore.cert_alias_tune_submit_failed")
	wantAttrs(t, r, map[string]string{"component": "secretstore", "err": "runner refused"})
}
