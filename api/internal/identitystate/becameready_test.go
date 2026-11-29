package identitystate

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// countedMonitor is a Monitor over x's world whose BecameReady counts its
// calls.
func countedMonitor(t *testing.T, x *fixture) (*Monitor, *atomic.Int32) {
	t.Helper()
	fired := &atomic.Int32{}
	log, _ := logkittest.New()
	d := x.deps(log, x.ledger)
	d.BecameReady = func() { fired.Add(1) }
	m, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return m, fired
}

// expect reads m once and fails unless the reading is want and BecameReady
// has fired fires times in all.
func expect(t *testing.T, m *Monitor, fired *atomic.Int32, step string, want State, fires int32) {
	t.Helper()
	st, err := m.State(context.Background())
	if err != nil {
		t.Fatalf("%s: State: %v", step, err)
	}
	if st != want || fired.Load() != fires {
		t.Fatalf("%s: state %s, BecameReady fired %d times; want %s and %d", step, st, fired.Load(), want, fires)
	}
}

// TC-985-32: BecameReady fires once on each move into a state that serves
// from a state that blocks, or on the first reading, and never while the
// state holds, blocks, or moves between two states that serve.
func TestBecameReady_FiresOnTheTransition(t *testing.T) {
	x := newFixture(t)
	m, fired := countedMonitor(t, x)
	expect(t, m, fired, "first ready reading", Ready, 1)
	expect(t, m, fired, "a second ready reading", Ready, 1)
	x.w.set(func(w *world) { w.units.KC = kcStartPost })
	expect(t, m, fired, "a starting reading", Starting, 1)
	x.w.set(func(w *world) { w.units.KC = kcActive })
	expect(t, m, fired, "ready again", Ready, 2)
	// Ready → history-behind → ready moves only between states that serve.
	x.w.set(func(w *world) { w.historyBehind = true })
	expect(t, m, fired, "ready to history-behind", HistoryBehind, 2)
	x.w.set(func(w *world) { w.historyBehind = false })
	expect(t, m, fired, "history-behind to ready", Ready, 2)
}

// TC-985-50: the api starts before Keycloak, so the start drain fails and
// history is behind before the service ever reads ready (F-985-49). The move
// into history-behind is the fact that queues the next drain pass.
func TestBecameReady_APIStartsBeforeKeycloak(t *testing.T) {
	t.Run("abcd: starting, then history-behind, then ready", func(t *testing.T) {
		x := newFixture(t)
		m, fired := countedMonitor(t, x)
		x.w.set(func(w *world) { w.units.KC = kcStartPost; w.historyBehind = true })
		expect(t, m, fired, "(a) keycloak start-post", Starting, 0)
		x.w.set(func(w *world) { w.units.KC = kcActive })
		expect(t, m, fired, "(b) keycloak active, history behind", HistoryBehind, 1)
		expect(t, m, fired, "(c) a repeat reading", HistoryBehind, 1)
		x.w.set(func(w *world) { w.historyBehind = false })
		expect(t, m, fired, "(d) history drained", Ready, 1)
	})
	t.Run("e: first reading finds history-behind", func(t *testing.T) {
		x := newFixture(t)
		x.w.set(func(w *world) { w.historyBehind = true })
		m, fired := countedMonitor(t, x)
		expect(t, m, fired, "(e) first reading", HistoryBehind, 1)
	})
	t.Run("f: history stays behind, nothing retries", func(t *testing.T) {
		x := newFixture(t)
		x.w.set(func(w *world) { w.historyBehind = true })
		m, fired := countedMonitor(t, x)
		expect(t, m, fired, "(f) first reading", HistoryBehind, 1)
		for range 5 {
			expect(t, m, fired, "(f) a later reading", HistoryBehind, 1)
		}
	})
	t.Run("g: features unchecked, then history-behind", func(t *testing.T) {
		x := newFixture(t)
		x.w.set(func(w *world) { w.featuresErr = errors.New("serverinfo unreadable"); w.historyBehind = true })
		m, fired := countedMonitor(t, x)
		expect(t, m, fired, "(g) features check cannot finish", FeaturesUnchecked, 0)
		x.w.set(func(w *world) { w.featuresErr = nil })
		expect(t, m, fired, "(g) features check passes, history behind", HistoryBehind, 1)
	})
	t.Run("h: first reading finds apps-paused", func(t *testing.T) {
		x := newFixture(t)
		x.w.set(func(w *world) { w.appsPaused = true })
		m, fired := countedMonitor(t, x)
		expect(t, m, fired, "(h) first reading", AppsPaused, 1)
		x.w.set(func(w *world) { w.appsPaused = false })
		expect(t, m, fired, "(h) apps-paused to ready", Ready, 1)
	})
	t.Run("i: concurrent first readings fire once", func(t *testing.T) {
		x := newFixture(t)
		x.w.set(func(w *world) { w.historyBehind = true })
		m, fired := countedMonitor(t, x)
		const readers = 16
		start := make(chan struct{})
		errs := make(chan error, readers)
		var wg sync.WaitGroup
		for range readers {
			wg.Go(func() {
				<-start
				st, err := m.State(context.Background())
				if err == nil && st != HistoryBehind {
					err = errors.New("read " + string(st) + ", want history-behind")
				}
				errs <- err
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("(i) %v", err)
			}
		}
		if n := fired.Load(); n != 1 {
			t.Fatalf("(i) %d concurrent first readings fired BecameReady %d times, want 1", readers, n)
		}
	})
}

// A Monitor without BecameReady, as every mode but keycloak builds it, reads
// ready without calling anything.
func TestBecameReady_NilCallsNothing(t *testing.T) {
	x := newFixture(t)
	if st, err := x.m.State(context.Background()); err != nil || st != Ready {
		t.Fatalf("state %s, %v; want ready", st, err)
	}
}
