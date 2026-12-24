package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
)

// installed keeps each AccountRequester installed.
type installed []apipkg.AccountRequester

func (s *installed) SetAccountRequests(r apipkg.AccountRequester) { *s = append(*s, r) }

// readyFact is an identity service that answers ready.
type readyFact struct{}

func (readyFact) Ready(context.Context) error { return nil }

// sweepCheckFor is the commit check withSweep builds under keycloak.
func sweepCheckFor(t *testing.T) *accounts.SweepCheck {
	t.Helper()
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if w, err = w.withSweep(readyFact{}, time.Now, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if w.sweepCheck == nil {
		t.Fatal("no sweep check under keycloak")
	}
	return w.sweepCheck
}

// TC-1287-37: under keycloak withSweep builds the sweep, its gate and its
// commit check; the sweep is the drain's last pass sink; installRequests
// installs the gate, never the bare requests; a nil collaborator is refused.
// Under off and mock nothing is built and nothing installed.
func TestSweepWiring_TC1287_37(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	for name, c := range map[string]struct {
		ready accounts.SweepReadiness
		now   func() time.Time
		log   *slog.Logger
	}{
		"no readiness": {nil, time.Now, log},
		"no clock":     {readyFact{}, nil, log},
		"no logger":    {readyFact{}, time.Now, nil},
	} {
		if _, err := w.withSweep(c.ready, c.now, c.log); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if w, err = w.withSweep(readyFact{}, time.Now, log); err != nil {
		t.Fatal(err)
	}
	if w.sweep == nil || w.sweepCheck == nil || w.gated == nil {
		t.Fatalf("sweep %v, check %v, gate %v", w.sweep, w.sweepCheck, w.gated)
	}
	if s := w.drainSinks(convergeSinks{}); len(s.pass) == 0 || s.pass[len(s.pass)-1] != w.sweep {
		t.Errorf("the sweep is not the last pass sink: %v", s.pass)
	}
	var got installed
	w.installRequests(&got)
	if len(got) != 1 {
		t.Fatalf("installed %d", len(got))
	}
	if g, ok := got[0].(accounts.GatedRequests); !ok || g.Next != w.requests || g.Sweep != w.sweep {
		t.Errorf("installed %T %+v, want the gate over the requests and the sweep", got[0], got[0])
	}
	for _, mode := range []string{identityModeOff, identityModeMock} {
		d.mode = mode
		o, err := wireAccounts(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		if o, err = o.withSweep(nil, nil, nil); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		var none installed
		o.installRequests(&none)
		if o.sweep != nil || o.sweepCheck != nil || o.gated != nil || len(none) != 0 {
			t.Errorf("%s: sweep %v, check %v, gate %v, installed %d", mode, o.sweep, o.sweepCheck, o.gated, len(none))
		}
	}
}
