package main

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/nodetrust"
	"github.com/geekdojo/rasputin-control-plane/api/internal/roster"
	"github.com/geekdojo/rasputin-control-plane/api/internal/scheduler"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

// TC-1299-25 (the schedule): reconcileEntries holds exactly one
// roster.converge entry, at meshReconcileEvery with a 90 s initial delay and
// a refresh-mode spec, and the entries beside it are unchanged.
func TestReconcileEntries_RosterRefresh_TC1299_25(t *testing.T) {
	entries := reconcileEntries(7*time.Minute, 6*time.Minute, 5*time.Minute, 24*time.Hour)
	var got []scheduler.Entry
	kinds := map[string]scheduler.Entry{}
	for _, e := range entries {
		kinds[e.Kind] = e
		if e.Kind == roster.ConvergeKind {
			got = append(got, e)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d roster.converge entries, want 1", len(got))
	}
	e := got[0]
	var spec roster.Spec
	if err := json.Unmarshal(e.Spec, &spec); err != nil || spec.Mode != roster.ModeRefresh {
		t.Errorf("spec = %s (%v), want refresh mode", e.Spec, err)
	}
	if e.Interval != 5*time.Minute || e.InitialDelay != 90*time.Second || e.Due != nil {
		t.Errorf("entry = %+v", e)
	}
	want := map[string][2]time.Duration{
		"firewall.reconcile":   {7 * time.Minute, 30 * time.Second},
		"apps.reconcile":       {6 * time.Minute, 60 * time.Second},
		"mesh.reconcile":       {5 * time.Minute, 90 * time.Second},
		nodetrust.ConvergeKind: {5 * time.Minute, 90 * time.Second},
		tlsca.LeafSweepKind:    {24 * time.Hour, 2 * time.Minute},
	}
	for k, w := range want {
		e, ok := kinds[k]
		if !ok || e.Interval != w[0] || e.InitialDelay != w[1] || len(e.Spec) != 0 {
			t.Errorf("%s = %+v (present %v), want it unchanged", k, e, ok)
		}
	}
	if len(entries) != len(want)+1 {
		t.Errorf("%d entries, want %d", len(entries), len(want)+1)
	}
}

// TC-1300-29 (the adapter): bmcHostSetting returns ("", nil) for an unset
// bmc.host_node_id, the stored id for a set one, and a non-nil error (never
// "" with nil) when the setup store cannot be read.
func TestBMCHostSetting_TC1300_29(t *testing.T) {
	ctx := t.Context()
	st, err := setup.OpenStore(ctx, filepath.Join(t.TempDir(), "settings.db"))
	if err != nil {
		t.Fatal(err)
	}
	a := bmcHostSetting{store: st}
	if id, err := a.Host(ctx); id != "" || err != nil {
		t.Errorf("unset: (%q, %v), want (\"\", nil)", id, err)
	}
	if err := st.Set(ctx, setup.KeyBMCHostNode, "tp-host"); err != nil {
		t.Fatal(err)
	}
	if id, err := a.Host(ctx); id != "tp-host" || err != nil {
		t.Errorf("set: (%q, %v)", id, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if id, err := a.Host(ctx); err == nil {
		t.Errorf("closed store: (%q, nil), want an error", id)
	}
}
