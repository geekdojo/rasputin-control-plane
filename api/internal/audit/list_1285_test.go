package audit

import (
	"context"
	"slices"
	"testing"
)

// TC-1285-16 (the audit half): List reads audit.read and me.read, not
// capabilities: an Administrator not asking for their own sees every
// record; a viewer, a role-less reader, or anyone setting Own sees only
// their own; a reader with no account sees an empty page, except an
// Administrator not asking for their own, who sees every record as at
// 496f2170 (recorder.go:380). A firewall
// intent's started record, under Capability "control", is in the actions
// budget.
func TestRecorder_TC1285_16_ListAndBudget(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(Record{ID: "byA", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "A"})
	h.record(Record{ID: "aboutA", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "B", Subject: "A"})
	h.record(Record{ID: "byB", Class: ClassRoute, Outcome: OutcomeStarted, Actor: "B"})
	for name, c := range map[string]struct {
		rd   Reader
		want []string
	}{
		"admin":          {Reader{Caps: caps("X", "admin"), Account: "X"}, []string{"aboutA", "byA", "byB"}},
		"admin own":      {Reader{Caps: caps("A", "admin"), Account: "A", Own: true}, []string{"aboutA", "byA"}},
		"viewer":         {Reader{Caps: caps("A", "viewer"), Account: "A"}, []string{"aboutA", "byA"}},
		"operator":       {Reader{Caps: caps("A", "operator"), Account: "A"}, []string{"aboutA", "byA"}},
		"no role":        {Reader{Caps: caps("A"), Account: "A"}, []string{"aboutA", "byA"}},
		"no account":     {Reader{Caps: caps("X", "viewer")}, []string{}},
		"admin, none":    {Reader{Caps: caps("X", "admin")}, []string{"aboutA", "byA", "byB"}}, // as at 496f2170
		"own no account": {Reader{Caps: caps("X", "viewer"), Own: true}, []string{}},
	} {
		p, err := h.rec.List(context.Background(), c.rd, Query{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(p); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	h.record(Record{ID: "fw", Class: ClassFirewallIntent, Outcome: OutcomeStarted, Actor: "A", Capability: "control"})
	if b := h.col("fw", "budget"); b != BudgetActions {
		t.Errorf("a firewall intent's started record is in %q, want actions", b)
	}
}
