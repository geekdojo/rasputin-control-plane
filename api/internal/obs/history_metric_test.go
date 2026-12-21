package obs

import (
	"encoding/json"
	"testing"
)

// TC-322-41 (obs half): a labelled gauge is written with its labels, and the
// dashboard plots the history by class: its query, its unit, and noValue
// copy the vendor-neutral check passes. The gauges per fixed class are the
// composition root's (cmd/rasputin-api audit_wiring_test.go).
func TestHistoryMetric_TC322_41(t *testing.T) {
	g := newIdentityRig(t, func(d *IdentityHealthDeps) {
		d.Gauges = []IdentityGauge{
			{Name: MetricIdentityHistoryEvents, Labels: []Label{{Name: "class", Value: "job"}}, Read: func() (float64, bool) { return 3, true }},
			{Name: MetricIdentityHistoryEvents, Labels: []Label{{Name: "class", Value: "route"}}, Read: func() (float64, bool) { return 5, true }},
		}
	})
	g.trigger(t)
	got := map[string]float64{}
	for _, s := range named(g.last(t), MetricIdentityHistoryEvents) {
		if len(s.Labels) != 1 || s.Labels[0].Name != "class" {
			t.Fatalf("series labels %+v, want class only", s.Labels)
		}
		got[s.Labels[0].Value] = s.Value
	}
	if len(got) != 2 || got["job"] != 3 || got["route"] != 5 {
		t.Errorf("history series %v", got)
	}

	var d struct {
		Panels []struct {
			Title       string `json:"title"`
			FieldConfig struct {
				Defaults struct {
					Unit    string `json:"unit"`
					NoValue string `json:"noValue"`
				} `json:"defaults"`
			} `json:"fieldConfig"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal([]byte(accountsDashboardJSON), &d); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range d.Panels {
		if p.Title != "History events by class" {
			continue
		}
		found = true
		want := "sum by (class) (increase(rasputin_identity_history_events_total[$__rate_interval]))"
		if len(p.Targets) != 1 || p.Targets[0].Expr != want {
			t.Errorf("query %+v, want %q", p.Targets, want)
		}
		if p.FieldConfig.Defaults.Unit != "short" || p.FieldConfig.Defaults.NoValue == "" {
			t.Errorf("unit %q, noValue %q", p.FieldConfig.Defaults.Unit, p.FieldConfig.Defaults.NoValue)
		}
		if bad := vendorStrings(t, `{"v":"`+p.FieldConfig.Defaults.NoValue+`"}`, engineName); len(bad) != 0 {
			t.Errorf("noValue names the engine: %q", bad)
		}
	}
	if !found {
		t.Error("no History events by class panel")
	}
}
