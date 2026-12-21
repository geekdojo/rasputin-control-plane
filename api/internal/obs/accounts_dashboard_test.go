package obs

import (
	"encoding/json"
	"regexp"
	"testing"
)

// engineName is the copy check's pattern: no key or string in the dashboard
// names the engine or its parts (principles.md:78-90).
var engineName = regexp.MustCompile(`(?i)keycloak|quarkus|agroal|\bjvm\b|\bjava\b|postgres|micrometer|infinispan`)

// TC-1052-08: the dashboard names no engine and the check catches a planted
// name; its uid and title; every panel's unit; every rasputin_* name a panel
// queries is one this change or SigninDoorSink writes; it is provisioned.
// TestProvisionedDashboards_EveryDatasourceRefResolves and
// TestRenderCompose_GrafanaDigestCoversProvisioning walk
// defaultGrafanaProvisioning, so they cover it as is.
func TestAccountsDashboard_TC_1052_08(t *testing.T) {
	if bad := vendorStrings(t, accountsDashboardJSON, engineName); len(bad) != 0 {
		t.Errorf("dashboard names the engine: %q", bad)
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(accountsDashboardJSON), &d); err != nil {
		t.Fatal(err)
	}
	panel := d["panels"].([]any)[4].(map[string]any)
	panel["description"] = "Keycloak heap"
	planted, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if bad := vendorStrings(t, string(planted), engineName); len(bad) != 1 || bad[0] != "Keycloak heap" {
		t.Errorf("planted copy: check found %q, want exactly the planted string", bad)
	}

	var meta struct {
		UID   string `json:"uid"`
		Title string `json:"title"`
	}
	if err := json.Unmarshal([]byte(accountsDashboardJSON), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.UID != "rasputin-accounts-signin" || meta.Title != "Accounts and sign-in" {
		t.Errorf("uid/title = %q/%q", meta.UID, meta.Title)
	}

	panels := unitPanels(t, accountsDashboardJSON)
	for _, title := range panelsWithoutUnit(panels) {
		t.Errorf("panel %q declares no unit", title)
	}
	written := map[string]bool{}
	for _, n := range []string{MetricIdentityReady, MetricIdentityUserEvents, MetricIdentityPasswordChecks, MetricIdentityHeapBytes,
		MetricIdentityDBConnections, MetricIdentityMemoryBytes, MetricIdentityDataBytes, MetricIdentityMarkerCorrections,
		MetricIdentityRulesIntact, MetricBreakglassOutstanding, MetricIdentityHistoryEvents,
		MetricSigninDoorUp, MetricSigninDoorRequests, MetricSigninThrottledSources} {
		written["rasputin_"+n] = true
	}
	wantTitles := map[string]bool{
		"Sign-in service state": false, "Sign-ins and failures": false, "Sign-in requests by door": false, "Lockouts": false,
		"Heap used against its limit": false, "Memory used against its limit": false, "Database connections": false, "Sign-in data size": false,
		"History events by class": false, // geekdojo/geekdojo-brain#322
	}
	for _, p := range panels {
		if _, ok := wantTitles[p.Title]; !ok {
			t.Errorf("unexpected panel %q", p.Title)
		}
		wantTitles[p.Title] = true
		if len(p.Targets) == 0 {
			t.Errorf("panel %q has no query", p.Title)
		}
		for _, tg := range p.Targets {
			names := rasputinMetricName.FindAllString(tg.Expr, -1)
			if len(names) == 0 {
				t.Errorf("panel %q query %q names no rasputin_ series", p.Title, tg.Expr)
			}
			for _, n := range names {
				if !written[n] {
					t.Errorf("panel %q queries %s, which nothing writes", p.Title, n)
				}
			}
		}
	}
	for title, seen := range wantTitles {
		if !seen {
			t.Errorf("no %q panel", title)
		}
	}

	found := false
	for _, f := range defaultGrafanaProvisioning {
		if f.path == "grafana-config/dashboards/accounts-signin.json" {
			found = f.body == accountsDashboardJSON
		}
	}
	if !found {
		t.Error("grafana-config/dashboards/accounts-signin.json with the dashboard is not in defaultGrafanaProvisioning")
	}
}
