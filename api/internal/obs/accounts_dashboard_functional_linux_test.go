//go:build linux

// Functional test for the "Accounts and sign-in" dashboard
// (geekdojo/geekdojo-brain#1052), against the real pinned Grafana and
// VictoriaMetrics images, driven by the supervisor. Same opt-in and harness as
// TC-939-17 (secret_store_dashboard_functional_linux_test.go):
// RASPUTIN_GRAFANA_FUNCTIONAL=required in CI turns every skip into a failure.

package obs

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/vmtest"
)

// seedAccountsMetrics writes five minutes of every series the dashboard
// queries, rendered by encodeSeries exactly as VMSink sends them, one sample
// every 10s ending 30s back, then waits until VictoriaMetrics serves every
// sample of every one (vmtest.Seed).
func seedAccountsMetrics(t *testing.T, sup *DockerComposeSupervisor) {
	t.Helper()
	now := time.Now()
	l := func(kv ...string) []Label {
		var out []Label
		for i := 0; i < len(kv); i += 2 {
			out = append(out, Label{Name: kv[i], Value: kv[i+1]})
		}
		return out
	}
	var b bytes.Buffer
	for i := 30; i >= 3; i-- {
		n := float64(30 - i)
		b.Write(encodeSeries("cp-func", now.Add(-time.Duration(i)*10*time.Second), []Series{
			{Name: MetricIdentityReady, Labels: l("state", "ready"), Value: 1},
			{Name: MetricIdentityReady, Labels: l("state", "database-down"), Value: 0},
			{Name: MetricIdentityUserEvents, Labels: l("event", "login", "error", ""), Value: 10 + 3*n},
			{Name: MetricIdentityUserEvents, Labels: l("event", "login", "error", "invalid_user_credentials"), Value: 2 + n},
			{Name: MetricIdentityUserEvents, Labels: l("event", "user_disabled_by_temporary_lockout", "error", ""), Value: 1 + n/10},
			{Name: MetricIdentityPasswordChecks, Labels: l("outcome", "valid"), Value: 10 + 3*n},
			{Name: MetricSigninDoorRequests, Labels: l("door", "home"), Value: 50 + 5*n},
			{Name: MetricSigninDoorRequests, Labels: l("door", "app"), Value: 20 + 2*n},
			{Name: MetricSigninThrottledSources, Labels: l("door", "home"), Value: 1},
			{Name: MetricIdentityHeapBytes, Labels: l("kind", "used"), Value: 2e8},
			{Name: MetricIdentityHeapBytes, Labels: l("kind", "max"), Value: 5e8},
			{Name: MetricIdentityMemoryBytes, Labels: l("process", "service", "kind", "current"), Value: 6e8},
			{Name: MetricIdentityMemoryBytes, Labels: l("process", "service", "kind", "max"), Value: 832 << 20},
			{Name: MetricIdentityMemoryBytes, Labels: l("process", "database", "kind", "current"), Value: 5e7},
			{Name: MetricIdentityMemoryBytes, Labels: l("process", "database", "kind", "max"), Value: 96 << 20},
			{Name: MetricIdentityDBConnections, Labels: l("state", "active"), Value: 2},
			{Name: MetricIdentityDBConnections, Labels: l("state", "idle"), Value: 6},
			{Name: MetricIdentityDataBytes, Value: 1 << 24},
			{Name: MetricIdentityHistoryEvents, Labels: l("class", "route"), Value: 5 + 2*n},
			{Name: MetricIdentityHistoryEvents, Labels: l("class", "job"), Value: 3 + n},
		}))
	}
	vmtest.Seed(t, sup.VMBaseURL(), b.Bytes())
}

// TC-1052-23: the "Accounts and sign-in" dashboard, provisioned from
// defaultGrafanaProvisioning and loaded through the real Grafana by uid, runs
// every panel's own query through Grafana's datasource against the real
// VictoriaMetrics and gets data.
func TestAccountsDashboard_TC_1052_23_RealGrafana(t *testing.T) {
	requireDocker(t)
	stateDir := funcStateDir(t)
	composeDown()
	t.Cleanup(composeDown)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	sup := grafanaFuncSupervisor(t, stateDir, true)
	if sup.grafanaProvisioning != nil {
		t.Fatal("the supervisor does not use defaultGrafanaProvisioning")
	}
	if err := sup.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForGrafanaProvisioned(t, sup, vmDatasourceUID, vmDatasourceUID, 3*time.Minute)
	waitForDashboardInSearch(t, sup, accountsDashboardUID, 3*time.Minute)
	seedAccountsMetrics(t, sup)

	const user = "alice"
	titles := map[string]bool{}
	for _, q := range dashboardPanelQueriesOf(t, sup, user, accountsDashboardUID) {
		titles[q.title] = true
		if q.dsUID != vmDatasourceUID {
			t.Errorf("panel %q points at datasource %q, want %q", q.title, q.dsUID, vmDatasourceUID)
		}
		code, body := runPanelQuery(t, sup, user, q)
		if code != http.StatusOK {
			t.Errorf("panel %q query %q: ds/query = %d %.400s", q.title, q.expr, code, body)
			continue
		}
		var resp struct {
			Results map[string]struct {
				Error  string `json:"error"`
				Frames []struct {
					Data struct {
						Values [][]any `json:"values"`
					} `json:"data"`
				} `json:"frames"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(body), &resp); err != nil {
			t.Errorf("panel %q: ds/query json: %v", q.title, err)
			continue
		}
		r := resp.Results["A"]
		points := 0
		for _, f := range r.Frames {
			if len(f.Data.Values) >= 2 {
				points += len(f.Data.Values[1])
			}
		}
		if r.Error != "" || points == 0 {
			t.Errorf("panel %q query %q: no data (error %q): %.400s", q.title, q.expr, r.Error, body)
			continue
		}
		t.Logf("panel %q query %q: %d points", q.title, q.expr, points)
	}
	for _, want := range []string{"Sign-in service state", "Sign-ins and failures", "Sign-in requests by door", "Lockouts",
		"Heap used against its limit", "Memory used against its limit", "Database connections", "Sign-in data size"} {
		if !titles[want] {
			t.Errorf("Grafana's model has no %q panel", want)
		}
	}
}
