package obs

import "path/filepath"

// accountsDashboardUID is the "Accounts and sign-in" dashboard's fixed uid.
const accountsDashboardUID = "rasputin-accounts-signin"

// grafanaAccountsDashPath is where the dashboard is provisioned.
var grafanaAccountsDashPath = filepath.Join(grafanaConfigSubdir, "dashboards", "accounts-signin.json")

// accountsDashboardJSON is the "Accounts and sign-in" dashboard: the identity
// health series IdentityHealthSink writes for the control plane and the
// sign-in doors' series SigninDoorSink writes (geekdojo/geekdojo-brain#1052).
// Its copy says "sign-in service" and never names the engine (principles.md
// vendor-neutral copy). Every panel declares a unit. The service runs only on
// the control plane, so there is no node variable; max() and sum() keep each
// panel to one series per label even if the control plane's node id ever
// changes.
const accountsDashboardJSON = `{
  "title": "Accounts and sign-in",
  "uid": "` + accountsDashboardUID + `",
  "schemaVersion": 39,
  "version": 1,
  "refresh": "30s",
  "tags": ["rasputin"],
  "panels": [
    {
      "type": "state-timeline",
      "title": "Sign-in service state",
      "description": "The state of the sign-in service as the control plane reads it.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "max by (state) (rasputin_` + MetricIdentityReady + `) > 0", "legendFormat": "{{state}}"}],
      "fieldConfig": {"defaults": {"unit": "none", "noValue": "No data from the sign-in service"}, "overrides": []},
      "gridPos": {"x": 0, "y": 0, "w": 24, "h": 4}
    },
    {
      "type": "timeseries",
      "title": "Sign-ins and failures",
      "description": "Sign-ins that succeeded, and those that failed by reason, at every door.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [
        {"refId": "A", "expr": "sum(increase(rasputin_` + MetricIdentityUserEvents + `{event=\"login\",error=\"\"}[$__rate_interval]))", "legendFormat": "Signed in"},
        {"refId": "B", "expr": "sum by (error) (increase(rasputin_` + MetricIdentityUserEvents + `{event=\"login\",error!=\"\"}[$__rate_interval]))", "legendFormat": "Failed: {{error}}"}
      ],
      "fieldConfig": {"defaults": {"unit": "short", "noValue": "No data from the sign-in service"}, "overrides": []},
      "gridPos": {"x": 0, "y": 4, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Sign-in requests by door",
      "description": "Requests each sign-in door served.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "sum by (door) (rate(rasputin_` + MetricSigninDoorRequests + `[$__rate_interval]))", "legendFormat": "{{door}}"}],
      "fieldConfig": {"defaults": {"unit": "reqps", "noValue": "No data from the sign-in doors"}, "overrides": []},
      "gridPos": {"x": 12, "y": 4, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Lockouts",
      "description": "Accounts locked after repeated failed sign-ins, and the sources each door is holding back now.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [
        {"refId": "A", "expr": "sum by (event) (increase(rasputin_` + MetricIdentityUserEvents + `{event=~\"user_disabled_by_(temporary|permanent)_lockout\"}[$__rate_interval]))", "legendFormat": "{{event}}"},
        {"refId": "B", "expr": "max by (door) (rasputin_` + MetricSigninThrottledSources + `)", "legendFormat": "Sources held back by door: {{door}}"}
      ],
      "fieldConfig": {"defaults": {"unit": "short", "noValue": "No data from the sign-in service"}, "overrides": []},
      "gridPos": {"x": 0, "y": 12, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Heap used against its limit",
      "description": "The sign-in service's heap: used, committed, and the most it may grow to.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "max by (kind) (rasputin_` + MetricIdentityHeapBytes + `)", "legendFormat": "{{kind}}"}],
      "fieldConfig": {"defaults": {"unit": "bytes", "noValue": "No data from the sign-in service"}, "overrides": []},
      "gridPos": {"x": 12, "y": 12, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Memory used against its limit",
      "description": "The memory the sign-in service and its database use, against each one's limit.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "max by (process, kind) (rasputin_` + MetricIdentityMemoryBytes + `)", "legendFormat": "{{process}} {{kind}}"}],
      "fieldConfig": {"defaults": {"unit": "bytes", "noValue": "No data from the sign-in service"}, "overrides": []},
      "gridPos": {"x": 0, "y": 20, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Database connections",
      "description": "The sign-in service's connections to its database: in use, idle, and requests waiting for one.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "max by (state) (rasputin_` + MetricIdentityDBConnections + `)", "legendFormat": "{{state}}"}],
      "fieldConfig": {"defaults": {"unit": "short", "noValue": "No data from the sign-in service"}, "overrides": []},
      "gridPos": {"x": 12, "y": 20, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Sign-in data size",
      "description": "The size of the sign-in data on the control plane's disk.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "max(rasputin_` + MetricIdentityDataBytes + `)", "legendFormat": "Sign-in data"}],
      "fieldConfig": {"defaults": {"unit": "bytes", "noValue": "No data from the sign-in service"}, "overrides": []},
      "gridPos": {"x": 0, "y": 28, "w": 24, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "History events by class",
      "description": "The records added to the control plane's history of who did what, by kind of record.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "sum by (class) (increase(rasputin_` + MetricIdentityHistoryEvents + `[$__rate_interval]))", "legendFormat": "{{class}}"}],
      "fieldConfig": {"defaults": {"unit": "short", "noValue": "No history recorded in this range"}, "overrides": []},
      "gridPos": {"x": 0, "y": 36, "w": 24, "h": 8}
    }
  ]
}
`
