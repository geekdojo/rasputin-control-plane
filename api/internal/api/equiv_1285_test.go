package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The frozen route literals for geekdojo/geekdojo-brain#1285 (TC-1285-07,
// -12, -15; grant condition A1): captured from the console mux and the
// account mux at 496f2170 (PR 711's routes included) before any code
// changed. The frozen side is strings: it reads no authz table, For or Set.

// frozenConsoleLabels is every gated console pattern's rule label at
// 496f2170.
var frozenConsoleLabels = map[string]string{
	"/observability/": "view",
	"DELETE /api/accounts/{id}/devices/{deviceId}":       "control:iam",
	"DELETE /api/apps/{id}":                              "job:app.delete",
	"DELETE /api/bundles/{sha}":                          "control:updates",
	"DELETE /api/bus/tokens/{id}":                        "control:nodes",
	"DELETE /api/firewall/intents/{id}":                  "control:firewall",
	"DELETE /api/me/credentials/{id}":                    "self",
	"DELETE /api/me/devices/{id}":                        "self",
	"DELETE /api/me/network/certificates/{id}":           "self",
	"DELETE /api/mesh/devices/{hsId}":                    "control:mesh",
	"DELETE /api/mesh/keys/{id}":                         "control:mesh",
	"DELETE /api/mesh/routes/{id}":                       "control:mesh",
	"DELETE /api/nodes/{id}":                             "control:nodes",
	"GET /api/accounts":                                  "control:iam",
	"GET /api/accounts/claims":                           "control:iam",
	"GET /api/accounts/groups":                           "control:iam",
	"GET /api/accounts/policy":                           "control:iam",
	"GET /api/accounts/status":                           "control:iam",
	"GET /api/accounts/waiting":                          "control:iam",
	"GET /api/accounts/{id}/devices":                     "control:iam",
	"GET /api/accounts/{id}/network":                     "control:iam",
	"GET /api/alerts":                                    "view",
	"GET /api/apps":                                      "view",
	"GET /api/apps/{id}":                                 "view",
	"GET /api/apps/{id}/restore-sources":                 "view",
	"GET /api/apps/{id}/secrets":                         "view",
	"GET /api/apps/{id}/sso":                             "view",
	"GET /api/apps/{id}/volumes":                         "view",
	"GET /api/audit-records":                             "control:iam",
	"GET /api/backup/candidates":                         "view",
	"GET /api/backup/restores":                           "view",
	"GET /api/backup/runs":                               "view",
	"GET /api/backup/schedule":                           "view",
	"GET /api/backup/targets":                            "view",
	"GET /api/bmc":                                       "view",
	"GET /api/bmc/backends":                              "view",
	"GET /api/bmc/config":                                "view",
	"GET /api/bmc/{nodeId}/status":                       "view",
	"GET /api/bundles":                                   "view",
	"GET /api/bus/tls":                                   "view",
	"GET /api/bus/tokens":                                "view",
	"GET /api/catalog":                                   "view",
	"GET /api/catalog/_status":                           "view",
	"GET /api/catalog/{id}":                              "view",
	"GET /api/console/root-password":                     "view",
	"GET /api/enroll/operator-key":                       "view",
	"GET /api/firewall/intents":                          "view",
	"GET /api/firewall/state":                            "view",
	"GET /api/jobs":                                      "view",
	"GET /api/jobs/{id}":                                 "view",
	"GET /api/jobs/{id}/events":                          "view",
	"GET /api/jobs/{id}/steps":                           "view",
	"GET /api/me":                                        "self",
	"GET /api/me/apps":                                   "self",
	"GET /api/me/audit-records":                          "self",
	"GET /api/me/credentials":                            "self",
	"GET /api/me/devices":                                "self",
	"GET /api/me/network":                                "self",
	"GET /api/mesh/client":                               "self",
	"GET /api/mesh/devices":                              "view",
	"GET /api/mesh/enroll-defaults/{nodeId}":             "view",
	"GET /api/mesh/keys":                                 "control:mesh",
	"GET /api/mesh/routes":                               "view",
	"GET /api/mesh/state":                                "view",
	"GET /api/metrics/{id}":                              "view",
	"GET /api/nodes":                                     "view",
	"GET /api/nodes/{id}":                                "view",
	"GET /api/nodes/{id}/removal-impact":                 "view",
	"GET /api/obs/containers":                            "view",
	"GET /api/obs/logs":                                  "view",
	"GET /api/obs/series":                                "view",
	"GET /api/obs/status":                                "view",
	"GET /api/radius":                                    "control:iam",
	"GET /api/repair/state":                              "repair:control:repair",
	"GET /api/settings/dns-forwarding":                   "view",
	"GET /api/updates":                                   "view",
	"GET /api/volumes/orphans":                           "view",
	"GET /ws/accounts":                                   "control:iam",
	"GET /ws/alerts":                                     "view",
	"GET /ws/apps":                                       "view",
	"GET /ws/bmc":                                        "view",
	"GET /ws/bmc/{nodeId}/sol":                           "control:bmc",
	"GET /ws/firewall":                                   "view",
	"GET /ws/inventory":                                  "view",
	"GET /ws/jobs":                                       "view",
	"GET /ws/me":                                         "self",
	"GET /ws/mesh":                                       "view",
	"GET /ws/updates":                                    "view",
	"GET /ws/updates/system":                             "view",
	"PATCH /api/apps/{id}":                               "control:apps",
	"PATCH /api/firewall/intents/{id}":                   "control:firewall",
	"PATCH /api/me":                                      "self",
	"PATCH /api/me/credentials/{id}":                     "self",
	"PATCH /api/mesh/keys/{id}":                          "control:mesh",
	"PATCH /api/mesh/routes/{id}":                        "control:mesh",
	"POST /api/accounts/jobs":                            "anyjob",
	"POST /api/accounts/{id}/reset-password":             "control:iam",
	"POST /api/alerts/{id}/ack":                          "control:system",
	"POST /api/alerts/{id}/dismiss":                      "control:system",
	"POST /api/apps":                                     "control:apps.host",
	"POST /api/apps/{id}/deploy":                         "job:app.deploy",
	"POST /api/apps/{id}/restore":                        "job:backup.restore_app",
	"POST /api/apps/{id}/sso":                            "job:app.sso",
	"POST /api/apps/{id}/stop":                           "job:app.stop",
	"POST /api/backup/runs":                              "job:backup.run",
	"POST /api/backup/targets":                           "job:backup.target.claim",
	"POST /api/bmc/config":                               "control:bmc",
	"POST /api/bmc/csr":                                  "control:bmc",
	"POST /api/bmc/probe":                                "control:bmc",
	"POST /api/bmc/{nodeId}/power/{verb}":                "job:bmc.power",
	"POST /api/bundles":                                  "control:updates",
	"POST /api/bus/tokens":                               "control:nodes",
	"POST /api/catalog/_refresh":                         "control:apps",
	"POST /api/catalog/{id}/install":                     "control:apps",
	"POST /api/console/root-password/push":               "job:console.root_push",
	"POST /api/firewall/apply":                           "job:firewall.apply",
	"POST /api/firewall/intents":                         "control:firewall",
	"POST /api/firewall/reconcile":                       "job:firewall.reconcile",
	"POST /api/identity/signing-key/rotate":              "job:identity.rotate_signing_key",
	"POST /api/jobs":                                     "anyjob",
	"POST /api/me/network/certificates":                  "self",
	"POST /api/me/network/certificates/{jobId}/download": "self",
	"POST /api/me/network/password":                      "self",
	"POST /api/me/sessions/end-others":                   "self",
	"POST /api/me/sign-in-methods":                       "self",
	"POST /api/mesh/apply":                               "job:mesh.apply",
	"POST /api/mesh/enroll/{nodeId}":                     "job:mesh.enroll_node",
	"POST /api/mesh/keys":                                "control:mesh",
	"POST /api/mesh/reconcile":                           "job:mesh.reconcile",
	"POST /api/mesh/routes":                              "control:mesh",
	"POST /api/obs/disable":                              "job:obs.disable",
	"POST /api/obs/enable":                               "job:obs.enable",
	"POST /api/radius/devices":                           "job:radius.device_add",
	"POST /api/radius/devices/{id}":                      "job:radius.device_edit",
	"POST /api/radius/devices/{jobId}/certificate":       "control:iam",
	"POST /api/repair/end":                               "repair:control:repair",
	"POST /api/repair/reset":                             "repair:job:accounts.repair_reset",
	"POST /api/repair/restart":                           "repair:job:identity.restart",
	"POST /api/settings/dns-forwarding":                  "control:system",
	"POST /api/setup/complete":                           "control:system",
	"POST /api/setup/install-name":                       "control:system",
	"POST /api/setup/install-report":                     "control:system",
	"POST /api/setup/mesh":                               "job:mesh.enroll_node",
	"POST /api/setup/mode":                               "control:firewall",
	"POST /api/updates":                                  "job:node.update",
	"POST /api/updates/check":                            "control:updates",
	"POST /api/updates/pull":                             "control:updates",
	"POST /api/updates/system":                           "job:system.update",
	"POST /api/updates/system/plan":                      "control:updates",
	"POST /api/volumes/orphans/reclaim":                  "control:apps",
	"PUT /api/apps/{id}/compose":                         "job:app.upgrade,app.edit,app.revert",
	"PUT /api/apps/{id}/secrets/{name}":                  "control:secrets",
	"PUT /api/backup/schedule":                           "control:system",
	"PUT /api/console/root-password":                     "control:nodes",
	"PUT /api/enroll/operator-key":                       "control:nodes",
	"PUT /api/me/require-mfa":                            "self",

	// Not at 496f2170: geekdojo/geekdojo-brain#1286's two roles reads,
	// Administrator's alone, as the Accounts reads are.
	"GET /api/roles":            "control:iam",
	"GET /api/roles/operations": "control:iam",

	// Not at 496f2170: geekdojo/geekdojo-brain#1032's six outside-apps
	// routes, each deciding as its 496f2170 neighbour of the same label.
	"GET /api/identity/clients":                 "control:iam",
	"GET /api/identity/signing-key/certificate": "control:iam",
	"POST /api/identity/clients":                "job:identity.clients.add",
	"PATCH /api/identity/clients/{id}":          "job:identity.clients.edit",
	"DELETE /api/identity/clients/{id}":         "job:identity.clients.remove",
	"POST /api/identity/signing-key/reimported": "job:identity.acknowledge_reimport",

	// Not at 496f2170: geekdojo/geekdojo-brain#1223's runner pool GitHub App
	// binding, deciding as its 496f2170 neighbour PUT .../secrets/{name}.
	"PUT /api/apps/{id}/runner-pool/github-app":    "control:secrets",
	"DELETE /api/apps/{id}/runner-pool/github-app": "control:secrets",

	// Not at 496f2170: geekdojo/geekdojo-brain#1228's runner pool owner read,
	// deciding as its 496f2170 neighbour GET /api/apps/{id}/sso.
	"GET /api/apps/{id}/runner-pool": "view",

	// Not at 496f2170: geekdojo/geekdojo-brain#1233's setup routes. The
	// discover POST and the binding's status decide as their neighbour PUT
	// .../secrets/{name}; the candidates read as GET /api/nodes.
	"POST /api/apps/{id}/runner-pool/github-app/discover": "control:secrets",
	"GET /api/apps/{id}/runner-pool/github-app":           "control:secrets",
	"GET /api/apps/{id}/runner-pool/candidates":           "view",
	// The deploy drawer's two, before the app exists, decide as the app
	// routes above do.
	"POST /api/catalog/{id}/runner-pool/github-app/discover": "control:secrets",
	"GET /api/runner-pool/candidates":                        "view",

	// Not at 496f2170: geekdojo/geekdojo-brain#1229's fleet run waiting
	// view, deciding as its 496f2170 neighbour GET /api/updates.
	"GET /api/updates/system/{id}/waiting": "view",
	// Update now decides as its 496f2170 neighbour POST
	// /api/updates/system/plan.
	"POST /api/updates/system/{id}/nodes/{nodeId}/update-now": "control:updates",
}

// frozenAccountLabels is every rule the account mux recorded at 496f2170.
var frozenAccountLabels = map[string]string{
	"DELETE /api/me/credentials/{id}":          "self",
	"DELETE /api/me/devices/{id}":              "self",
	"DELETE /api/me/network/certificates/{id}": "self",
	"GET /api/me":                       "self",
	"GET /api/me/apps":                  "self",
	"GET /api/me/credentials":           "self",
	"GET /api/me/devices":               "self",
	"GET /api/me/network":               "self",
	"GET /api/mesh/client":              "self",
	"GET /ws/me":                        "self",
	"PATCH /api/me":                     "self",
	"PATCH /api/me/credentials/{id}":    "self",
	"POST /api/me/network/certificates": "self",
	"POST /api/me/network/certificates/{jobId}/download": "self",
	"POST /api/me/network/password":                      "self",
	"POST /api/me/sessions/end-others":                   "self",
	"POST /api/me/sign-in-methods":                       "self",
	"PUT /api/me/require-mfa":                            "self",
}

// frozenAudit is the audit gate at 496f2170, per route and method it serves
// (every method for the method-less /observability/): whether it records,
// its budget when it does, and whether the record's Subject is the caller.
type frozenAuditRow struct {
	pattern, method string
	records         bool
	budget          string
	subject         bool
}

var frozenConsoleAudit = []frozenAuditRow{
	{"/observability/", "GET", false, "", false},
	{"/observability/", "HEAD", false, "", false},
	{"/observability/", "POST", false, "", false},
	{"/observability/", "PUT", false, "", false},
	{"/observability/", "PATCH", false, "", false},
	{"/observability/", "DELETE", false, "", false},
	{"DELETE /api/accounts/{id}/devices/{deviceId}", "DELETE", false, "", false},
	{"DELETE /api/apps/{id}", "DELETE", false, "", false},
	{"DELETE /api/bundles/{sha}", "DELETE", true, "actions", false},
	{"DELETE /api/bus/tokens/{id}", "DELETE", true, "actions", false},
	{"DELETE /api/firewall/intents/{id}", "DELETE", false, "", false},
	{"DELETE /api/me/credentials/{id}", "DELETE", false, "", true},
	{"DELETE /api/me/devices/{id}", "DELETE", false, "", true},
	{"DELETE /api/me/network/certificates/{id}", "DELETE", false, "", true},
	{"DELETE /api/mesh/devices/{hsId}", "DELETE", true, "actions", false},
	{"DELETE /api/mesh/keys/{id}", "DELETE", true, "actions", false},
	{"DELETE /api/mesh/routes/{id}", "DELETE", true, "actions", false},
	{"DELETE /api/nodes/{id}", "DELETE", true, "actions", false},
	{"GET /api/accounts", "GET", false, "", false},
	{"GET /api/accounts/claims", "GET", false, "", false},
	{"GET /api/accounts/groups", "GET", false, "", false},
	{"GET /api/accounts/policy", "GET", false, "", false},
	// Not at 496f2170: geekdojo/geekdojo-brain#1286's two roles reads.
	{"GET /api/roles", "GET", false, "", false},
	{"GET /api/roles/operations", "GET", false, "", false},
	{"GET /api/accounts/status", "GET", false, "", false},
	{"GET /api/accounts/waiting", "GET", false, "", false},
	{"GET /api/accounts/{id}/devices", "GET", false, "", false},
	{"GET /api/accounts/{id}/network", "GET", false, "", false},
	{"GET /api/alerts", "GET", false, "", false},
	{"GET /api/apps", "GET", false, "", false},
	{"GET /api/apps/{id}", "GET", false, "", false},
	{"GET /api/apps/{id}/restore-sources", "GET", false, "", false},
	{"GET /api/apps/{id}/secrets", "GET", false, "", false},
	{"GET /api/apps/{id}/sso", "GET", false, "", false},
	{"GET /api/apps/{id}/volumes", "GET", false, "", false},
	{"GET /api/audit-records", "GET", false, "", false},
	{"GET /api/backup/candidates", "GET", false, "", false},
	{"GET /api/backup/restores", "GET", false, "", false},
	{"GET /api/backup/runs", "GET", false, "", false},
	{"GET /api/backup/schedule", "GET", false, "", false},
	{"GET /api/backup/targets", "GET", false, "", false},
	{"GET /api/bmc", "GET", false, "", false},
	{"GET /api/bmc/backends", "GET", false, "", false},
	{"GET /api/bmc/config", "GET", false, "", false},
	{"GET /api/bmc/{nodeId}/status", "GET", false, "", false},
	{"GET /api/bundles", "GET", false, "", false},
	{"GET /api/bus/tls", "GET", false, "", false},
	{"GET /api/bus/tokens", "GET", false, "", false},
	{"GET /api/catalog", "GET", false, "", false},
	{"GET /api/catalog/_status", "GET", false, "", false},
	{"GET /api/catalog/{id}", "GET", false, "", false},
	{"GET /api/console/root-password", "GET", false, "", false},
	{"GET /api/enroll/operator-key", "GET", false, "", false},
	{"GET /api/firewall/intents", "GET", false, "", false},
	{"GET /api/firewall/state", "GET", false, "", false},
	{"GET /api/jobs", "GET", false, "", false},
	{"GET /api/jobs/{id}", "GET", false, "", false},
	{"GET /api/jobs/{id}/events", "GET", false, "", false},
	{"GET /api/jobs/{id}/steps", "GET", false, "", false},
	{"GET /api/me", "GET", false, "", true},
	{"GET /api/me/apps", "GET", false, "", true},
	{"GET /api/me/audit-records", "GET", false, "", true},
	{"GET /api/me/credentials", "GET", false, "", true},
	{"GET /api/me/devices", "GET", false, "", true},
	{"GET /api/me/network", "GET", false, "", true},
	{"GET /api/mesh/client", "GET", false, "", true},
	{"GET /api/mesh/devices", "GET", false, "", false},
	{"GET /api/mesh/enroll-defaults/{nodeId}", "GET", false, "", false},
	{"GET /api/mesh/keys", "GET", true, "actions", false},
	{"GET /api/mesh/routes", "GET", false, "", false},
	{"GET /api/mesh/state", "GET", false, "", false},
	{"GET /api/metrics/{id}", "GET", false, "", false},
	{"GET /api/nodes", "GET", false, "", false},
	{"GET /api/nodes/{id}", "GET", false, "", false},
	{"GET /api/nodes/{id}/removal-impact", "GET", false, "", false},
	{"GET /api/obs/containers", "GET", false, "", false},
	{"GET /api/obs/logs", "GET", false, "", false},
	{"GET /api/obs/series", "GET", false, "", false},
	{"GET /api/obs/status", "GET", false, "", false},
	{"GET /api/radius", "GET", false, "", false},
	{"GET /api/repair/state", "GET", false, "", false},
	{"GET /api/settings/dns-forwarding", "GET", false, "", false},
	{"GET /api/updates", "GET", false, "", false},
	{"GET /api/volumes/orphans", "GET", false, "", false},
	{"GET /ws/accounts", "GET", false, "", false},
	{"GET /ws/alerts", "GET", false, "", false},
	{"GET /ws/apps", "GET", false, "", false},
	{"GET /ws/bmc", "GET", false, "", false},
	{"GET /ws/bmc/{nodeId}/sol", "GET", true, "actions", false},
	{"GET /ws/firewall", "GET", false, "", false},
	{"GET /ws/inventory", "GET", false, "", false},
	{"GET /ws/jobs", "GET", false, "", false},
	{"GET /ws/me", "GET", false, "", true},
	{"GET /ws/mesh", "GET", false, "", false},
	{"GET /ws/updates", "GET", false, "", false},
	{"GET /ws/updates/system", "GET", false, "", false},
	{"PATCH /api/apps/{id}", "PATCH", true, "actions", false},
	{"PATCH /api/firewall/intents/{id}", "PATCH", false, "", false},
	{"PATCH /api/me", "PATCH", false, "", true},
	{"PATCH /api/me/credentials/{id}", "PATCH", false, "", true},
	{"PATCH /api/mesh/keys/{id}", "PATCH", true, "actions", false},
	{"PATCH /api/mesh/routes/{id}", "PATCH", true, "actions", false},
	{"POST /api/accounts/jobs", "POST", false, "", false},
	{"POST /api/accounts/{id}/reset-password", "POST", false, "", false},
	{"POST /api/alerts/{id}/ack", "POST", true, "actions", false},
	{"POST /api/alerts/{id}/dismiss", "POST", true, "actions", false},
	{"POST /api/apps", "POST", true, "actions", false},
	{"POST /api/apps/{id}/deploy", "POST", false, "", false},
	{"POST /api/apps/{id}/restore", "POST", false, "", false},
	{"POST /api/apps/{id}/sso", "POST", false, "", false},
	{"POST /api/apps/{id}/stop", "POST", false, "", false},
	{"POST /api/backup/runs", "POST", false, "", false},
	{"POST /api/backup/targets", "POST", false, "", false},
	{"POST /api/bmc/config", "POST", true, "actions", false},
	{"POST /api/bmc/csr", "POST", true, "actions", false},
	{"POST /api/bmc/probe", "POST", true, "actions", false},
	{"POST /api/bmc/{nodeId}/power/{verb}", "POST", false, "", false},
	{"POST /api/bundles", "POST", true, "actions", false},
	{"POST /api/bus/tokens", "POST", true, "actions", false},
	{"POST /api/catalog/_refresh", "POST", true, "actions", false},
	{"POST /api/catalog/{id}/install", "POST", true, "actions", false},
	{"POST /api/console/root-password/push", "POST", false, "", false},
	{"POST /api/firewall/apply", "POST", false, "", false},
	{"POST /api/firewall/intents", "POST", false, "", false},
	{"POST /api/firewall/reconcile", "POST", false, "", false},
	{"POST /api/identity/signing-key/rotate", "POST", false, "", false},
	{"POST /api/jobs", "POST", false, "", false},
	{"POST /api/me/network/certificates", "POST", false, "", true},
	{"POST /api/me/network/certificates/{jobId}/download", "POST", true, "personal", true},
	{"POST /api/me/network/password", "POST", false, "", true},
	{"POST /api/me/sessions/end-others", "POST", false, "", true},
	{"POST /api/me/sign-in-methods", "POST", true, "personal", true},
	{"POST /api/mesh/apply", "POST", false, "", false},
	{"POST /api/mesh/enroll/{nodeId}", "POST", false, "", false},
	{"POST /api/mesh/keys", "POST", true, "actions", false},
	{"POST /api/mesh/reconcile", "POST", false, "", false},
	{"POST /api/mesh/routes", "POST", true, "actions", false},
	{"POST /api/obs/disable", "POST", false, "", false},
	{"POST /api/obs/enable", "POST", false, "", false},
	{"POST /api/radius/devices", "POST", false, "", false},
	{"POST /api/radius/devices/{id}", "POST", false, "", false},
	{"POST /api/radius/devices/{jobId}/certificate", "POST", true, "actions", false},
	{"POST /api/repair/end", "POST", false, "", false},
	{"POST /api/repair/reset", "POST", false, "", false},
	{"POST /api/repair/restart", "POST", false, "", false},
	{"POST /api/settings/dns-forwarding", "POST", true, "actions", false},
	{"POST /api/setup/complete", "POST", true, "actions", false},
	{"POST /api/setup/install-name", "POST", true, "actions", false},
	{"POST /api/setup/install-report", "POST", true, "actions", false},
	{"POST /api/setup/mesh", "POST", false, "", false},
	{"POST /api/setup/mode", "POST", true, "actions", false},
	{"POST /api/updates", "POST", false, "", false},
	{"POST /api/updates/check", "POST", true, "actions", false},
	{"POST /api/updates/pull", "POST", true, "actions", false},
	{"POST /api/updates/system", "POST", false, "", false},
	{"POST /api/updates/system/plan", "POST", true, "actions", false},
	{"POST /api/volumes/orphans/reclaim", "POST", true, "actions", false},
	{"PUT /api/apps/{id}/compose", "PUT", false, "", false},
	{"PUT /api/apps/{id}/secrets/{name}", "PUT", true, "actions", false},
	{"PUT /api/backup/schedule", "PUT", true, "actions", false},
	{"PUT /api/console/root-password", "PUT", true, "actions", false},
	{"PUT /api/enroll/operator-key", "PUT", true, "actions", false},
	{"PUT /api/me/require-mfa", "PUT", false, "", true},

	// Not at 496f2170: geekdojo/geekdojo-brain#1032's six outside-apps routes.
	{"GET /api/identity/clients", "GET", false, "", false},
	{"GET /api/identity/signing-key/certificate", "GET", false, "", false},
	{"POST /api/identity/clients", "POST", false, "", false},
	{"PATCH /api/identity/clients/{id}", "PATCH", false, "", false},
	{"DELETE /api/identity/clients/{id}", "DELETE", false, "", false},
	{"POST /api/identity/signing-key/reimported", "POST", false, "", false},

	// Not at 496f2170: geekdojo/geekdojo-brain#1223's two GitHub App routes,
	// recorded as PUT .../secrets/{name} is.
	{"PUT /api/apps/{id}/runner-pool/github-app", "PUT", true, "actions", false},
	{"DELETE /api/apps/{id}/runner-pool/github-app", "DELETE", true, "actions", false},

	// Not at 496f2170: geekdojo/geekdojo-brain#1228's runner pool owner read,
	// recorded as GET /api/apps/{id}/sso is.
	{"GET /api/apps/{id}/runner-pool", "GET", false, "", false},

	// Not at 496f2170: geekdojo/geekdojo-brain#1233's setup routes. The
	// discover POST is recorded as PUT .../secrets/{name} is; the reads as
	// GET .../secrets and GET /api/nodes are.
	{"POST /api/apps/{id}/runner-pool/github-app/discover", "POST", true, "actions", false},
	{"GET /api/apps/{id}/runner-pool/github-app", "GET", false, "", false},
	{"GET /api/apps/{id}/runner-pool/candidates", "GET", false, "", false},
	// The deploy drawer's two, recorded as the app routes above are.
	{"POST /api/catalog/{id}/runner-pool/github-app/discover", "POST", true, "actions", false},
	{"GET /api/runner-pool/candidates", "GET", false, "", false},

	// Not at 496f2170: geekdojo/geekdojo-brain#1229's fleet run waiting
	// view, recorded as GET /api/updates is.
	{"GET /api/updates/system/{id}/waiting", "GET", false, "", false},
	// Update now is recorded as POST /api/updates/system/plan is.
	{"POST /api/updates/system/{id}/nodes/{nodeId}/update-now", "POST", true, "actions", false},
}

var frozenAccountAudit = []frozenAuditRow{
	{"DELETE /api/me/credentials/{id}", "DELETE", true, "personal", true},
	{"DELETE /api/me/devices/{id}", "DELETE", true, "personal", true},
	{"DELETE /api/me/network/certificates/{id}", "DELETE", true, "personal", true},
	{"GET /api/me", "GET", false, "", true},
	{"GET /api/me/apps", "GET", false, "", true},
	{"GET /api/me/credentials", "GET", false, "", true},
	{"GET /api/me/devices", "GET", false, "", true},
	{"GET /api/me/network", "GET", false, "", true},
	{"GET /api/mesh/client", "GET", false, "", true},
	{"GET /ws/me", "GET", false, "", true},
	{"PATCH /api/me", "PATCH", true, "personal", true},
	{"PATCH /api/me/credentials/{id}", "PATCH", true, "personal", true},
	{"POST /api/me/network/certificates", "POST", true, "personal", true},
	{"POST /api/me/network/certificates/{jobId}/download", "POST", true, "personal", true},
	{"POST /api/me/network/password", "POST", true, "personal", true},
	{"POST /api/me/sessions/end-others", "POST", true, "personal", true},
	{"POST /api/me/sign-in-methods", "POST", true, "personal", true},
	{"PUT /api/me/require-mfa", "PUT", true, "personal", true},
}

// frozenRouteBundles is what each role held at 496f2170, by capability name.
var frozenRouteBundles = map[string][]string{
	"admin":    {"view", "apps", "apps.host", "updates", "secrets", "nodes", "firewall", "mesh", "bmc", "iam", "system", "self"},
	"operator": {"view", "apps", "updates", "secrets", "self"},
	"viewer":   {"view", "self"},
	"none":     {"self"},
}

var frozenRoles = map[string][]string{"admin": {"admin"}, "operator": {"operator"}, "viewer": {"viewer"}, "none": nil}

func frozenHolds(role, c string) bool {
	for _, b := range frozenRouteBundles[role] {
		if b == c {
			return true
		}
	}
	return false
}

// frozenRouteAnswer is 496f2170's answer to a console session of role on a
// route labelled label: view, self and anyjob need view or self; control:c
// needs c; a job route needs every kind's floor, each the kind's floor
// TC-1285-09 holds equal to the frozen one; a repair route refuses every
// console session (RequireRepair answers 401 before any check;
// TC-1002-04).
func frozenRouteAnswer(t *testing.T, label, role string) bool {
	t.Helper()
	caps := authz.For(authz.Subject{Sub: "s-" + role, Roles: frozenRoles[role]})
	switch {
	case strings.HasPrefix(label, "repair:"):
		return false
	case label == "view":
		return frozenHolds(role, "view")
	case label == "self", label == "anyjob":
		return frozenHolds(role, "self")
	case strings.HasPrefix(label, "control:"):
		return frozenHolds(role, strings.TrimPrefix(label, "control:"))
	case strings.HasPrefix(label, "job:"):
		for _, k := range strings.Split(strings.TrimPrefix(label, "job:"), ",") {
			if caps.PermitsKindRoute(k) != nil {
				return false
			}
		}
		return true
	}
	t.Fatalf("frozen label %q is no rule", label)
	return false
}

// equivMuxes is the console mux and the account mux, as the server builds
// them.
func equivMuxes(t *testing.T) (*apiFixture, *routeMux, *routeMux) {
	t.Helper()
	f := routeFixture(t)
	_ = accountMuxOn(t, f)
	account, err := f.srv.accountMux()
	if err != nil {
		t.Fatal(err)
	}
	return f, f.srv.routes(), account
}

// rulesOf is every pattern m recorded a rule for.
func rulesOf(m *routeMux) map[string]routeRule {
	out := map[string]routeRule{}
	for _, p := range m.Patterns() {
		if r, ok := m.Rule(p); ok {
			out[p] = r
		}
	}
	return out
}

// TC-1285-07: route equivalence. For admin, operator, viewer and no role,
// every console and account route decides as at 496f2170; the frozen route
// sets equal the muxes', both ways.
func TestRouteEquivalence_TC1285_07(t *testing.T) {
	_, console, account := equivMuxes(t)
	var mismatches []string
	for name, c := range map[string]struct {
		frozen map[string]string
		rules  map[string]routeRule
	}{"console": {frozenConsoleLabels, rulesOf(console)}, "account": {frozenAccountLabels, rulesOf(account)}} {
		for p := range c.frozen {
			if _, ok := c.rules[p]; !ok {
				mismatches = append(mismatches, fmt.Sprintf("%s %s: frozen, but the mux has no rule for it", name, p))
			}
		}
		for p, r := range c.rules {
			label, ok := c.frozen[p]
			if !ok {
				mismatches = append(mismatches, fmt.Sprintf("%s %s: on the mux, but not frozen", name, p))
				continue
			}
			for role, roles := range frozenRoles {
				want := frozenRouteAnswer(t, label, role)
				got := r.check(authz.For(authz.Subject{Sub: "s-" + role, Roles: roles})) == nil
				if got != want {
					mismatches = append(mismatches, fmt.Sprintf("%s %s × %s: passes %v, want %v (frozen %s)", name, p, role, got, want, label))
				}
			}
		}
	}
	sort.Strings(mismatches)
	for _, m := range mismatches {
		t.Error(m)
	}
}

// frozenUnlocked reports whether 496f2170's control lock left a route with
// label alone: view, self, and a repair session's.
func frozenUnlocked(label string) bool {
	return label == "view" || label == "self" || strings.HasPrefix(label, "repair:")
}

// TC-1285-12: the control lock leaves exactly 496f2170's routes unlocked.
func TestControlLockEquivalence_TC1285_12(t *testing.T) {
	_, console, account := equivMuxes(t)
	for name, c := range map[string]struct {
		frozen map[string]string
		rules  map[string]routeRule
	}{"console": {frozenConsoleLabels, rulesOf(console)}, "account": {frozenAccountLabels, rulesOf(account)}} {
		for p, r := range c.rules {
			if got, want := r.unlocked(), frozenUnlocked(c.frozen[p]); got != want {
				t.Errorf("%s %s: unlocked %v, want %v (frozen %s)", name, p, got, want, c.frozen[p])
			}
		}
	}
}

// TC-1285-15: the audit gate records, budgets and subjects every route and
// method as at 496f2170, repair routes included.
func TestAuditGateEquivalence_TC1285_15(t *testing.T) {
	f, console, account := equivMuxes(t)
	for name, c := range map[string]struct {
		frozen []frozenAuditRow
		rules  map[string]routeRule
	}{"console": {frozenConsoleAudit, rulesOf(console)}, "account": {frozenAccountAudit, rulesOf(account)}} {
		seen := map[string]bool{}
		for _, row := range c.frozen {
			seen[row.pattern] = true
			r, ok := c.rules[row.pattern]
			if !ok {
				t.Errorf("%s %s: frozen, no rule", name, row.pattern)
				continue
			}
			rec := r.records(row.method)
			budget := ""
			if rec {
				budget = "actions"
				if cp := r.auditCapability(); cp == "" || cp == "self" {
					budget = "personal"
				}
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Sub: "s-cap", Roles: []string{"admin"}}))
			_, base := f.srv.gateRecord(req, r)
			if got := (frozenAuditRow{row.pattern, row.method, rec, budget, base.Subject != ""}); got != row {
				t.Errorf("%s: %+v, want %+v", name, got, row)
			}
		}
		for p := range c.rules {
			if !seen[p] {
				t.Errorf("%s %s: on the mux, not in the frozen audit table", name, p)
			}
		}
	}
}
