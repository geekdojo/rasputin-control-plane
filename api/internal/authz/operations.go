package authz

import (
	"fmt"
	"slices"
)

// Operation is one thing a principal may do (capabilities.md §1.3), by its
// assigned number. A number is permanent: it is written out in
// operationTable, never derived from a row's position, never renumbered and
// never reused. A retired operation keeps its number reserved. The zero
// Operation is no operation.
type Operation uint16

// lastOperation is the largest number assigned. A new operation takes the
// next number never used and raises it.
const lastOperation Operation = 144

// operationInfo is one line of the operation table: its number, name, the
// sentence the screens show, its task and its flags (§1.2). A retired line
// carries its number and name only.
type operationInfo struct {
	No       Operation
	Name     string
	Sentence string
	Task     Task
	// Read is a read the control lock leaves unlocked.
	Read bool
	// Self is held by every account, never assignable, and left unlocked.
	Self bool
	// Privileged is the privileged flag (§1.5).
	Privileged bool
	// Assignable says a role may carry it.
	Assignable bool
	// Retired is a reserved number no principal holds.
	Retired bool
}

// operationTable is every operation, by number. Sentences are §1.3's.
var operationTable = []operationInfo{
	{No: 1, Name: "jobs.read", Task: TaskView, Sentence: "read jobs, their steps and events; the jobs stream", Read: true, Assignable: true},
	{No: 2, Name: "nodes.read", Task: TaskView, Sentence: "read nodes and a node's removal impact; the inventory stream", Read: true, Assignable: true},
	{No: 3, Name: "metrics.read", Task: TaskView, Sentence: "read a node's metrics", Read: true, Assignable: true},
	{No: 4, Name: "firewall.read", Task: TaskView, Sentence: "read firewall intents and state; the firewall stream", Read: true, Assignable: true},
	{No: 5, Name: "apps.read", Task: TaskView, Sentence: "read apps, their volumes, restore sources, which secrets are set and sign-in settings; orphaned volumes; the apps stream", Read: true, Assignable: true},
	{No: 6, Name: "catalog.read", Task: TaskView, Sentence: "read the catalog and its status", Read: true, Assignable: true},
	{No: 7, Name: "updates.read", Task: TaskView, Sentence: "read bundles and updates; both update streams", Read: true, Assignable: true},
	{No: 8, Name: "backup.read", Task: TaskView, Sentence: "read backup candidates, targets, runs, restores and the schedule", Read: true, Assignable: true},
	{No: 9, Name: "mesh.read", Task: TaskView, Sentence: "read the private network's state, devices, routes and enrolment defaults; the mesh stream", Read: true, Assignable: true},
	{No: 10, Name: "bus.read", Task: TaskView, Sentence: "read the bus join tokens' list and the bus TLS status", Read: true, Assignable: true},
	{No: 11, Name: "settings.read", Task: TaskView, Sentence: "read DNS forwarding, the operator SSH key, and whether a root password is set", Read: true, Assignable: true},
	{No: 12, Name: "bmc.read", Task: TaskView, Sentence: "read the BMCs, their backends, settings and status; the BMC stream", Read: true, Assignable: true},
	{No: 13, Name: "alerts.read", Task: TaskView, Sentence: "read alerts; the alerts stream", Read: true, Assignable: true},
	{No: 14, Name: "obs.read", Task: TaskView, Sentence: "read observability status, logs, series and containers; open the Grafana dashboards", Read: true, Assignable: true},
	{No: 15, Name: "app.deploy", Task: TaskApps, Sentence: "deploy an app", Privileged: true, Assignable: true},
	{No: 16, Name: "app.edit", Task: TaskApps, Sentence: "edit an app's compose", Privileged: true, Assignable: true},
	{No: 17, Name: "app.upgrade", Task: TaskApps, Sentence: "upgrade an app", Privileged: true, Assignable: true},
	{No: 18, Name: "app.revert", Task: TaskApps, Sentence: "put an app back on an earlier compose", Privileged: true, Assignable: true},
	{No: 19, Name: "app.stop", Task: TaskApps, Sentence: "stop an app", Privileged: true, Assignable: true},
	{No: 20, Name: "app.delete", Task: TaskApps, Sentence: "uninstall an app", Privileged: true, Assignable: true},
	{No: 21, Name: "backup.restore_app", Task: TaskApps, Sentence: "restore one app's data from a backup", Privileged: true, Assignable: true},
	{No: 22, Name: "app.sso", Task: TaskApps, Sentence: "turn an app's sign-in on or off", Privileged: true, Assignable: true},
	{No: 23, Name: "app.sso_reopen_window", Task: TaskApps, Sentence: "reopen an app's sign-in setup window", Privileged: true, Assignable: true},
	{No: 24, Name: "app.backchannel_logout", Retired: true},
	{No: 25, Name: "app.set_lan_exposure", Task: TaskApps, Sentence: "give or take away an app's .lan name", Privileged: true, Assignable: true},
	{No: 26, Name: "volumes.reclaim_orphans", Task: TaskApps, Sentence: "delete volumes earlier uninstalls left behind", Privileged: true, Assignable: true},
	{No: 27, Name: "catalog.refresh", Task: TaskApps, Sentence: "refresh the catalog", Privileged: true, Assignable: true},
	{No: 28, Name: "catalog.install", Task: TaskApps, Sentence: "add a catalog tile as an app, without deploying it", Privileged: true, Assignable: true},
	{No: 29, Name: "apps.host", Task: TaskAppsHost, Sentence: "act on apps that trust the host, a custom compose or a host-trusting tile, with their privilege consent; needed beside the app action itself", Privileged: true, Assignable: true},
	{No: 30, Name: "app.create_custom", Task: TaskAppsHost, Sentence: "create an app from a custom compose file", Privileged: true, Assignable: true},
	{No: 31, Name: "app.set_secret", Task: TaskSecrets, Sentence: "write or replace an app's secret, never reveal one", Privileged: true, Assignable: true},
	{No: 32, Name: "system.update", Task: TaskUpdates, Sentence: "run a system update", Privileged: true, Assignable: true},
	{No: 33, Name: "node.update", Task: TaskUpdates, Sentence: "update one node", Privileged: true, Assignable: true},
	{No: 34, Name: "bundles.upload", Task: TaskUpdates, Sentence: "upload an update bundle", Privileged: true, Assignable: true},
	{No: 35, Name: "bundles.delete", Task: TaskUpdates, Sentence: "delete an update bundle", Privileged: true, Assignable: true},
	{No: 36, Name: "updates.plan_system", Task: TaskUpdates, Sentence: "plan a system update", Privileged: true, Assignable: true},
	{No: 37, Name: "updates.check", Task: TaskUpdates, Sentence: "check for updates", Privileged: true, Assignable: true},
	{No: 38, Name: "updates.pull", Task: TaskUpdates, Sentence: "download an update", Privileged: true, Assignable: true},
	{No: 39, Name: "diag.ping", Task: TaskNodes, Sentence: "ping a node's agent", Privileged: true, Assignable: true},
	{No: 40, Name: "node.reboot", Task: TaskNodes, Sentence: "reboot a node", Privileged: true, Assignable: true},
	{No: 41, Name: "node.remove", Task: TaskNodes, Sentence: "remove a node", Privileged: true, Assignable: true},
	{No: 42, Name: "bus.token_add", Task: TaskNodes, Sentence: "make a node's bus join token", Privileged: true, Assignable: true},
	{No: 43, Name: "bus.token_remove", Task: TaskNodes, Sentence: "revoke a bus join token", Privileged: true, Assignable: true},
	{No: 44, Name: "enroll.set_operator_key", Task: TaskNodes, Sentence: "set the operator SSH key the Add-node wizard fills in", Privileged: true, Assignable: true},
	{No: 45, Name: "console.set_root_password", Task: TaskNodes, Sentence: "change the nodes' console root password", Privileged: true, Assignable: true},
	{No: 46, Name: "console.root_push", Task: TaskNodes, Sentence: "apply the root password to every node", Privileged: true, Assignable: true},
	{No: 47, Name: "firewall.intent_add", Task: TaskFirewall, Sentence: "add a firewall intent", Privileged: true, Assignable: true},
	{No: 48, Name: "firewall.intent_edit", Task: TaskFirewall, Sentence: "change a firewall intent", Privileged: true, Assignable: true},
	{No: 49, Name: "firewall.intent_remove", Task: TaskFirewall, Sentence: "remove a firewall intent", Privileged: true, Assignable: true},
	{No: 50, Name: "firewall.apply", Task: TaskFirewall, Sentence: "apply the firewall intents", Privileged: true, Assignable: true},
	{No: 51, Name: "firewall.reconcile", Task: TaskFirewall, Sentence: "reconcile the firewall", Privileged: true, Assignable: true},
	{No: 52, Name: "firewall.set_active", Task: TaskFirewall, Sentence: "choose the active firewall", Privileged: true, Assignable: true},
	{No: 53, Name: "firewall.dns_forward", Task: TaskFirewall, Sentence: "push DNS forwarding to the firewall", Privileged: true, Assignable: true},
	{No: 54, Name: "setup.set_mode", Task: TaskFirewall, Sentence: "choose the network mode in setup", Privileged: true, Assignable: true},
	{No: 55, Name: "mesh.keys.read", Task: TaskMesh, Sentence: "read the pre-auth keys (a recorded read)", Privileged: true, Assignable: true},
	{No: 56, Name: "mesh.key_add", Task: TaskMesh, Sentence: "make a pre-auth key", Privileged: true, Assignable: true},
	{No: 57, Name: "mesh.key_edit", Task: TaskMesh, Sentence: "change a pre-auth key", Privileged: true, Assignable: true},
	{No: 58, Name: "mesh.key_remove", Task: TaskMesh, Sentence: "remove a pre-auth key", Privileged: true, Assignable: true},
	{No: 59, Name: "mesh.route_add", Task: TaskMesh, Sentence: "add a route", Privileged: true, Assignable: true},
	{No: 60, Name: "mesh.route_edit", Task: TaskMesh, Sentence: "change a route", Privileged: true, Assignable: true},
	{No: 61, Name: "mesh.route_remove", Task: TaskMesh, Sentence: "remove a route", Privileged: true, Assignable: true},
	{No: 62, Name: "mesh.device_remove", Task: TaskMesh, Sentence: "remove any device from the private network", Privileged: true, Assignable: true},
	{No: 63, Name: "mesh.enroll_node", Task: TaskMesh, Sentence: "enrol a node, in setup or later", Privileged: true, Assignable: true},
	{No: 64, Name: "mesh.apply", Task: TaskMesh, Sentence: "apply the private network's settings", Privileged: true, Assignable: true},
	{No: 65, Name: "mesh.reconcile", Task: TaskMesh, Sentence: "reconcile the private network", Privileged: true, Assignable: true},
	{No: 66, Name: "bmc.power", Task: TaskBMC, Sentence: "power a node on, off or through a cycle", Privileged: true, Assignable: true},
	{No: 67, Name: "bmc.configure", Task: TaskBMC, Sentence: "set a BMC's backend and settings", Privileged: true, Assignable: true},
	{No: 68, Name: "bmc.probe", Task: TaskBMC, Sentence: "probe a BMC", Privileged: true, Assignable: true},
	{No: 69, Name: "bmc.sign_csr", Task: TaskBMC, Sentence: "sign a BMC's certificate request", Privileged: true, Assignable: true},
	{No: 70, Name: "bmc.sol", Task: TaskBMC, Sentence: "open the serial-over-LAN console (a recorded read)", Privileged: true, Assignable: true},
	{No: 71, Name: "obs.enable", Task: TaskSystem, Sentence: "turn observability on", Privileged: true, Assignable: true},
	{No: 72, Name: "obs.disable", Task: TaskSystem, Sentence: "turn observability off", Privileged: true, Assignable: true},
	{No: 73, Name: "backup.run", Task: TaskSystem, Sentence: "back up now", Privileged: true, Assignable: true},
	{No: 74, Name: "backup.target.claim", Task: TaskSystem, Sentence: "claim a disk as a backup target, which formats it", Privileged: true, Assignable: true},
	{No: 75, Name: "backup.set_schedule", Task: TaskSystem, Sentence: "change the backup schedule", Privileged: true, Assignable: true},
	{No: 76, Name: "secretstore.seal_rotate", Task: TaskSystem, Sentence: "rotate the secrets store's seal key", Privileged: true, Assignable: true},
	{No: 77, Name: "setup.set_install_name", Task: TaskSystem, Sentence: "set the cluster's name in setup", Privileged: true, Assignable: true},
	{No: 78, Name: "setup.complete", Task: TaskSystem, Sentence: "finish setup", Privileged: true, Assignable: true},
	{No: 79, Name: "setup.install_report", Task: TaskSystem, Sentence: "send the install report", Privileged: true, Assignable: true},
	{No: 80, Name: "settings.set_dns_forwarding", Task: TaskSystem, Sentence: "change DNS forwarding", Privileged: true, Assignable: true},
	{No: 81, Name: "alerts.ack", Task: TaskSystem, Sentence: "acknowledge an alert", Privileged: true, Assignable: true},
	{No: 82, Name: "alerts.dismiss", Task: TaskSystem, Sentence: "dismiss an alert", Privileged: true, Assignable: true},
	{No: 83, Name: "accounts.read", Task: TaskIAM, Sentence: "read people, their status, groups, roles, the sign-in policy, claims and who is waiting; the accounts stream", Privileged: true, Assignable: true},
	{No: 84, Name: "audit.read", Task: TaskIAM, Sentence: "read everyone's audit records", Privileged: true, Assignable: true},
	{No: 85, Name: "accounts.set_roles", Task: TaskIAM, Sentence: "set a person's own roles, one's own included", Privileged: true, Assignable: true},
	{No: 86, Name: "accounts.set_groups", Task: TaskIAM, Sentence: "set a person's groups, one's own included", Privileged: true, Assignable: true},
	{No: 87, Name: "accounts.define_role", Task: TaskIAM, Sentence: "add a role, or duplicate one", Privileged: true, Assignable: true},
	{No: 88, Name: "accounts.edit_role", Task: TaskIAM, Sentence: "change a role's name, description or operations", Privileged: true, Assignable: true},
	{No: 89, Name: "accounts.delete_role", Task: TaskIAM, Sentence: "delete a role nobody holds", Privileged: true, Assignable: true},
	{No: 90, Name: "accounts.define_group", Task: TaskIAM, Sentence: "add or change a group", Privileged: true, Assignable: true},
	{No: 91, Name: "accounts.delete_group", Task: TaskIAM, Sentence: "delete a group", Privileged: true, Assignable: true},
	{No: 92, Name: "accounts.set_group_role", Task: TaskIAM, Sentence: "set a group's roles", Privileged: true, Assignable: true},
	{No: 93, Name: "accounts.set_group_apps", Task: TaskIAM, Sentence: "choose which apps receive a group", Privileged: true, Assignable: true},
	{No: 94, Name: "accounts.define_claim", Task: TaskIAM, Sentence: "add or change a custom claim", Privileged: true, Assignable: true},
	{No: 95, Name: "accounts.delete_claim", Task: TaskIAM, Sentence: "delete a custom claim", Privileged: true, Assignable: true},
	{No: 96, Name: "accounts.grant_access", Task: TaskIAM, Sentence: "give someone app access", Privileged: true, Assignable: true},
	{No: 97, Name: "accounts.revoke_access", Task: TaskIAM, Sentence: "take someone's app access away", Privileged: true, Assignable: true},
	{No: 98, Name: "accounts.set_network", Task: TaskIAM, Sentence: "set someone's network access", Privileged: true, Assignable: true},
	{No: 99, Name: "accounts.set_claims", Task: TaskIAM, Sentence: "set someone's claim values", Privileged: true, Assignable: true},
	{No: 100, Name: "accounts.set_email", Task: TaskIAM, Sentence: "change someone's email", Privileged: true, Assignable: true},
	{No: 101, Name: "accounts.confirm_email", Task: TaskIAM, Sentence: "mark someone's email confirmed", Privileged: true, Assignable: true},
	{No: 102, Name: "accounts.disable", Task: TaskIAM, Sentence: "disable someone's account", Privileged: true, Assignable: true},
	{No: 103, Name: "accounts.enable", Task: TaskIAM, Sentence: "enable someone's account", Privileged: true, Assignable: true},
	{No: 104, Name: "accounts.delete", Task: TaskIAM, Sentence: "delete someone's account", Privileged: true, Assignable: true},
	{No: 105, Name: "accounts.decline", Task: TaskIAM, Sentence: "decline someone waiting for access", Privileged: true, Assignable: true},
	{No: 106, Name: "accounts.grant_waiting", Task: TaskIAM, Sentence: "let in someone waiting for access", Privileged: true, Assignable: true},
	{No: 107, Name: "accounts.unlock", Task: TaskIAM, Sentence: "unlock someone's sign-in", Privileged: true, Assignable: true},
	{No: 108, Name: "accounts.reset_password", Task: TaskIAM, Sentence: "reset someone's password", Privileged: true, Assignable: true},
	{No: 109, Name: "accounts.remove_second_steps", Task: TaskIAM, Sentence: "remove someone's second steps", Privileged: true, Assignable: true},
	{No: 110, Name: "accounts.clear_network_password", Task: TaskIAM, Sentence: "clear someone's network password", Privileged: true, Assignable: true},
	{No: 111, Name: "accounts.sign_out", Task: TaskIAM, Sentence: "sign someone out everywhere", Privileged: true, Assignable: true},
	{No: 112, Name: "accounts.set_display_name", Task: TaskIAM, Sentence: "change someone's display name", Privileged: true, Assignable: true},
	{No: 113, Name: "accounts.revoke_device_certificate", Task: TaskIAM, Sentence: "revoke someone's Wi-Fi certificate", Privileged: true, Assignable: true},
	{No: 114, Name: "accounts.remove_mesh_device", Task: TaskIAM, Sentence: "remove someone's private-network device", Privileged: true, Assignable: true},
	{No: 115, Name: "identity.converge", Task: TaskIdentity, Sentence: "re-apply the identity service's settings", Privileged: true, Assignable: true},
	{No: 116, Name: "identity.restart", Task: TaskIdentity, Sentence: "restart the identity service", Privileged: true, Assignable: true},
	{No: 117, Name: "identity.clients.add", Task: TaskIdentity, Sentence: "add an outside server or app as a client", Privileged: true, Assignable: true},
	{No: 118, Name: "identity.clients.edit", Task: TaskIdentity, Sentence: "change a client", Privileged: true, Assignable: true},
	{No: 119, Name: "identity.clients.remove", Task: TaskIdentity, Sentence: "remove a client", Privileged: true, Assignable: true},
	{No: 120, Name: "identity.rotate_signing_key", Task: TaskIdentity, Sentence: "rotate the signing key after a compromise", Privileged: true, Assignable: true},
	{No: 121, Name: "radius.enable", Task: TaskRadius, Sentence: "turn network sign-in on", Privileged: true, Assignable: true},
	{No: 122, Name: "radius.disable", Task: TaskRadius, Sentence: "turn network sign-in off", Privileged: true, Assignable: true},
	{No: 123, Name: "radius.device_add", Task: TaskRadius, Sentence: "add network gear, and download its gear file once", Privileged: true, Assignable: true},
	{No: 124, Name: "radius.device_edit", Task: TaskRadius, Sentence: "change network gear", Privileged: true, Assignable: true},
	{No: 125, Name: "radius.device_remove", Task: TaskRadius, Sentence: "remove network gear", Privileged: true, Assignable: true},
	{No: 126, Name: "radius.set_password_wifi", Task: TaskRadius, Sentence: "turn password Wi-Fi on or off", Privileged: true, Assignable: true},
	{No: 127, Name: "radius.set_wifi_names", Task: TaskRadius, Sentence: "set the Wi-Fi names", Privileged: true, Assignable: true},
	{No: 128, Name: "me.read", Task: TaskSelf, Sentence: "read one's own profile, credentials, audit records and access stream; download one's own Wi-Fi certificate", Self: true},
	{No: 129, Name: "me.edit", Task: TaskSelf, Sentence: "change one's own display name (`PATCH /api/me`) and sign out one's own other sessions (`POST /api/me/sessions/end-others`): the `selfOrOthers` kinds `accounts.set_display_name` and `accounts.sign_out` on one's own account", Self: true},
	{No: 130, Name: "me.add_sign_in_method", Task: TaskSelf, Sentence: "add a password, passkey, security key, authenticator app or recovery codes", Self: true},
	{No: 131, Name: "jobs.submit", Task: TaskSelf, Sentence: "ask for a job by kind (`POST /api/jobs`, `POST /api/accounts/jobs`); the runner then checks the kind's own operation"},
	{No: 132, Name: "accounts.remove_credential", Task: TaskSelf, Sentence: "remove one's own credential", Self: true},
	{No: 133, Name: "accounts.rename_credential", Task: TaskSelf, Sentence: "rename one's own credential", Self: true},
	{No: 134, Name: "accounts.set_require_mfa", Task: TaskSelf, Sentence: "turn \"require a second step\" on or off for oneself", Self: true},
	{No: 135, Name: "accounts.set_network_password", Task: TaskSelf, Sentence: "set one's own network password", Self: true},
	{No: 136, Name: "accounts.enrol_gear_code", Retired: true},
	{No: 137, Name: "accounts.issue_device_certificate", Task: TaskSelf, Sentence: "get one's own Wi-Fi certificate", Self: true},
	{No: 138, Name: "repair", Task: TaskRepair, Sentence: "a break-glass repair session's own routes; no role or account holds it"},
	{No: 139, Name: "accounts.read_roles", Task: TaskIAM, Sentence: "read the roles, what each carries, and the list of operations they are made from", Privileged: true, Assignable: true},
	{No: 140, Name: "identity.clients.read", Task: TaskIdentity, Sentence: "read the outside apps and devices, the addresses they need and the signing certificate", Privileged: true, Assignable: true},
	{No: 141, Name: "identity.acknowledge_reimport", Task: TaskIdentity, Sentence: "mark a device as having the new signing certificate", Privileged: true, Assignable: true},
	// The runner pool's owner settings (geekdojo/geekdojo-brain#1228).
	{No: 142, Name: "runner_pool.set_members", Task: TaskNodes, Sentence: "choose a runner pool's architecture and the boards its jobs run on", Privileged: true, Assignable: true},
	{No: 143, Name: "runner_pool.set_network", Task: TaskNodes, Sentence: "change what a runner pool's jobs can reach on the network", Privileged: true, Assignable: true},
	{No: 144, Name: "runner_pool.set_limit", Task: TaskNodes, Sentence: "set or pause a runner pool's running-job limit", Privileged: true, Assignable: true},
}

// operations is operationTable indexed by number, checked at init.
var operations = indexOperations(operationTable)

// indexOperations checks t and indexes it by number. A malformed table is a
// programming error, so it panics, as kindTable does on a duplicate kind:
// a number used twice, a name used twice, a number of 0 or above
// lastOperation, or a live line whose task is none of the 15.
func indexOperations(t []operationInfo) map[Operation]operationInfo {
	byNo := make(map[Operation]operationInfo, len(t))
	names := make(map[string]bool, len(t))
	for _, op := range t {
		switch {
		case op.No == 0 || op.No > lastOperation:
			panic(fmt.Sprintf("authz: operation %q has number %d, outside 1..%d", op.Name, op.No, lastOperation))
		case byNo[op.No].Name != "":
			panic(fmt.Sprintf("authz: operation number %d twice", op.No))
		case names[op.Name]:
			panic(fmt.Sprintf("authz: operation %q twice", op.Name))
		case !op.Retired && !slices.Contains(tasks(), op.Task):
			panic(fmt.Sprintf("authz: operation %d %q has no task", op.No, op.Name))
		}
		byNo[op.No] = op
		names[op.Name] = true
	}
	return byNo
}

// live reports whether o is a number in the table that is not retired.
func live(o Operation) bool {
	op, ok := operations[o]
	return ok && !op.Retired
}

// opsWhere is the set of live operations f selects.
func opsWhere(f func(operationInfo) bool) Set {
	var s Set
	for _, op := range operationTable {
		if !op.Retired && f(op) {
			s = s.withOp(op.No)
		}
	}
	return s
}

// tasksSet is every live operation of the given tasks.
func tasksSet(ts ...Task) Set {
	return opsWhere(func(op operationInfo) bool { return slices.Contains(ts, op.Task) })
}

// privilegedOps is every operation carrying the privileged flag.
var privilegedOps = opsWhere(func(op operationInfo) bool { return op.Privileged })

// Set is an immutable set of operations, bit n holding operation n (§2.1).
// Bit 0 is never used. The zero value holds nothing, and two sets holding
// the same operations compare equal.
type Set struct{ w [lastOperation/64 + 1]uint64 }

// withOp is s with o added. A number that is not live is never added.
func (s Set) withOp(o Operation) Set {
	if live(o) {
		s.w[o/64] |= 1 << (o % 64)
	}
	return s
}

// HasOp reports whether s holds o. An unknown, zero, out-of-range or retired
// number is never held.
func (s Set) HasOp(o Operation) bool {
	return o != 0 && o <= lastOperation && s.w[o/64]&(1<<(o%64)) != 0
}

func (s Set) union(t Set) Set {
	for i := range s.w {
		s.w[i] |= t.w[i]
	}
	return s
}

func (s Set) and(t Set) Set {
	for i := range s.w {
		s.w[i] &= t.w[i]
	}
	return s
}

func (s Set) andNot(t Set) Set {
	for i := range s.w {
		s.w[i] &^= t.w[i]
	}
	return s
}

func (s Set) empty() bool { return s == Set{} }

// covers reports whether s holds every operation t holds.
func (s Set) covers(t Set) bool { return t.andNot(s).empty() }

// privileged reports whether s holds an operation with the privileged flag.
func (s Set) privileged() bool { return !s.and(privilegedOps).empty() }
