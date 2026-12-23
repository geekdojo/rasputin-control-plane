package authz

// Task is the group an operation sits in (capabilities.md §1.2): fixed in
// code, never edited by an administrator. A built-in role is defined as all of
// some tasks; no check reads a task, so a role or a check that needs a group
// of operations reads a flag instead. Display titles are served with the
// operation table, not kept here.
type Task string

// The 15 tasks. The first draft's capability areas survive as task names;
// the iam area is split into iam, identity and radius.
const (
	TaskView     Task = "view"
	TaskApps     Task = "apps"
	TaskAppsHost Task = "apps.host"
	TaskSecrets  Task = "secrets"
	TaskUpdates  Task = "updates"
	TaskNodes    Task = "nodes"
	TaskFirewall Task = "firewall"
	TaskMesh     Task = "mesh"
	TaskBMC      Task = "bmc"
	TaskSystem   Task = "system"
	TaskIAM      Task = "iam"
	TaskIdentity Task = "identity"
	TaskRadius   Task = "radius"
	TaskSelf     Task = "self"
	TaskRepair   Task = "repair"
)

// tasks is every task, in the operation table's order.
func tasks() []Task {
	return []Task{TaskView, TaskApps, TaskAppsHost, TaskSecrets, TaskUpdates, TaskNodes, TaskFirewall,
		TaskMesh, TaskBMC, TaskSystem, TaskIAM, TaskIdentity, TaskRadius, TaskSelf, TaskRepair}
}
