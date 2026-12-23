package authz

// The operation table and the tasks as GET /api/roles/operations answers
// them (geekdojo/geekdojo-brain#1286): what a role can carry, for the role
// editor to list.

// OperationView is one live operation and its flags (§1.2).
type OperationView struct {
	No         Operation `json:"no"`
	Name       string    `json:"name"`
	Sentence   string    `json:"sentence"`
	Task       Task      `json:"task"`
	Read       bool      `json:"read"`
	Self       bool      `json:"self"`
	Privileged bool      `json:"privileged"`
	Assignable bool      `json:"assignable"`
}

// TaskInfo is one task and its display title.
type TaskInfo struct {
	ID    Task   `json:"id"`
	Title string `json:"title"`
}

// taskTitles are the tasks' display titles (§1.3).
var taskTitles = map[Task]string{
	TaskView: "View", TaskApps: "Apps", TaskAppsHost: "Host-level apps", TaskSecrets: "Secrets",
	TaskUpdates: "Updates", TaskNodes: "Nodes", TaskFirewall: "Firewall", TaskMesh: "Private network",
	TaskBMC: "BMC", TaskSystem: "System", TaskIAM: "Accounts", TaskIdentity: "Identity service",
	TaskRadius: "Network sign-in settings", TaskSelf: "Your own account", TaskRepair: "Repair",
}

// OperationList is every live operation, in number order.
func OperationList() []OperationView {
	out := make([]OperationView, 0, len(operationTable))
	for _, op := range operationTable {
		if op.Retired {
			continue
		}
		out = append(out, OperationView{No: op.No, Name: op.Name, Sentence: op.Sentence, Task: op.Task, Read: op.Read,
			Self: op.Self, Privileged: op.Privileged, Assignable: op.Assignable})
	}
	return out
}

// TaskList is every task with its title, in the operation table's order.
func TaskList() []TaskInfo {
	out := make([]TaskInfo, 0, len(tasks()))
	for _, t := range tasks() {
		out = append(out, TaskInfo{ID: t, Title: taskTitles[t]})
	}
	return out
}
