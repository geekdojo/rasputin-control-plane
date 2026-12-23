package authz

// The first draft's 13 capabilities, frozen from capability.go at 496f2170
// (geekdojo/geekdojo-brain#1285): each as the tasks it stood for. The bridge
// that read them is deleted; the tests written against it keep their
// assertions by asking, through these, whether a set holds every operation
// of a capability's tasks, which is exactly what Set.Has asked.

var oldCapOrder = []string{"view", "apps", "apps.host", "updates", "secrets", "nodes", "firewall", "mesh", "bmc", "iam", "system", "self", "repair"}

var oldCapTasks = map[string][]Task{
	"view": {TaskView}, "apps": {TaskApps}, "apps.host": {TaskAppsHost}, "updates": {TaskUpdates},
	"secrets": {TaskSecrets}, "nodes": {TaskNodes}, "firewall": {TaskFirewall}, "mesh": {TaskMesh},
	"bmc": {TaskBMC}, "iam": {TaskIAM, TaskIdentity, TaskRadius}, "system": {TaskSystem},
	"self": {TaskSelf}, "repair": {TaskRepair},
}

// holdsCap reports whether s holds every operation of capability c's tasks;
// an unknown capability is never held.
func holdsCap(s Set, c string) bool {
	ts, ok := oldCapTasks[c]
	if !ok {
		return false
	}
	ops := TaskOperations(ts...)
	return ops != (Set{}) && s.Covers(ops)
}

// capsOf is the capabilities s holds, in the old order, never nil.
func capsOf(s Set) []string {
	out := []string{}
	for _, c := range oldCapOrder {
		if holdsCap(s, c) {
			out = append(out, c)
		}
	}
	return out
}
