// Package api is a fixture for taskscan_1285_test.go: a check outside the
// allowlist that reads the task table.
package api

import "github.com/geekdojo/rasputin-control-plane/api/internal/authz"

// mayManageNodes reads a task, which no check may do.
func mayManageNodes(s authz.Set) bool { return s.Covers(authz.TaskOperations(authz.TaskNodes)) }

var _ = mayManageNodes
