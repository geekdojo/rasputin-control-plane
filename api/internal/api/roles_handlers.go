package api

import (
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The roles' reads (geekdojo/geekdojo-brain#1286, Identity 11.2): every role
// with what it carries, and the operation table a role is made from. Both are
// accounts.read_roles (operation 139), which only Administrator holds.

// RoleTables is the current role table (*authz.Roles).
type RoleTables interface {
	Current() *authz.RoleTable
}

const (
	codeRolesUnavailable = "roles_unavailable"
	msgRolesUnavailable  = "Rasputin can't read the roles yet."
)

// SetRoles gives the api the role table. Until it is set, GET /api/roles
// answers 503 roles_unavailable.
func (s *Server) SetRoles(r RoleTables) { s.roles = r }

// GET /api/roles — every role, built-in first, with its operations. With no
// table, or a degraded one (the built-in roles only, because the store
// couldn't be read), it answers 503 roles_unavailable: a list without the
// custom roles would read as whole, and an editor saving from it would drop
// them (ERR-CLOSED, geekdojo/geekdojo-brain#1290).
func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	var t *authz.RoleTable
	if s.roles != nil {
		t = s.roles.Current()
	}
	if t == nil || t.Degraded() {
		cause := "unwired"
		if t != nil {
			cause = "degraded"
		}
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeRolesUnavailable, msgRolesUnavailable, slog.String("cause", cause))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": t.Roles()})
}

// GET /api/roles/operations — the tasks and every live operation.
func (s *Server) handleRoleOperations(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tasks": authz.TaskList(), "operations": authz.OperationList()})
}
