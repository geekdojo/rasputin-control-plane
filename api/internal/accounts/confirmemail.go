package accounts

import "github.com/geekdojo/rasputin-control-plane/api/internal/authz"

// Email confirmation and the role table (geekdojo/geekdojo-brain#1288, rows
// A9 and A10): whose email a change sets as confirmed is read from the
// operation accounts.confirm_email, never from a role's name
// (SEC-CAPABILITY). Of the built-in roles only Administrator carries it
// (task IAM), so the answer for every built-in role is unchanged.

// confirmEmailOp is the operation whose holders' email a change confirms.
// The kind's ID and the operation's name are the same; an unknown name is
// 0, which no set holds, so it confirms nobody (ERR-CLOSED).
var confirmEmailOp = authz.OperationNamed(KindConfirmEmail)

// confirmsEmail reports whether roles, read through t, give
// accounts.confirm_email. A role t lacks gives nothing, and a nil table is
// the built-in roles only.
func confirmsEmail(t *authz.RoleTable, roles []string) bool {
	return t.Gives(roles).HasOp(confirmEmailOp)
}

// tableOf is r's current table, nil when r is nil: the built-in roles only,
// the convention every optional role-table field follows.
func tableOf(r authz.RoleTables) *authz.RoleTable {
	if r == nil {
		return nil
	}
	return r.Current()
}
