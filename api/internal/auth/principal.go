package auth

import (
	"context"
	"slices"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// SessionKind is which door's session a request carried
// (geekdojo/geekdojo-brain#319): a console session from the home door, or
// an account session from the app door ("Your account").
type SessionKind string

// The two kinds of session.
const (
	// SessionConsole is a console session (ConsoleSessions), and a
	// pre-update one.
	SessionConsole SessionKind = "console"
	// SessionAccount is an app-door account session (AccountSessions): it
	// carries no roles, so it holds self only.
	SessionAccount SessionKind = "account"
)

// Account reports whether k is an account session. Any other kind,
// including none, is the console's.
func (k SessionKind) Account() bool { return k == SessionAccount }

// SessionRef names the session a request was authenticated by: its kind, the
// identity service's session id it was signed in under, and when it began.
// A pre-update session (preupdate.go, geekdojo/geekdojo-brain#1005) has no
// SID: PreUpdate marks it, and NeedsPassword says its moved account has not
// set its first password yet.
type SessionRef struct {
	Kind          SessionKind
	SID           string
	CreatedAt     time.Time
	PreUpdate     bool
	NeedsPassword bool
}

// Principal is the person a console request acts for, as RequireSession
// resolved it from the console session (geekdojo/geekdojo-brain#989). The
// services authorize from Roles; nothing authorizes from Name.
type Principal struct {
	// Sub is the identity service's subject: the account's stable id.
	Sub string
	// Name is the account's preferred_username at sign-in, for display and
	// for audit records ("installed by") only. It never authorizes and is
	// never sent to another service.
	Name string
	// Roles are the console roles (rasputin_roles) the ID token carried at
	// sign-in. A change to them ends the session (rolechange.go).
	Roles []string
	// Session is the console session the request carried.
	Session SessionRef
	// table is the role table the request was resolved under: one snapshot
	// for the whole request (geekdojo/geekdojo-brain#1286). Nil is the
	// built-in roles only.
	table *authz.RoleTable
}

// HasRole reports whether p holds role.
func (p Principal) HasRole(role string) bool { return slices.Contains(p.Roles, role) }

// Capabilities is the operations p holds, computed from its Sub and Roles
// by authz.For over the role table p was resolved under. A console session
// carries no grant.
func (p Principal) Capabilities() authz.Set {
	return authz.For(authz.Subject{Sub: p.Sub, Roles: p.Roles, Table: p.table})
}

// Submitter is p as a job's submitter: authz.Person over p's Sub and Roles,
// so the runner decides p's jobs on the same operations as Capabilities,
// and a job p submits records p's account id.
func (p Principal) Submitter() authz.Submitter {
	return authz.Person(authz.Subject{Sub: p.Sub, Roles: p.Roles, Table: p.table})
}

// RoleTables is the current role table (*authz.Roles).
type RoleTables interface {
	Current() *authz.RoleTable
}

// roleTable is the current table, nil when none is wired.
func roleTable(r RoleTables) *authz.RoleTable {
	if r == nil {
		return nil
	}
	return r.Current()
}

type principalKey struct{}

// PrincipalFrom returns the Principal RequireSession attached.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// WithPrincipal returns a context carrying p as if RequireSession had
// resolved it. It is for tests that drive a handler directly; production
// code goes through RequireSession.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}
