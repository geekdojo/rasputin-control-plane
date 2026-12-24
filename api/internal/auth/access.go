package auth

import (
	"context"
	"errors"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The app access levels me reports (geekdojo/geekdojo-brain#319,
// F-1022-01): none, user or admin.
const (
	AppAccessNone  = "none"
	AppAccessUser  = "user"
	AppAccessAdmin = "admin"
)

// AccessReader reads an account's app access as it is now: AppAccessNone,
// AppAccessUser or AppAccessAdmin (the composition root's adapter over
// accounts.Users.Read).
type AccessReader interface {
	Access(ctx context.Context, sub string) (string, error)
}

// meAccess is what me's appAccess, and an account session's display role,
// are read through: the readers, the identity readiness fact they are read
// under, and the log a failed read is recorded in.
type meAccess struct {
	reader AccessReader
	roles  RoleReader
	ready  Readiness
	log    *slog.Logger
}

// SetAccess installs me's appAccess (geekdojo/geekdojo-brain#319), and the
// console roles an account session's me shows for display (F-319-03), under
// keycloak only: until then /api/auth/me and /api/auth/status's user carry
// no appAccess, and an account session's no role. It refuses a nil
// collaborator.
func (s *Service) SetAccess(reader AccessReader, roles RoleReader, ready Readiness, log *slog.Logger) error {
	if reader == nil || roles == nil || ready == nil || log == nil {
		return errors.New("auth: SetAccess: a collaborator is nil")
	}
	s.access.Store(&meAccess{reader: reader, roles: roles, ready: ready, log: log.With("component", "auth")})
	return nil
}

// readyAccess is the installed readers, or nil: nil while none is installed or
// the identity readiness fact does not hold (F-319-06), so nothing is read.
func (s *Service) readyAccess(ctx context.Context, p Principal) *meAccess {
	a := s.access.Load()
	if a == nil || p.Sub == "" || a.ready.Ready(ctx) != nil {
		return nil
	}
	return a
}

// appAccess is p's app access for me, or nil: nil with nothing read while
// none is installed or the identity readiness fact does not hold
// (F-319-06), and nil with one WARN when the read fails. The WARN names
// the account and the error's kind, never the error's text, which carries
// the account's path.
func (s *Service) appAccess(ctx context.Context, p Principal) *string {
	a := s.readyAccess(ctx, p)
	if a == nil {
		return nil
	}
	level, err := a.reader.Access(ctx, p.Sub)
	if err != nil {
		a.unread(ctx, p, "app_access", err)
		return nil
	}
	return &level
}

// displayRoles is the roles p's account holds now, read through the role
// reader and named through the current role table, for an account
// session's me: display only, since the session's operations stay self
// (F-319-03). An account session's principal carries no table, so the
// table is the service's current one. It is empty under the same rule as
// appAccess, and when the account holds no role the table names.
func (s *Service) displayRoles(ctx context.Context, p Principal) []authz.RoleName {
	a := s.readyAccess(ctx, p)
	if a == nil {
		return []authz.RoleName{}
	}
	roles, err := a.roles.ConsoleRoles(ctx, p.Sub)
	if err != nil {
		a.unread(ctx, p, "roles", err)
		return []authz.RoleName{}
	}
	return roleTable(s.cfg.Roles).Named(roles)
}

// unread writes the one WARN of a read me leaves out: what was read, the
// account and the error's kind.
func (a *meAccess) unread(ctx context.Context, p Principal, what string, err error) {
	a.log.LogAttrs(ctx, slog.LevelWarn, "A person's app access could not be read, so me leaves it out.",
		slog.String("event", "me.access_unread"), slog.String("sub", p.Sub), slog.String("read", what), slog.String("kind", kindOf(err)))
}
