package auth

import (
	"context"
	"errors"
	"log/slog"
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

// meAccess is what me's appAccess is read through: the reader, the
// identity readiness fact it is read under, and the log a failed read is
// recorded in.
type meAccess struct {
	reader AccessReader
	ready  Readiness
	log    *slog.Logger
}

// SetAccess installs me's appAccess (geekdojo/geekdojo-brain#319), under
// keycloak only: until then /api/auth/me and /api/auth/status's user carry
// no appAccess. It refuses a nil collaborator.
func (s *Service) SetAccess(reader AccessReader, ready Readiness, log *slog.Logger) error {
	if reader == nil || ready == nil || log == nil {
		return errors.New("auth: SetAccess: a collaborator is nil")
	}
	s.access.Store(&meAccess{reader: reader, ready: ready, log: log.With("component", "auth")})
	return nil
}

// appAccess is p's app access for me, or nil: nil with nothing read while
// none is installed or the identity readiness fact does not hold
// (F-319-06), and nil with one WARN when the read fails. The WARN names
// the account and the error's kind, never the error's text, which carries
// the account's path.
func (s *Service) appAccess(ctx context.Context, p Principal) *string {
	a := s.access.Load()
	if a == nil || p.Sub == "" || a.ready.Ready(ctx) != nil {
		return nil
	}
	level, err := a.reader.Access(ctx, p.Sub)
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "A person's app access could not be read, so me leaves it out.",
			slog.String("event", "me.access_unread"), slog.String("sub", p.Sub), slog.String("kind", kindOf(err)))
		return nil
	}
	return &level
}
