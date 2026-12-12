package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// RoleReader reads an account's console roles as they are now
// (*accounts.Users).
type RoleReader interface {
	ConsoleRoles(ctx context.Context, sub string) ([]string, error)
}

// RoleChangeSink carries an account's role change to its open consoles
// (geekdojo/geekdojo-brain#989, IA-F7; geekdojo/geekdojo-brain#1167): an
// admin event that changes a user's client or realm role mappings rewrites
// every console session of that user to the console roles the account holds
// when the event is handled, so a raise or a lowering reaches an open
// console without a second sign-in. The rule rests on the account's roles
// read now, never on the event's timing. When the roles can't be read, or
// the account is gone, the sessions are ended instead (ERR-CLOSED). It is
// an events.AdminSink on the sign-in history drain.
type RoleChangeSink struct {
	sessions RoleSessions
	roles    RoleReader
	log      *slog.Logger
}

// NewRoleChangeSink is the sink over sessions (*ConsoleSessions, or
// *WatchedSessions so the change reaches /ws/me), reading roles through
// roles.
func NewRoleChangeSink(sessions RoleSessions, roles RoleReader, log *slog.Logger) (*RoleChangeSink, error) {
	if sessions == nil || roles == nil || log == nil {
		return nil, errNilDep("NewRoleChangeSink")
	}
	return &RoleChangeSink{sessions: sessions, roles: roles, log: log.With("component", "auth")}, nil
}

// AdminEvent refreshes, or ends, the sessions of the user a role-mapping
// event names. A store error is logged and the drain's later sinks still
// run (F-989-11). A failure whose sessions were ended was handled, so it is
// a WARN; only sessions left neither refreshed nor ended are an ERROR
// (LOG-VERBOSITY).
func (k *RoleChangeSink) AdminEvent(ctx context.Context, e events.AdminEvent) {
	if e.ResourceType != "CLIENT_ROLE_MAPPING" && e.ResourceType != "REALM_ROLE_MAPPING" {
		return
	}
	sub, ok := roleMappingUser(e.ResourcePath)
	if !ok {
		return
	}
	rr, err := RefreshRoles(ctx, k.sessions, k.roles, sub)
	level := slog.LevelWarn
	if err != nil {
		level = slog.LevelError
	}
	switch rr.Cause {
	case RefreshCauseGone:
		k.ended(ctx, sub, rr, err)
	case RefreshCauseRoles:
		// The roles read's error names the account in its path, so only
		// its kind is logged.
		k.log.LogAttrs(ctx, level, "A role change's roles could not be read, so the account's console sessions were ended.",
			slog.String("event", "rolechange.store_failed"), slog.String("sub", sub), slog.String("cause", RefreshCauseRoles),
			slog.String("kind", kindOf(rr.Err)), slog.Int64("sessions", rr.Sessions), slog.Bool("ended", rr.Ended))
	case RefreshCauseStore:
		k.log.LogAttrs(ctx, level, "A role change could not refresh the account's console sessions.",
			slog.String("event", "rolechange.store_failed"), slog.String("sub", sub), slog.String("cause", RefreshCauseStore),
			slog.String("err", rr.Err.Error()), slog.Bool("ended", rr.Ended))
	default:
		if rr.Sessions > 0 {
			k.log.LogAttrs(ctx, slog.LevelInfo, "A role change refreshed the account's console sessions.",
				slog.String("event", "rolechange.refreshed"), slog.String("sub", sub), slog.Int64("sessions", rr.Sessions))
		}
	}
}

// ended logs the end of the console sessions of sub, an account that no
// longer exists, or the failure endErr to end them.
func (k *RoleChangeSink) ended(ctx context.Context, sub string, rr RoleRefresh, endErr error) {
	switch {
	case endErr != nil:
		k.log.LogAttrs(ctx, slog.LevelError, "A role change could not end the account's console sessions.",
			slog.String("event", "rolechange.store_failed"), slog.String("sub", sub), slog.String("cause", RefreshCauseStore),
			slog.String("err", endErr.Error()))
	case rr.Sessions > 0:
		k.log.LogAttrs(ctx, slog.LevelInfo, "A role change ended the account's console sessions.",
			slog.String("event", "rolechange.ended"), slog.String("sub", sub), slog.Int64("sessions", rr.Sessions))
	}
}

// RoleSessions rewrites or ends an account's console sessions
// (*ConsoleSessions).
type RoleSessions interface {
	SetRolesBySub(ctx context.Context, sub string, roles []string) (int64, error)
	EndBySub(ctx context.Context, sub string) (int64, error)
}

// The causes of a RoleRefresh that ended the sessions instead of
// rewriting them.
const (
	// RefreshCauseGone is an account that no longer exists.
	RefreshCauseGone = "gone"
	// RefreshCauseRoles is the account's roles that could not be read.
	RefreshCauseRoles = "roles"
	// RefreshCauseStore is the sessions' rewrite that failed.
	RefreshCauseStore = "store"
)

// RoleRefresh is what RefreshRoles did to an account's console sessions.
type RoleRefresh struct {
	// Sessions is how many were rewritten, or ended when Ended.
	Sessions int64
	// Ended says the sessions were ended instead of rewritten.
	Ended bool
	// Cause is why they were ended, or would have been: empty on a
	// rewrite.
	Cause string
	// Err is the roles read's or the rewrite's error behind a roles or a
	// store Cause.
	Err error
}

// RefreshRoles rewrites every console session of sub to the console roles
// the account holds now, read through r (geekdojo/geekdojo-brain#1167, A10).
// When the account is gone, its roles can't be read, or the rewrite fails,
// the sessions are ended instead (ERR-CLOSED), and the RoleRefresh says
// why. It returns an error only when the sessions could be neither
// rewritten nor ended; the RoleRefresh still carries the cause.
func RefreshRoles(ctx context.Context, s RoleSessions, r RoleReader, sub string) (RoleRefresh, error) {
	roles, err := r.ConsoleRoles(ctx, sub)
	switch {
	case errors.Is(err, idclient.ErrNotFound):
		return endSessions(ctx, s, sub, RoleRefresh{Cause: RefreshCauseGone})
	case err != nil:
		return endSessions(ctx, s, sub, RoleRefresh{Cause: RefreshCauseRoles, Err: err})
	}
	n, err := s.SetRolesBySub(ctx, sub, roles)
	if err != nil {
		return endSessions(ctx, s, sub, RoleRefresh{Cause: RefreshCauseStore, Err: err})
	}
	return RoleRefresh{Sessions: n}, nil
}

// endSessions ends sub's console sessions for rr's cause.
func endSessions(ctx context.Context, s RoleSessions, sub string, rr RoleRefresh) (RoleRefresh, error) {
	n, err := s.EndBySub(ctx, sub)
	if err != nil {
		return rr, fmt.Errorf("end the console sessions: %w", err)
	}
	rr.Sessions, rr.Ended = n, true
	return rr, nil
}

// roleMappingUser is the user id of a users/<id>/role-mappings/... path.
func roleMappingUser(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "users/")
	if !ok {
		return "", false
	}
	id, tail, ok := strings.Cut(rest, "/")
	if !ok || id == "" || !strings.HasPrefix(tail, "role-mappings") {
		return "", false
	}
	return id, true
}
