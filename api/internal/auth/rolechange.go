package auth

import (
	"context"
	"errors"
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
	sessions *ConsoleSessions
	roles    RoleReader
	log      *slog.Logger
}

// NewRoleChangeSink is the sink over sessions, reading roles through roles.
func NewRoleChangeSink(sessions *ConsoleSessions, roles RoleReader, log *slog.Logger) (*RoleChangeSink, error) {
	if sessions == nil || roles == nil || log == nil {
		return nil, errNilDep("NewRoleChangeSink")
	}
	return &RoleChangeSink{sessions: sessions, roles: roles, log: log.With("component", "auth")}, nil
}

// AdminEvent refreshes, or ends, the sessions of the user a role-mapping
// event names. A store error is logged and the drain's later sinks still
// run (F-989-11).
func (k *RoleChangeSink) AdminEvent(ctx context.Context, e events.AdminEvent) {
	if e.ResourceType != "CLIENT_ROLE_MAPPING" && e.ResourceType != "REALM_ROLE_MAPPING" {
		return
	}
	sub, ok := roleMappingUser(e.ResourcePath)
	if !ok {
		return
	}
	roles, err := k.roles.ConsoleRoles(ctx, sub)
	switch {
	case errors.Is(err, idclient.ErrNotFound):
		k.ended(ctx, sub)
		return
	case err != nil:
		// The roles read's error names the account in its path, so only
		// its kind is logged.
		n, endErr := k.sessions.EndBySub(ctx, sub)
		k.log.LogAttrs(ctx, slog.LevelError, "A role change's roles could not be read, so the account's console sessions were ended.",
			slog.String("event", "rolechange.store_failed"), slog.String("sub", sub), slog.String("cause", "roles"),
			slog.String("kind", kindOf(err)), slog.Int64("sessions", n), slog.Bool("ended", endErr == nil))
		return
	}
	n, err := k.sessions.SetRolesBySub(ctx, sub, roles)
	if err != nil {
		_, endErr := k.sessions.EndBySub(ctx, sub)
		k.log.LogAttrs(ctx, slog.LevelError, "A role change could not refresh the account's console sessions.",
			slog.String("event", "rolechange.store_failed"), slog.String("sub", sub), slog.String("cause", "store"),
			slog.String("err", err.Error()), slog.Bool("ended", endErr == nil))
		return
	}
	if n > 0 {
		k.log.LogAttrs(ctx, slog.LevelInfo, "A role change refreshed the account's console sessions.",
			slog.String("event", "rolechange.refreshed"), slog.String("sub", sub), slog.Int64("sessions", n))
	}
}

// ended ends the console sessions of sub, an account that no longer exists.
func (k *RoleChangeSink) ended(ctx context.Context, sub string) {
	n, err := k.sessions.EndBySub(ctx, sub)
	switch {
	case err != nil:
		k.log.LogAttrs(ctx, slog.LevelError, "A role change could not end the account's console sessions.",
			slog.String("event", "rolechange.store_failed"), slog.String("sub", sub), slog.String("cause", "store"),
			slog.String("err", err.Error()))
	case n > 0:
		k.log.LogAttrs(ctx, slog.LevelInfo, "A role change ended the account's console sessions.",
			slog.String("event", "rolechange.ended"), slog.String("sub", sub), slog.Int64("sessions", n))
	}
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
