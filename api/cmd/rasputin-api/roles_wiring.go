package main

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The role table's start-up wiring (geekdojo/geekdojo-brain#1286, Identity
// 11.2). main loads the role store right after it opens rasputin.db, before
// the auth service, the job runner's recovery and the api's listener. A
// store that can't be read doesn't stop the api: it starts on the built-in
// roles, marked degraded, where a custom role grants nothing, and the loader
// reads again at each drain pass's end until it can.

// rolesWiring is the current role table and the loader that fills it.
type rolesWiring struct {
	roles  *authz.Roles
	loader *accounts.RoleLoader
}

// wireRoles builds the table on the built-in roles and loads the store into
// it. A load that fails is one ERROR record, and the api goes on with the
// built-in roles. Any error returned is a programming error, fatal to main.
func wireRoles(ctx context.Context, d *accounts.Designations, log *slog.Logger) (rolesWiring, error) {
	if d == nil || log == nil {
		return rolesWiring{}, errors.New("roles: a collaborator is nil")
	}
	roles, err := authz.NewRoles(authz.BuiltinRoleTable())
	if err != nil {
		return rolesWiring{}, err
	}
	loader, err := accounts.NewRoleLoader(accounts.RoleLoaderDeps{Records: d.RoleRecords(), Roles: roles, Log: log})
	if err != nil {
		return rolesWiring{}, err
	}
	if err := loader.Load(ctx); err != nil {
		log.LogAttrs(ctx, slog.LevelError, "The roles could not be read, so only the built-in roles count until they can.",
			slog.String("component", "accounts"), slog.String("event", "accounts.roles.unreadable"),
			slog.String("err_kind", accounts.ErrKind(err)), slog.String("err", err.Error()))
	}
	return rolesWiring{roles: roles, loader: loader}, nil
}

// roleAlertFunc raises the console-role put-back alert
// (alerts.Service.RaiseConsoleRoleRestored).
type roleAlertFunc func(ctx context.Context, roleID, name string, at time.Time) error

// errRoleAlertsUnwired is a put-back alert raised before the alerts service
// was wired; the integrity check keeps it pending and raises it later.
var errRoleAlertsUnwired = errors.New("the console role alert is not wired yet")

// roleAlerts is accounts.ConsoleRoleAlerts over a holder main sets once the
// alerts service is built, which is after the accounts are wired.
type roleAlerts struct {
	holder *atomic.Pointer[roleAlertFunc]
}

// roleAlertsVia is the alert adapter over holder.
func roleAlertsVia(holder *atomic.Pointer[roleAlertFunc]) accounts.ConsoleRoleAlerts {
	return roleAlerts{holder: holder}
}

func (a roleAlerts) RaiseConsoleRoleRestored(ctx context.Context, roleID, name string, at time.Time) error {
	f := a.holder.Load()
	if f == nil {
		return errRoleAlertsUnwired
	}
	return (*f)(ctx, roleID, name, at)
}

// noteOperations raises the alert listing the assignable operations this
// release adds that no earlier start had seen (geekdojo/geekdojo-brain#1289),
// once at start, after the alerts service is built. A failure is logged by
// NoteNewOperations and the api starts anyway: nothing is recorded, so the
// next start tries again.
func noteOperations(ctx context.Context, d *accounts.Designations, alerts accounts.OperationAlerts, release string, now time.Time, log *slog.Logger) {
	_ = accounts.NoteNewOperations(ctx, d.OperationsSeen(), alerts, authz.OperationList(), release, now, log) // logged there; see above
}
