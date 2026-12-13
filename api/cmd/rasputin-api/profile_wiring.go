package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/profile"
)

// profileDeps are wireProfile's collaborators (geekdojo/geekdojo-brain#319).
type profileDeps struct {
	idw   identityWiring
	acct  accountsWiring
	table doors.Table
	// tableErr is the door table's error: with none, no client has a door,
	// and every passkey reads "where it works: unknown".
	tableErr error
	// doorsOn says the doors are served: only then does Profile link "Your
	// account" at the app door.
	doorsOn bool
	// sessions counts the browsers signed in, console and account
	// (meWiring's signalling store).
	sessions profile.SessionCounter
	clock    auth.ClockFact
	// ready is the identity readiness fact me's appAccess is read under;
	// nil outside keycloak.
	ready auth.Readiness
	log   *slog.Logger
}

// accessSetter installs me's appAccess and an account session's display
// role (*auth.Service).
type accessSetter interface {
	SetAccess(reader auth.AccessReader, roles auth.RoleReader, ready auth.Readiness, log *slog.Logger) error
}

// personReader reads an account (*accounts.Users).
type personReader interface {
	Read(ctx context.Context, sub string) (accounts.Person, error)
}

// meAccessReader is me's app access read through the account
// (geekdojo/geekdojo-brain#319): its rasputin_app_role, none when absent.
type meAccessReader struct{ users personReader }

func (m meAccessReader) Access(ctx context.Context, sub string) (string, error) {
	p, err := m.users.Read(ctx, sub)
	if err != nil {
		return "", err
	}
	switch p.AppRole {
	case accounts.AppAdmin:
		return auth.AppAccessAdmin, nil
	case accounts.AppUser:
		return auth.AppAccessUser, nil
	}
	return auth.AppAccessNone, nil
}

// wireAccess installs me's appAccess on svc, under keycloak only. Without
// a readiness fact nothing is installed, and me carries no appAccess.
func wireAccess(d profileDeps, svc accessSetter) error {
	if d.acct.users == nil || d.ready == nil {
		return nil
	}
	if err := svc.SetAccess(meAccessReader{users: d.acct.users}, d.acct.users, d.ready, d.log); err != nil {
		return fmt.Errorf("me access: %w", err)
	}
	return nil
}

// wireProfile builds Profile's reads and changes and installs them on srv,
// under keycloak only; until then its routes answer 503
// identity_not_ready. A collaborator that is missing under keycloak is a
// programming error, which main treats as fatal.
func wireProfile(d profileDeps, srv interface {
	SetProfile(apipkg.ProfileReader, apipkg.ProfileChanges)
}) error {
	if d.acct.users == nil || d.acct.requests == nil {
		return nil
	}
	history, err := events.NewHistory(d.idw.session, identityRealm)
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	reader, err := profile.New(profile.Deps{Accounts: d.acct.users, Credentials: d.acct.users, History: history,
		DoorOf: doorOf(d.table, d.tableErr), Sessions: d.sessions, Clock: d.clock, AppDoor: appDoorAccount(d.table, d.tableErr, d.doorsOn),
		Log: d.log})
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	changes, err := profile.NewChanges(profile.ChangesDeps{Requests: d.acct.requests, Credentials: d.acct.users})
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	srv.SetProfile(reader, changes)
	return nil
}

// appDoorAccount is "Your account" at the app door,
// https://signin.<cid>.internal/account, or "" while the doors are off or
// there is no door table (geekdojo/geekdojo-brain#319).
func appDoorAccount(table doors.Table, tableErr error, doorsOn bool) string {
	if !doorsOn || tableErr != nil || table.App.Host == "" {
		return ""
	}
	return "https://" + table.App.Host + auth.AccountPath
}
