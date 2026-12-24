package accounts

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The cluster's first account is administrator from creation
// (geekdojo/geekdojo-brain#1167, ADR-0013): at first run when the callback of
// the sign-up that creates it completes, and for the one pre-update operator
// at the move's import. FirstAdmin gives it console administrator and app
// administrator once, recording the given fact last.

// FirstAdminReader reads the first account's row (*auth.FirstAdmins).
type FirstAdminReader interface {
	FirstAdmin(ctx context.Context) (auth.FirstAdminRow, bool, error)
}

// FirstAdminFacts is the first account's row and its given fact
// (*auth.FirstAdmins).
type FirstAdminFacts interface {
	FirstAdminReader
	MarkFirstAdminGiven(ctx context.Context, sub string) error
}

// FirstAdminDeps are a FirstAdmin's collaborators. NewFirstAdmin refuses a
// missing one.
type FirstAdminDeps struct {
	Roles RoleAdder
	Users GrantUsers
	// Access gives app access under the lock the give holds.
	Access LockedGranter
	Facts  FirstAdminFacts
	// Lock is the one accounts lock.
	Lock sync.Locker
}

// FirstAdmin gives the first account its roles: auth.FirstAdminGiver, and
// the move's giver (GiveLocked).
type FirstAdmin struct{ d FirstAdminDeps }

var _ auth.FirstAdminGiver = (*FirstAdmin)(nil)

// NewFirstAdmin checks d and returns a FirstAdmin. It does no I/O.
func NewFirstAdmin(d FirstAdminDeps) (*FirstAdmin, error) {
	if d.Roles == nil || d.Users == nil || d.Access == nil || d.Facts == nil || d.Lock == nil {
		return nil, errors.New("accounts: NewFirstAdmin: a collaborator is nil")
	}
	return &FirstAdmin{d: d}, nil
}

// firstAdminRoles are what the first account is given.
var firstAdminRoles = Designation{ConsoleRole: string(authz.Admin), Roles: []string{string(authz.Admin)}, AppRole: AppAdmin}

// Give takes the accounts lock and runs GiveLocked.
func (f *FirstAdmin) Give(ctx context.Context, sub string) error {
	f.d.Lock.Lock()
	defer f.d.Lock.Unlock()
	return f.GiveLocked(ctx, sub)
}

// GiveLocked is Give for a caller that holds the accounts lock already (the
// move's import). Under it, the first account's row is read again
// (F-1167-13): a row naming another account, or one already given, gives
// nothing and returns nil. Otherwise the roles are given (giveRolesLocked:
// console admin, the confirmed email, app access admin, which ends no
// session on a raise) and the given fact is written last, so a give that
// stops part way runs again at the next callback. It reads no credential
// facts and writes no designation.
func (f *FirstAdmin) GiveLocked(ctx context.Context, sub string) error {
	row, ok, err := f.d.Facts.FirstAdmin(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("accounts: give the first account: %w", err)
	case !ok || row.Sub != sub || row.Given:
		return nil
	}
	// The first account's give names only the built-in Administrator, so
	// the built-in roles (a nil table) answer whether it confirms the email.
	if err := giveRolesLocked(ctx, nil, f.d.Roles, f.d.Users, f.d.Access, sub, firstAdminRoles); err != nil {
		return fmt.Errorf("accounts: give the first account: %w", err)
	}
	if err := f.d.Facts.MarkFirstAdminGiven(ctx, sub); err != nil {
		return fmt.Errorf("accounts: give the first account: %w", err)
	}
	return nil
}
