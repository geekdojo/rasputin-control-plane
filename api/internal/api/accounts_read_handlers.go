package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
)

// The Accounts page's reads (geekdojo/geekdojo-brain#1020, Identity 6.2):
// GET /api/accounts (the people), GET /api/accounts/status (the strip) and
// GET /api/accounts/groups (GIVE ACCESS's groups). Each is AccountsRead,
// control under iam, and so behind the control lock. They return facts;
// the state words are the UI's.

const (
	codeAccountsUnavailable = "accounts_unavailable"
	msgAccountsUnavailable  = "Rasputin can't read the accounts right now. Try again."
	msgAccountsReadNotReady = "The sign-in service isn't set up, so Rasputin can't read the accounts."
)

// AccountsDirectory lists the people (*accounts.Directory).
type AccountsDirectory interface {
	List(ctx context.Context) ([]accounts.PersonRow, error)
}

// AccountGroups is the groups read: each group with its roles and apps, and
// the apps a group can list (*accounts.GroupsView,
// geekdojo/geekdojo-brain#1197).
type AccountGroups interface {
	Page(ctx context.Context) (accounts.GroupsPage, error)
}

// SetAccountsDirectory installs the people list and the groups, under
// keycloak only; until then both routes answer 503 identity_not_ready.
func (s *Server) SetAccountsDirectory(d AccountsDirectory, g AccountGroups) {
	s.accountsDirectory, s.accountGroups = d, g
}

// IdentityStateReader is the identity service's state (*identitystate.Monitor).
type IdentityStateReader interface {
	State(ctx context.Context) (identitystate.State, error)
}

// DoorReader is a sign-in door's up fact by name, home or app (the door
// metrics' DoorUp).
type DoorReader interface {
	DoorUp(ctx context.Context, name string) (bool, error)
}

// AccountsStatusDeps are the strip's collaborators.
type AccountsStatusDeps struct {
	Identity IdentityStateReader
	Doors    DoorReader
	// HomeHost and AppHost are the doors' host names (doors.Table).
	HomeHost, AppHost string
	// Apps names the apps that need a confirmed email (C12).
	Apps accounts.AppSignIns
}

// SetAccountsStatus installs the strip's reads, under keycloak only; until
// then GET /api/accounts/status answers 503 identity_not_ready.
func (s *Server) SetAccountsStatus(d AccountsStatusDeps) {
	if d.Identity == nil || d.Doors == nil || d.Apps == nil {
		return
	}
	s.accountsStatus = &d
}

// statusUnknown is a part of the strip whose read failed.
const statusUnknown = "unknown"

// accountsDoor is one door in the strip.
type accountsDoor struct {
	Name string `json:"name"`
	Host string `json:"host"`
	// State is up, down or unknown.
	State string `json:"state"`
}

// accountsStatus is GET /api/accounts/status's body.
type accountsStatus struct {
	// Identity is the identity service's state, or unknown.
	Identity  string         `json:"identity"`
	Doors     []accountsDoor `json:"doors"`
	EmailApps []string       `json:"emailApps"`
}

// GET /api/accounts — {"people": [PersonRow...]}. A failed read answers 503
// accounts_unavailable with its fixed cause, never a partial list.
func (s *Server) handleAccountsList(w http.ResponseWriter, r *http.Request) {
	if s.accountsDirectory == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsReadNotReady, slog.String("cause", "unwired"))
		return
	}
	rows, err := s.accountsDirectory.List(r.Context())
	if err != nil {
		cause := "list"
		var re *accounts.ReadError
		if errors.As(err, &re) {
			cause = re.Cause
		}
		// The identity error names an account in its path, so only the
		// fixed cause is logged.
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAccountsUnavailable, msgAccountsUnavailable, slog.String("cause", cause))
		return
	}
	writeJSON(w, http.StatusOK, map[string][]accounts.PersonRow{"people": rows})
}

// GET /api/accounts/groups — {"groups": [{id, name, roles?, clients?}...],
// "apps": [{clientId, name, shape}...]}. A failed read answers 503
// accounts_unavailable with its fixed cause, never a page with empty
// clients.
func (s *Server) handleAccountsGroups(w http.ResponseWriter, r *http.Request) {
	if s.accountGroups == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsReadNotReady, slog.String("cause", "unwired"))
		return
	}
	page, err := s.accountGroups.Page(r.Context())
	if err != nil {
		cause := "groups"
		var re *accounts.ReadError
		if errors.As(err, &re) {
			cause = re.Cause
		}
		// Only the fixed cause is logged, never a group or a client.
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAccountsUnavailable, msgAccountsUnavailable, slog.String("cause", cause))
		return
	}
	if page.Groups == nil {
		page.Groups = []accounts.GroupRow{}
	}
	if page.Apps == nil {
		page.Apps = []accounts.GroupAppRow{}
	}
	writeJSON(w, http.StatusOK, page)
}

// GET /api/accounts/status — the identity service's state, each door's host
// and state, and the apps that need a confirmed email. A part whose read
// fails reads unknown, and the answer is still 200; the door metrics already
// log a failed DoorUp.
func (s *Server) handleAccountsStatus(w http.ResponseWriter, r *http.Request) {
	d := s.accountsStatus
	if d == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsReadNotReady, slog.String("cause", "unwired"))
		return
	}
	out := accountsStatus{Identity: statusUnknown, EmailApps: []string{}}
	if st, err := d.Identity.State(r.Context()); err == nil {
		out.Identity = string(st)
	}
	for _, door := range []struct{ name, host string }{{"home", d.HomeHost}, {"app", d.AppHost}} {
		state := statusUnknown
		if up, err := d.Doors.DoorUp(r.Context(), door.name); err == nil {
			state = "down"
			if up {
				state = "up"
			}
		}
		out.Doors = append(out.Doors, accountsDoor{Name: door.name, Host: door.host, State: state})
	}
	if apps, err := d.Apps.NeedConfirmedEmail(r.Context()); err == nil && apps != nil {
		out.EmailApps = apps
	}
	writeJSON(w, http.StatusOK, out)
}
