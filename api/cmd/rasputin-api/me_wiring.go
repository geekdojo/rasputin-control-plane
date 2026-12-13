package main

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// meWiring is /ws/me's change signal (geekdojo/geekdojo-brain#1022): the
// one hub the auth service's WatchMe reads, and the session store that
// signals it after a role rewrite or an end. main builds it once over the
// console sessions and the app door's account sessions
// (geekdojo/geekdojo-brain#319, F-319-02); the role-change sink and both
// reset returns (consoleSignInWiring), the accounts revoker (wireAccounts'
// console store) and Profile's browser count take the signalling store only
// from here, so every fact that ends a console session ends an account
// session too, and every change reaches an open /ws/me.
type meWiring struct {
	hub *auth.MeEvents
	// console is the signalling store over both session stores: the
	// revoker's console store, the role-change sink's and the reset
	// returns' sessions, and Profile's browser count.
	console *auth.WatchedSessions
}

// wireMe builds the hub and the signalling store over both session
// stores. A nil store is a programming error, which main treats as fatal.
func wireMe(sessions *auth.ConsoleSessions, accounts *auth.AccountSessions) (meWiring, error) {
	hub := auth.NewMeEvents()
	console, err := auth.NewWatchedSessions(sessions, accounts, hub)
	if err != nil {
		return meWiring{}, fmt.Errorf("/ws/me: %w", err)
	}
	return meWiring{hub: hub, console: console}, nil
}

// roleChangeSink is the drain's role-change sink over the signalling
// store, reading the account's roles through roles.
func (m meWiring) roleChangeSink(roles auth.RoleReader, log *slog.Logger) (*auth.RoleChangeSink, error) {
	if m.console == nil {
		return nil, errors.New("/ws/me: the role-change sink has no signalling store")
	}
	return auth.NewRoleChangeSink(m.console, roles, log)
}
