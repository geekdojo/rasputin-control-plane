package main

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// meWiring is /ws/me's change signal (geekdojo/geekdojo-brain#1022): the
// one hub the auth service's WatchMe reads, and the console session store
// that signals it after a role rewrite or an end. main builds it once over
// the console sessions; the role-change sink (consoleSignInWiring) and the
// accounts revoker (wireAccounts' console store) take the signalling store
// only from here, so every console role change reaches an open /ws/me.
type meWiring struct {
	hub *auth.MeEvents
	// console is the signalling store: the revoker's console store and the
	// role-change sink's sessions.
	console *auth.WatchedSessions
}

// wireMe builds the hub and the signalling store over sessions. A nil
// store is a programming error, which main treats as fatal.
func wireMe(sessions *auth.ConsoleSessions) (meWiring, error) {
	hub := auth.NewMeEvents()
	console, err := auth.NewWatchedSessions(sessions, hub)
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
