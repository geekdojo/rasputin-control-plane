package accounts

import "context"

// AppSignIns names the installed apps whose sign-in the Accounts page
// speaks of (geekdojo/geekdojo-brain#1020): the apps that keep their own
// session after Rasputin's ends (C4), and the apps that won't sign a person
// in until their email address is confirmed (C12). Each name is a tile's
// display name, never a person's.
type AppSignIns interface {
	KeepSessions(ctx context.Context) ([]string, error)
	NeedConfirmedEmail(ctx context.Context) ([]string, error)
}

// NoAppSignIns is AppSignIns before any tile declares its sign-in
// (Identity 7.5, geekdojo/geekdojo-brain#1025 and #1029): no app, so no
// sentence names one. It follows NoHook's precedent.
type NoAppSignIns struct{}

// KeepSessions names no app.
func (NoAppSignIns) KeepSessions(context.Context) ([]string, error) { return nil, nil }

// NeedConfirmedEmail names no app.
func (NoAppSignIns) NeedConfirmedEmail(context.Context) ([]string, error) { return nil, nil }
