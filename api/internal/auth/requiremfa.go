package auth

import (
	"context"
	"errors"
)

// The "require a second step" setting (geekdojo/geekdojo-brain#1167): an
// account may turn it on only while it holds a second step (a passkey, a
// security key or an authenticator app) and recovery codes. Turning it on
// with a requirement missing points to the setup that meets it; the
// launcher's add-a-method flow then runs that setup and, at its successful
// end, turns the setting on (RequireMFA.Enable).

// What turning the setting on still needs (Setup.Needs).
const (
	NeedsSecondStep    = "second_step"
	NeedsRecoveryCodes = "recovery_codes"
)

// Setup is what an account lacks before it can require a second step:
// nothing (Needs ""), a second step, or recovery codes, with the methods that
// meet it. It is the one answer the account change request, the launcher and
// the job share (accounts.SetupNeeded decides it).
type Setup struct {
	Needs   string
	Methods []string
}

// Met reports whether nothing is missing.
func (s Setup) Met() bool { return s.Needs == "" }

// Sentence is the sentence a person reads for what is missing (ERR-MESSAGE),
// "" when nothing is.
func (s Setup) Sentence() string {
	switch s.Needs {
	case NeedsSecondStep:
		return "Add a passkey, security key or authenticator app to turn this on."
	case NeedsRecoveryCodes:
		return "Save your recovery codes to turn this on."
	}
	return ""
}

// SetupNeededError is PrepareMethod's refusal of a setup that can't turn the
// setting on: recovery codes asked for from an account holding no second
// step.
type SetupNeededError struct{ Setup Setup }

func (e *SetupNeededError) Error() string {
	return "auth: turning on require a second step needs " + e.Setup.Needs
}

// SetupChecker decides what sub lacks before it can require a second step
// (*accounts.MFASetup): the launcher's consumer-declared view of it.
type SetupChecker interface {
	Check(ctx context.Context, sub string) (Setup, error)
}

// CodesSetup adds, and takes back, the recovery-codes required action a
// second-step setup that turns the setting on runs beside its kc_action
// (*accounts.CodesSetup). Ensure reports whether it added the action.
type CodesSetup interface {
	Ensure(ctx context.Context, sub string) (added bool, err error)
	Remove(ctx context.Context, sub string) error
}

// RequireMFA turns the setting on for p at the end of a setup, at a fresh
// sign-in, and returns where the browser goes: the job's Tasks page
// (*accounts.RequireMFA).
type RequireMFA interface {
	Enable(ctx context.Context, p Principal) (string, error)
}

// FirstAdminGiver gives the cluster's first account its roles
// (*accounts.FirstAdmin).
type FirstAdminGiver interface {
	Give(ctx context.Context, sub string) error
}

// FirstAdminReader reads the first account's row (*FirstAdmins).
type FirstAdminReader interface {
	FirstAdmin(ctx context.Context) (FirstAdminRow, bool, error)
}

// IsSetupNeeded reports whether err is a SetupNeededError, and returns it.
func IsSetupNeeded(err error) (*SetupNeededError, bool) {
	var e *SetupNeededError
	ok := errors.As(err, &e)
	return e, ok
}
