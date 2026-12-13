package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// A signed-in person adds a sign-in method to their own account
// (geekdojo/geekdojo-brain#1150, Identity 4.16): each is one of Keycloak's
// application-initiated actions, run in a fresh sign-in at the home door
// (prompt=login) that carries a single kc_action. The api issues the
// action under the sign-in's state, and the doors forward a kc_action only
// when this sign-in issued it (Issued), once.

// Method is a sign-in method a person may add to their own account.
type Method string

// The five methods, and nothing else: no credential removal. The password
// method changes the account's password (geekdojo/geekdojo-brain#319).
const (
	MethodPassword         Method = "password"
	MethodPasskey          Method = "passkey"
	MethodSecurityKey      Method = "security_key"
	MethodAuthenticatorApp Method = "authenticator_app"
	MethodRecoveryCodes    Method = "recovery_codes"
)

// Where a person manages their own account (geekdojo/geekdojo-brain#319):
// the console's Profile page, and "Your account" at the app door.
const (
	ConsoleProfilePath = "/profile"
	AccountPath        = "/account"
)

// ProfilePath is where a person's own change lands after its fresh sign-in:
// the page of the session's kind it was started from, Profile for a
// console session and "Your account" for an account session.
func ProfilePath(k SessionKind) string {
	if k.Account() {
		return AccountPath
	}
	return ConsoleProfilePath
}

// methodSpec is a method's action kind (the fresh sign-in's
// ?action=<kind>) and the Keycloak required action it runs.
type methodSpec struct {
	kind     string
	kcAction string
}

// methods is the closed set: each method, its kind and its action.
var methods = map[Method]methodSpec{
	MethodPassword:         {kind: "change_password", kcAction: flows.ActionUpdatePassword},
	MethodPasskey:          {kind: "add_passkey", kcAction: flows.ActionPasskeyRegister},
	MethodSecurityKey:      {kind: "add_security_key", kcAction: flows.ActionSecurityKey},
	MethodAuthenticatorApp: {kind: "add_authenticator_app", kcAction: flows.ActionConfigureTOTP},
	MethodRecoveryCodes:    {kind: "add_recovery_codes", kcAction: flows.ActionRecoveryCodes},
}

// methodKind reports whether kind is a method's action kind.
func methodKind(kind string) bool {
	for _, m := range methods {
		if m.kind == kind {
			return true
		}
	}
	return false
}

var (
	// ErrUnknownMethod is ParseMethod's refusal of anything but the five
	// methods' exact names.
	ErrUnknownMethod = errors.New("auth: no such sign-in method")
	// ErrClockNotSet is PrepareMethod's refusal of an authenticator app while
	// the api's clock-sync fact does not hold: its codes depend on the clock.
	ErrClockNotSet = errors.New("auth: the clock is not set, so an authenticator app cannot be added")
	// ErrNotSecondStep is PrepareMethod's refusal of requireMFA with the
	// password: a password is never the second step.
	ErrNotSecondStep = errors.New("auth: the password cannot set up a second step")
)

// ParseMethod is the method named s, matched exactly and case-sensitively,
// or ErrUnknownMethod.
func ParseMethod(s string) (Method, error) {
	if _, ok := methods[Method(s)]; !ok {
		return "", ErrUnknownMethod
	}
	return Method(s), nil
}

// ClockFact is the api's clock-sync fact (the composition root's
// clockSyncFact): an authenticator app is offered only while it holds.
type ClockFact interface {
	Synced(ctx context.Context) bool
}

// PrepareMethod holds the fresh sign-in that adds m to the account r is
// signed in as, under the browser's pending cookie (replacing any record
// there), and returns where the browser goes to start it:
// GET /api/auth/signin?action=<kind>. The person comes only from r's
// principal. It refuses with ErrNoAction without a signed-in person or with
// the pending cookie twice, ErrClockNotSet for an authenticator app while
// the clock fact does not hold, ErrNotSecondStep for the password with
// requireMFA, and an error when no random values could be read.
//
// With requireMFA, the setup also turns on the account's "require a second
// step" setting at its successful end (geekdojo/geekdojo-brain#1167): for a
// second step, the recovery-codes required action is added when the account
// holds no codes (CodesSetup.Ensure), so the same sign-in saves them; recovery
// codes asked for by an account holding no second step are refused with a
// *SetupNeededError, and nothing is held.
func (s *SignIn) PrepareMethod(w http.ResponseWriter, r *http.Request, m Method, requireMFA bool) (string, error) {
	spec, ok := methods[m]
	if !ok {
		return "", ErrUnknownMethod
	}
	p, ok := PrincipalFrom(r.Context())
	if !ok || p.Sub == "" {
		return "", ErrNoAction
	}
	ctx := r.Context()
	if requireMFA && m == MethodPassword {
		return "", ErrNotSecondStep
	}
	if m == MethodAuthenticatorApp && !s.d.Clock.Synced(ctx) {
		return "", ErrClockNotSet
	}
	action := &pendingAction{kind: spec.kind, method: m, kcAction: spec.kcAction, requireMFA: requireMFA}
	if requireMFA {
		if m == MethodRecoveryCodes {
			setup, err := s.d.Setup.Check(ctx, p.Sub)
			switch {
			case err != nil:
				return "", fmt.Errorf("auth: read what the account holds: %w", err)
			case setup.Needs == NeedsSecondStep:
				return "", &SetupNeededError{Setup: setup}
			}
		} else {
			added, err := s.d.CodesSetup.Ensure(ctx, p.Sub)
			if err != nil {
				return "", fmt.Errorf("auth: ask for recovery codes: %w", err)
			}
			action.addedCodes = added
		}
	}
	next, err := s.prepare(w, r, spec.kind, action)
	if err != nil && action.addedCodes {
		s.takeCodesBack(ctx, p.Sub)
	}
	return next, err
}

// takeCodesBack removes the recovery-codes required action PrepareMethod
// added, for a setup that won't turn the setting on. A failure is logged and
// handled: the action asks for codes at the next sign-in, which locks no one
// out.
func (s *SignIn) takeCodesBack(ctx context.Context, sub string) {
	if err := s.d.CodesSetup.Remove(ctx, sub); err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "The recovery-codes step added for a setup was left on the account; it asks for codes at the next sign-in.",
			slog.String("event", "require_mfa.codes_action_left"), slog.String("sub", sub), slog.String("kind", kindOf(err)))
	}
}

// Issued answers the doors whether this sign-in issued the kc_action in a:
// only for its own client (rasputin-console or rasputin-account), only under the state of a begun, unexpired
// sign-in that carries exactly that action, and only once. CONFIGURE_TOTP
// is forwarded only while the clock fact holds, read afresh. Anything else
// is false. It never returns an error.
func (s *SignIn) Issued(ctx context.Context, a policy.ActionRequest) (bool, error) {
	if a.Client != s.d.ClientID || a.State == "" || a.Action == "" {
		return false, nil
	}
	if a.Action == flows.ActionConfigureTOTP && !s.d.Clock.Synced(ctx) {
		return false, nil
	}
	return s.pending.forward(a.State, a.Action), nil
}

// methodReturn is a method's return once the same person signed in again:
// it mints no session, and kc_action_status picks the sentence. The status
// grants nothing: the facts are re-read by the observer, which Complete
// tells of every verified return.
//
// A setup that turns on "require a second step" (requireMFA) submits the
// setting's job at a success, as p, and sends the browser to it; the job
// re-reads what the account holds before it writes anything
// (geekdojo/geekdojo-brain#1167). A cancelled or failed one takes back the
// recovery-codes action PrepareMethod added.
func (s *SignIn) methodReturn(ctx context.Context, rec *pendingSignin, p Principal, q map[string][]string) CallbackResult {
	land := s.d.Landing
	outcome, level, loc := "error", slog.LevelWarn, land.Failed
	if st := q["kc_action_status"]; len(st) == 1 {
		switch st[0] {
		case "success":
			outcome, level, loc = "success", slog.LevelInfo, land.MethodDone
		case "cancelled":
			outcome, level, loc = "cancelled", slog.LevelInfo, land.Cancelled
		}
	}
	attrs := []slog.Attr{slog.String("event", "signin.method_returned"), slog.String("method", string(rec.action.method)),
		slog.String("outcome", outcome), slog.String("sub", p.Sub)}
	if rec.action.requireMFA {
		attrs = append(attrs, slog.Bool("require_mfa", true))
	}
	s.log.LogAttrs(ctx, level, "A person came back from adding a sign-in method.", attrs...)
	if !rec.action.requireMFA {
		return CallbackResult{Status: http.StatusSeeOther, Location: loc}
	}
	if outcome != "success" {
		if rec.action.addedCodes {
			s.takeCodesBack(ctx, p.Sub)
		}
		return CallbackResult{Status: http.StatusSeeOther, Location: loc}
	}
	next, err := s.d.RequireMFA.Enable(ctx, p)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "Require a second step could not be turned on after its setup.",
			slog.String("event", "require_mfa.enable_failed"), slog.String("sub", p.Sub), slog.String("kind", kindOf(err)))
		return CallbackResult{Status: http.StatusSeeOther, Location: land.Failed}
	}
	return CallbackResult{Status: http.StatusSeeOther, Location: next}
}

// IssuedSet is the doors' issued-action set over every sign-in the api runs
// (geekdojo/geekdojo-brain#319): a kc_action is asked of the sign-in whose
// client the authorization request names, and of no other, so the console's
// actions are honoured only for rasputin-console and the account's only for
// rasputin-account.
type IssuedSet struct{ byClient map[string]*SignIn }

// NewIssuedSet is the set over sis. It refuses none, a nil one, or two for
// one client.
func NewIssuedSet(sis ...*SignIn) (*IssuedSet, error) {
	if len(sis) == 0 {
		return nil, errors.New("auth: NewIssuedSet: no sign-in")
	}
	by := make(map[string]*SignIn, len(sis))
	for _, si := range sis {
		if si == nil {
			return nil, errNilDep("NewIssuedSet")
		}
		if _, dup := by[si.d.ClientID]; dup {
			return nil, errors.New("auth: NewIssuedSet: two sign-ins for " + si.d.ClientID)
		}
		by[si.d.ClientID] = si
	}
	return &IssuedSet{byClient: by}, nil
}

// Issued is Issued on the sign-in of a's client; false for any other
// client. It never returns an error.
func (i *IssuedSet) Issued(ctx context.Context, a policy.ActionRequest) (bool, error) {
	si, ok := i.byClient[a.Client]
	if !ok {
		return false, nil
	}
	return si.Issued(ctx, a)
}
