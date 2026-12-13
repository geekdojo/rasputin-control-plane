package accounts

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The "require a second step" setting (geekdojo/geekdojo-brain#1167): a
// person's own choice, off by default, held in the admin-only attribute
// flows.AttrRequireMFA and written only by accounts.set_require_mfa, a self
// kind run at a fresh sign-in. It can be on only while the account holds a
// second step and recovery codes (P2, P3); while it is on, every sign-in
// asks for a second step (the flows), the last second step and the codes are
// kept (removeCredential), and a password reset needs a second step too.

// KindSetRequireMFA turns the setting on or off.
const KindSetRequireMFA = "accounts.set_require_mfa"

// RequireMFASpec is set_require_mfa's spec.
type RequireMFASpec struct {
	AccountID string `json:"accountId"`
	On        bool   `json:"on"`
}

// The methods setup_needed names (auth.Method's values).
const (
	methodPasskey          = string(auth.MethodPasskey)
	methodSecurityKey      = string(auth.MethodSecurityKey)
	methodAuthenticatorApp = string(auth.MethodAuthenticatorApp)
	methodRecoveryCodes    = string(auth.MethodRecoveryCodes)
)

// SetupNeeded is what an account holding credentials of types lacks before
// it can require a second step: a second step first (a passkey, security key
// or authenticator app; recovery codes never count), then recovery codes.
// An authenticator app is offered only while clockSynced holds (#1150). The
// request, the launcher's check and the job all decide through it.
func SetupNeeded(types []string, clockSynced bool) auth.Setup {
	if !slices.ContainsFunc(types, markers.IsSecondStep) {
		methods := []string{methodPasskey, methodSecurityKey}
		if clockSynced {
			methods = append(methods, methodAuthenticatorApp)
		}
		return auth.Setup{Needs: auth.NeedsSecondStep, Methods: methods}
	}
	if !slices.Contains(types, markers.TypeRecoveryCodes) {
		return auth.Setup{Needs: auth.NeedsRecoveryCodes, Methods: []string{methodRecoveryCodes}}
	}
	return auth.Setup{}
}

// CredentialReader reads the types of an account's credentials (*Users).
type CredentialReader interface {
	Credentials(ctx context.Context, sub string) ([]string, error)
}

// MFASetup is auth.SetupChecker: what an account lacks before it can
// require a second step, read now.
type MFASetup struct {
	creds CredentialReader
	clock auth.ClockFact
}

var _ auth.SetupChecker = (*MFASetup)(nil)

// NewMFASetup returns the checker. It refuses a nil collaborator.
func NewMFASetup(creds CredentialReader, clock auth.ClockFact) (*MFASetup, error) {
	if creds == nil || clock == nil {
		return nil, errors.New("accounts: NewMFASetup: a collaborator is nil")
	}
	return &MFASetup{creds: creds, clock: clock}, nil
}

// Check reads sub's credentials and decides SetupNeeded. A read error is an
// error, never a verdict (ERR-CLOSED).
func (m *MFASetup) Check(ctx context.Context, sub string) (auth.Setup, error) {
	types, err := m.creds.Credentials(ctx, sub)
	if err != nil {
		return auth.Setup{}, err
	}
	return SetupNeeded(types, m.clock.Synced(ctx)), nil
}

// CodesUsers is the account calls CodesSetup makes (*Users).
type CodesUsers interface {
	Read(ctx context.Context, sub string) (Person, error)
	Credentials(ctx context.Context, sub string) ([]string, error)
	AddRequiredAction(ctx context.Context, sub, action string) error
	RemoveRequiredAction(ctx context.Context, sub, action string) error
}

// CodesSetup is auth.CodesSetup: the recovery-codes required action a
// second-step setup that turns the setting on runs beside its kc_action, so
// the same sign-in saves codes (F-1167-27). Both calls take the one accounts
// lock, because a required action is written with the whole account.
type CodesSetup struct {
	users CodesUsers
	lock  sync.Locker
}

var _ auth.CodesSetup = (*CodesSetup)(nil)

// NewCodesSetup returns the CodesSetup. It refuses a nil collaborator.
func NewCodesSetup(users CodesUsers, lock sync.Locker) (*CodesSetup, error) {
	if users == nil || lock == nil {
		return nil, errors.New("accounts: NewCodesSetup: a collaborator is nil")
	}
	return &CodesSetup{users: users, lock: lock}, nil
}

// Ensure adds the recovery-codes action to sub unless it holds codes or the
// action is already pending, and reports whether it added it. An error adds
// nothing it reports.
func (c *CodesSetup) Ensure(ctx context.Context, sub string) (bool, error) {
	c.lock.Lock()
	defer c.lock.Unlock()
	types, err := c.users.Credentials(ctx, sub)
	if err != nil {
		return false, err
	}
	if slices.Contains(types, markers.TypeRecoveryCodes) {
		return false, nil
	}
	p, err := c.users.Read(ctx, sub)
	if err != nil {
		return false, err
	}
	if slices.Contains(p.RequiredActions, flows.ActionRecoveryCodes) {
		return false, nil
	}
	if err := c.users.AddRequiredAction(ctx, sub, flows.ActionRecoveryCodes); err != nil {
		return false, err
	}
	return true, nil
}

// Remove takes the recovery-codes action off sub, for a setup that ended
// without turning the setting on.
func (c *CodesSetup) Remove(ctx context.Context, sub string) error {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.users.RemoveRequiredAction(ctx, sub, flows.ActionRecoveryCodes)
}

// RequireMFA is auth.RequireMFA: at a setup's successful end, the setting's
// job submitted as the person, marked fresh, through the fresh-sign-in
// action every fresh-gated kind uses (F-1167-30).
type RequireMFA struct{ action *FreshAction }

var _ auth.RequireMFA = (*RequireMFA)(nil)

// NewRequireMFA returns RequireMFA over action. It refuses a nil one.
func NewRequireMFA(action *FreshAction) (*RequireMFA, error) {
	if action == nil {
		return nil, errors.New("accounts: NewRequireMFA: action is nil")
	}
	return &RequireMFA{action: action}, nil
}

// Enable submits set_require_mfa {on: true} for p's own account and returns
// the page the person set it up from (auth.ProfilePath of the session's
// kind): Profile, or "Your account" at the app door
// (geekdojo/geekdojo-brain#319).
func (r *RequireMFA) Enable(ctx context.Context, p auth.Principal) (string, error) {
	return r.action.Run(ctx, p, &FreshPayload{Changes: []FreshChange{{Kind: KindSetRequireMFA, Spec: RequireMFASpec{AccountID: p.Sub, On: true}}},
		Return: auth.ProfilePath(p.Session.Kind)})
}

// The setting job's outcomes and sentences (ERR-MESSAGE).
const (
	outcomeUnchanged = "unchanged"
	// codeSetupIncomplete is the refusal of turning the setting on while a
	// requirement is missing (F-1167-32).
	codeSetupIncomplete = "setup_incomplete"

	sentenceSetupNoSecondStep = "Require a second step wasn't turned on, because this account holds no passkey, security key or authenticator app. Add one, then turn the setting on again."
	sentenceSetupNoCodes      = "Require a second step wasn't turned on, because this account has no recovery codes. Save them, then turn the setting on again."
)

// setupIncomplete is the sentence for what s still needs.
func setupIncomplete(s auth.Setup) string {
	if s.Needs == auth.NeedsRecoveryCodes {
		return sentenceSetupNoCodes
	}
	return sentenceSetupNoSecondStep
}

// setRequireMFA is set_require_mfa's change, under the accounts lock, after
// the fresh mark was taken (authorize). On: the credentials are read again
// here, so a second step removed since the setup ends setup_incomplete with
// nothing written; otherwise the setting is written, unless already on, and
// the markers follow it (BeforeRequire). Off: the setting is removed, unless
// already off, and the markers recomputed (AfterRemoval). A marker failure
// fails the job; a re-run completes it.
func (c *Changes) setRequireMFA(ctx context.Context, sc *jobs.StepCtx, spec changeSpec) (map[string]any, error) {
	sub := spec.AccountID
	p, err := c.d.Users.Read(ctx, sub)
	if err != nil {
		return nil, failStep(StepChange, sentenceCheck, err)
	}
	out := outcomeChanged
	if spec.On {
		creds, err := c.d.Users.CredentialList(ctx, sub)
		if err != nil {
			return nil, failStep(StepChange, sentenceCheck, err)
		}
		types := make([]string, 0, len(creds))
		for _, cr := range creds {
			types = append(types, cr.Type)
		}
		if s := SetupNeeded(types, true); !s.Met() {
			return nil, refusal(StepChange, codeSetupIncomplete, setupIncomplete(s))
		}
		if p.RequireMFA {
			out = outcomeUnchanged
		} else if err := c.d.Users.SetRequireMFA(ctx, sub, true); err != nil {
			return nil, written(err)
		}
		if err := c.d.Markers.BeforeRequire(ctx, sub); err != nil {
			return nil, failStep(StepChange, sentenceMarkers, err)
		}
	} else {
		if !p.RequireMFA {
			out = outcomeUnchanged
		} else if err := c.d.Users.SetRequireMFA(ctx, sub, false); err != nil {
			return nil, written(err)
		}
		if err := c.d.Markers.AfterRemoval(ctx, sub); err != nil {
			return nil, failStep(StepChange, sentenceMarkers, err)
		}
	}
	jobs.LogStep(c.log, sc, slog.LevelInfo, "require a second step: "+out, "event", "accounts.require_mfa.set", "on", spec.On, "outcome", out)
	return map[string]any{"outcome": out, "on": spec.On}, nil
}
