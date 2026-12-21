// Package profile is a person's own account as Profile reads and changes it
// (geekdojo/geekdojo-brain#319): the account's names and settings, its
// sign-in methods, and the changes a person makes to them. Every read and
// change is of the caller's own account, taken from the caller's
// auth.Principal alone; nothing here takes an account id from a request.
package profile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
)

// AccountReader reads an account (*accounts.Users).
type AccountReader interface {
	Read(ctx context.Context, sub string) (accounts.Person, error)
}

// CredentialLister lists an account's credentials, each with its id
// (*accounts.Users).
type CredentialLister interface {
	CredentialList(ctx context.Context, sub string) ([]accounts.Credential, error)
}

// UserHistory reads a person's newest stored user events (*events.History).
type UserHistory interface {
	ForUser(ctx context.Context, sub string, types []string, limit int) ([]events.UserEvent, error)
}

// SessionCounter counts an account's live sessions, console and account
// (*auth.WatchedSessions).
type SessionCounter interface {
	CountBySub(ctx context.Context, sub string) (int, error)
}

// DoorOf is the door a client belongs to; false for a client no door
// serves (the composition root's door table).
type DoorOf func(clientID string) (flows.Door, bool)

// Deps are a Reader's collaborators. New refuses a missing one.
type Deps struct {
	Accounts    AccountReader
	Credentials CredentialLister
	History     UserHistory
	DoorOf      DoorOf
	Sessions    SessionCounter
	// Clock is the api's clock-sync fact: an authenticator app is offered
	// only while it holds.
	Clock auth.ClockFact
	// AppDoor is "Your account" at the app door,
	// https://signin.<cid>.internal/account, or "" without a door table
	// (geekdojo/geekdojo-brain#319): Profile links ADD A PASSKEY FOR APPS
	// to it.
	AppDoor string
	Log     *slog.Logger
}

// Reader reads the caller's own account for Profile.
type Reader struct {
	d   Deps
	log *slog.Logger
}

// New checks d and returns a Reader. It does no I/O.
func New(d Deps) (*Reader, error) {
	if d.Accounts == nil || d.Credentials == nil || d.History == nil || d.DoorOf == nil || d.Sessions == nil || d.Clock == nil ||
		d.Log == nil {
		return nil, errors.New("profile: New: a collaborator is nil")
	}
	return &Reader{d: d, log: d.Log.With("component", "profile")}, nil
}

// ReadError is a read Profile could not make. Cause is a fixed word for the
// log, never the upstream error's text, which names the account.
type ReadError struct {
	Cause string
	Err   error
}

func (e *ReadError) Error() string { return "profile: read " + e.Cause + ": " + e.Err.Error() }

func (e *ReadError) Unwrap() error { return e.Err }

// Account is YOUR ACCOUNT: the sign-in name, the display name, the email
// (shown, never changed here), the "require a second step" setting, whether
// the clock is set, how many browsers are signed in, and "Your account" at
// the app door (null without a door table).
type Account struct {
	Name        string  `json:"name"`
	DisplayName string  `json:"displayName"`
	Email       string  `json:"email"`
	RequireMFA  bool    `json:"requireMFA"`
	ClockSet    bool    `json:"clockSet"`
	Browsers    int     `json:"browsers"`
	AppDoor     *string `json:"appDoor"`
}

// Account reads p's own account. A read that fails is a *ReadError.
func (r *Reader) Account(ctx context.Context, p auth.Principal) (Account, error) {
	person, err := r.d.Accounts.Read(ctx, p.Sub)
	if err != nil {
		return Account{}, &ReadError{Cause: "account", Err: err}
	}
	n, err := r.d.Sessions.CountBySub(ctx, p.Sub)
	if err != nil {
		return Account{}, &ReadError{Cause: "sessions", Err: err}
	}
	a := Account{Name: person.Username, DisplayName: person.DisplayName, Email: person.Email, RequireMFA: person.RequireMFA,
		ClockSet: r.d.Clock.Synced(ctx), Browsers: n}
	if r.d.AppDoor != "" {
		door := r.d.AppDoor
		a.AppDoor = &door
	}
	return a, nil
}

// The kinds of sign-in method Profile lists.
const (
	KindPassword         = "password"
	KindPasskey          = "passkey"
	KindSecurityKey      = "security_key"
	KindAuthenticatorApp = "authenticator_app"
	KindRecoveryCodes    = "recovery_codes"
)

// KindOf maps an identity-service credential type to its vendor-neutral
// kind; a type not here is not listed. The audit record's session events
// record the same kind (geekdojo/geekdojo-brain#323).
var KindOf = map[string]string{
	"password":                KindPassword,
	markers.TypePasswordless:  KindPasskey,
	markers.TypeWebAuthn:      KindSecurityKey,
	markers.TypeOTP:           KindAuthenticatorApp,
	markers.TypeRecoveryCodes: KindRecoveryCodes,
}

// Where a passkey or security key works: the door it was made at.
const (
	WhereHome    = "home"
	WhereApp     = "app"
	WhereUnknown = "unknown"
)

// Credential is one sign-in method. Where is set only for a passkey or a
// security key, and only when the history was read; UsedAt likewise, and
// only when a sign-in used it. Remaining and Total are the recovery codes'
// counts, when their data parses, and Low whether they are running low.
// Removable and RemoveRefusal are the
// removal Job's own rule (accounts.RemoveRefusal). The credential's data is
// never here.
type Credential struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	CreatedAt int64  `json:"createdAt"`
	Where     string `json:"where,omitempty"`
	UsedAt    *int64 `json:"usedAt,omitempty"`
	Remaining *int   `json:"remaining,omitempty"`
	Total     *int   `json:"total,omitempty"`
	// Low is set on the recovery codes alone, while they are running low on
	// an account that asks for a second step at every sign-in
	// (accounts.CodesLow, geekdojo/geekdojo-brain#330).
	Low           bool   `json:"low,omitempty"`
	Removable     bool   `json:"removable"`
	RemoveRefusal string `json:"removeRefusal,omitempty"`
}

// historyMax is how many of the person's newest sign-ins and credential
// events are read for "where it works" and "used".
const historyMax = 100

// The user events the history reads.
const (
	eventLogin            = "LOGIN"
	eventUpdateCredential = "UPDATE_CREDENTIAL"
)

// Credentials reads p's own sign-in methods, in the identity service's
// order, leaving out a type Profile does not list. A failed account or
// credential read is a *ReadError. A failed history read leaves Where and
// UsedAt out, and writes one WARN; it fails nothing.
func (r *Reader) Credentials(ctx context.Context, p auth.Principal) ([]Credential, error) {
	person, err := r.d.Accounts.Read(ctx, p.Sub)
	if err != nil {
		return nil, &ReadError{Cause: "account", Err: err}
	}
	creds, err := r.d.Credentials.CredentialList(ctx, p.Sub)
	if err != nil {
		return nil, &ReadError{Cause: "credentials", Err: err}
	}
	out := make([]Credential, 0, len(creds))
	// raw is each listed credential's raw WebAuthn id, by its place in out;
	// "" for a credential that is not a passkey or security key, or whose
	// data does not parse.
	raw := make([]string, 0, len(creds))
	webauthn := false
	for _, c := range creds {
		kind, ok := KindOf[c.Type]
		if !ok {
			continue
		}
		v := Credential{ID: c.ID, Kind: kind, Label: c.UserLabel, CreatedAt: c.CreatedDate}
		if kind == KindRecoveryCodes {
			if codes := accounts.CodesOf(c.CredentialData); codes != nil {
				v.Remaining, v.Total = &codes.Remaining, &codes.Total
				v.Low = accounts.CodesLow(person.RequireMFA, codes)
			}
		}
		code, sentence := accounts.RemoveRefusal(c.Type, creds, person.RequireMFA)
		v.Removable, v.RemoveRefusal = code == "", sentence
		id := ""
		if kind == KindPasskey || kind == KindSecurityKey {
			webauthn = true
			id = storedWebAuthnID(c.CredentialData)
		}
		out = append(out, v)
		raw = append(raw, id)
	}
	if webauthn {
		r.history(ctx, p.Sub, out, raw)
	}
	return out, nil
}

// storedWebAuthnID is the raw WebAuthn credential id a passkey's or security
// key's credentialData holds in credentialId, standard base64
// (WebAuthnCredentialProvider.java:131), as a string of its bytes; "" when
// the data does not parse. The id is matched, never logged or sent.
func storedWebAuthnID(data string) string {
	var d struct {
		CredentialID string `json:"credentialId"`
	}
	if json.Unmarshal([]byte(data), &d) != nil {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(d.CredentialID)
	if err != nil {
		return ""
	}
	return string(b)
}

// eventWebAuthnID is an event's public_key_credential_id, base64url with or
// without its padding, as a string of its bytes; "" when it does not decode.
func eventWebAuthnID(id string) string {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(id, "="))
	if err != nil {
		return ""
	}
	return string(b)
}

// history sets each passkey's and security key's Where, from the newest
// registration event whose WebAuthn id is the credential's, and its UsedAt,
// from the newest successful WebAuthn sign-in whose WebAuthn id is the
// credential's. The LOGIN that ends a sign-in in which a passkey was
// registered carries the new passkey's id but is not a WebAuthn sign-in
// (UserEvent.WebAuthnSignIn), so it is never a use.
// raw is each credential's raw WebAuthn id, by its place in out. A passkey
// or security key no event matches is unknown and never used.
func (r *Reader) history(ctx context.Context, sub string, out []Credential, raw []string) {
	evs, err := r.d.History.ForUser(ctx, sub, []string{eventLogin, eventUpdateCredential}, historyMax)
	if err != nil {
		// The error names the account in its path, so only its kind is
		// logged.
		r.log.LogAttrs(ctx, slog.LevelWarn, "A person's sign-in history could not be read, so where each passkey works and when it was used are left out.",
			slog.String("event", "profile.history_unread"), slog.String("kind", accounts.ErrKind(err)))
		return
	}
	registered := map[string]events.UserEvent{}
	used := map[string]int64{}
	for _, e := range evs {
		id := eventWebAuthnID(e.PublicKeyCredentialID)
		if id == "" || e.Error != "" {
			continue
		}
		ms := e.Time.UnixMilli()
		switch e.Type {
		case eventUpdateCredential:
			if prev, ok := registered[id]; !ok || e.Time.After(prev.Time) {
				registered[id] = e
			}
		case eventLogin:
			if e.WebAuthnSignIn {
				used[id] = max(used[id], ms)
			}
		}
	}
	for i := range out {
		c := &out[i]
		if c.Kind != KindPasskey && c.Kind != KindSecurityKey {
			continue
		}
		c.Where = WhereUnknown
		if raw[i] == "" {
			continue
		}
		if e, ok := registered[raw[i]]; ok {
			c.Where = r.where(e.ClientID)
		}
		if ms, ok := used[raw[i]]; ok {
			c.UsedAt = &ms
		}
	}
}

// where is the door clientID belongs to, as Profile names it.
func (r *Reader) where(clientID string) string {
	door, ok := r.d.DoorOf(clientID)
	switch {
	case ok && door == flows.DoorHome:
		return WhereHome
	case ok && door == flows.DoorApp:
		return WhereApp
	}
	return WhereUnknown
}

// errorf wraps err with what was being done; it is the one shape a Changes
// failure takes.
func errorf(what string, err error) error { return fmt.Errorf("profile: %s: %w", what, err) }
