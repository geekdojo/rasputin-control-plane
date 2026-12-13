package accounts

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// The people list (geekdojo/geekdojo-brain#1020, Identity 6.2): every
// account in the realm as the Accounts page's PEOPLE table and WAITING FOR
// ACCESS list read it. It returns facts only; the page's state words are
// the UI's.

// The normalised sign-in kinds a row's SignIn holds.
const (
	SignInPassword      = "password"
	SignInPasskey       = "passkey"
	SignInOTP           = "otp"
	SignInRecoveryCodes = "recovery_codes"
)

// signInOrder is the order SignIn lists its kinds in.
var signInOrder = []string{SignInPassword, SignInPasskey, SignInOTP, SignInRecoveryCodes}

// signInKind maps an identity-service credential type to its kind.
var signInKind = map[string]string{
	"password":              SignInPassword,
	"webauthn-passwordless": SignInPasskey,
	"webauthn":              SignInPasskey,
	"otp":                   SignInOTP,
	"recovery-authn-codes":  SignInRecoveryCodes,
}

// CodesLowAt is the most recovery codes left at which a row reads CODES
// RUNNING LOW (geekdojo/geekdojo-brain#330's own case).
const CodesLowAt = 2

// CodesLow is the one CODES RUNNING LOW rule (geekdojo/geekdojo-brain#330):
// the account asks for a second step at every sign-in (requireMFA) and holds
// CodesLowAt recovery codes or fewer. Without the setting the codes only
// reset a forgotten password, so a lost device locks nobody out and the
// state would be a false alarm (ADR-0013 (b)).
func CodesLow(requireMFA bool, c *Codes) bool {
	return requireMFA && c != nil && c.Remaining <= CodesLowAt
}

// PersonRow is one account as GET /api/accounts returns it.
type PersonRow struct {
	ID             string   `json:"id"`
	Username       string   `json:"username"`
	DisplayName    string   `json:"displayName"`
	Email          string   `json:"email"`
	EmailConfirmed bool     `json:"emailConfirmed"`
	Enabled        bool     `json:"enabled"`
	Role           string   `json:"role"`
	AppAccess      string   `json:"appAccess"`
	GroupIDs       []string `json:"groupIds"`
	Waiting        bool     `json:"waiting"`
	// Designated is the role or level the account holds once its setup
	// finishes, nil for none.
	Designated *DesignatedRole `json:"designated"`
	Locked     bool            `json:"locked"`
	SignIn     []string        `json:"signIn"`
	// Codes is the recovery codes left, nil when the account holds none.
	Codes    *Codes `json:"codes"`
	CodesLow bool   `json:"codesLow"`
	// LastSignIn is the newest stored sign-in, unix milliseconds, 0 when
	// unknown.
	LastSignIn int64 `json:"lastSignIn"`
}

// DesignatedRole is what a designation gives once setup finishes.
type DesignatedRole struct {
	Role      string `json:"role,omitempty"`
	AppAccess string `json:"appAccess,omitempty"`
	Network   string `json:"network,omitempty"`
}

// Codes is a recovery-codes credential's remaining and total count.
type Codes struct {
	Remaining int `json:"remaining"`
	Total     int `json:"total"`
}

// DirectoryUsers are the reads Directory makes (*Users).
type DirectoryUsers interface {
	Directory(ctx context.Context) ([]Listed, error)
	RolesByAccount(ctx context.Context) (map[string]string, error)
	GroupIDs(ctx context.Context, sub string) ([]string, error)
	CredentialList(ctx context.Context, sub string) ([]Credential, error)
	Locked(ctx context.Context, sub string) (bool, error)
	LastSignIn(ctx context.Context, sub string) (int64, error)
}

// DirectoryDeps are a Directory's collaborators.
type DirectoryDeps struct {
	Users        DirectoryUsers
	Designations DesignationLister
}

// Directory lists the people (geekdojo/geekdojo-brain#1020).
type Directory struct{ d DirectoryDeps }

// NewDirectory checks d and returns a Directory. It does no I/O.
func NewDirectory(d DirectoryDeps) (*Directory, error) {
	if d.Users == nil || d.Designations == nil {
		return nil, errors.New("accounts: NewDirectory: a collaborator is nil")
	}
	return &Directory{d: d}, nil
}

// ReadError is a failed read of the people list. Cause is a fixed word for
// the log (list, roles, designations, groups, locked, credentials or
// events), never an account.
type ReadError struct {
	Cause string
	Err   error
}

func (e *ReadError) Error() string {
	return "accounts: read the people (" + e.Cause + "): " + e.Err.Error()
}

func (e *ReadError) Unwrap() error { return e.Err }

func readErr(cause string, err error) error { return &ReadError{Cause: cause, Err: err} }

// List is every account, sorted by sign-in name. Any read that fails is a
// *ReadError and no list, never a partial one (ERR-CLOSED).
func (d *Directory) List(ctx context.Context) ([]PersonRow, error) {
	all, err := d.d.Users.Directory(ctx)
	if err != nil {
		return nil, readErr("list", err)
	}
	roles, err := d.d.Users.RolesByAccount(ctx)
	if err != nil {
		return nil, readErr("roles", err)
	}
	ds, err := d.d.Designations.List(ctx)
	if err != nil {
		return nil, readErr("designations", err)
	}
	des := make(map[string]Designation, len(ds))
	for _, x := range ds {
		des[x.Sub] = x
	}
	out := make([]PersonRow, 0, len(all))
	for _, a := range all {
		row, err := d.row(ctx, a, roles[a.ID], des)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b PersonRow) int { return cmp.Or(cmp.Compare(a.Username, b.Username), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}

// row is one account's row: its own reads, then the facts.
func (d *Directory) row(ctx context.Context, a Listed, role string, des map[string]Designation) (PersonRow, error) {
	groups, err := d.d.Users.GroupIDs(ctx, a.ID)
	if err != nil {
		return PersonRow{}, readErr("groups", err)
	}
	locked, err := d.d.Users.Locked(ctx, a.ID)
	if err != nil {
		return PersonRow{}, readErr("locked", err)
	}
	creds, err := d.d.Users.CredentialList(ctx, a.ID)
	if err != nil {
		return PersonRow{}, readErr("credentials", err)
	}
	last, err := d.d.Users.LastSignIn(ctx, a.ID)
	if err != nil {
		return PersonRow{}, readErr("events", err)
	}
	x, designated := des[a.ID]
	row := PersonRow{ID: a.ID, Username: a.Username, DisplayName: a.DisplayName, Email: a.Email,
		EmailConfirmed: a.ConfirmedEmail != "" && strings.EqualFold(a.ConfirmedEmail, a.Email), Enabled: a.Enabled,
		Role: role, AppAccess: string(a.AppRole), GroupIDs: groups, Locked: locked, LastSignIn: last,
		Waiting: isWaiting(a.Enabled, role != "", a.AppRole, x.Reason, designated)}
	if row.GroupIDs == nil {
		row.GroupIDs = []string{}
	}
	if designated && x.Reason != ReasonWaiting {
		row.Designated = &DesignatedRole{Role: x.ConsoleRole, AppAccess: string(x.AppRole), Network: x.Network}
	}
	row.SignIn, row.Codes = signInOf(creds)
	row.CodesLow = CodesLow(a.RequireMFA, row.Codes)
	return row, nil
}

// signInOf is the normalised kinds creds hold, in signInOrder, and the
// recovery codes' count, nil when there are none or their data doesn't
// parse.
func signInOf(creds []Credential) ([]string, *Codes) {
	have := map[string]bool{}
	var codes *Codes
	for _, c := range creds {
		k, ok := signInKind[c.Type]
		if !ok {
			continue
		}
		have[k] = true
		if k == SignInRecoveryCodes && codes == nil {
			codes = CodesOf(c.CredentialData)
		}
	}
	out := []string{}
	for _, k := range signInOrder {
		if have[k] {
			out = append(out, k)
		}
	}
	return out, codes
}

// CodesOf reads the recovery-codes credential's data (register row T294).
// The identity service writes the counts from the data object's getters
// (remainingCodes, totalCodes) and reads them through its creator
// (remaining, total), so either spelling is taken. nil when neither parses.
func CodesOf(data string) *Codes {
	var d struct {
		Remaining      *int `json:"remaining"`
		Total          *int `json:"total"`
		RemainingCodes *int `json:"remainingCodes"`
		TotalCodes     *int `json:"totalCodes"`
	}
	if err := json.Unmarshal([]byte(data), &d); err != nil {
		return nil
	}
	rem, tot := cmp.Or(d.RemainingCodes, d.Remaining), cmp.Or(d.TotalCodes, d.Total)
	if rem == nil || tot == nil {
		return nil
	}
	return &Codes{Remaining: *rem, Total: *tot}
}
