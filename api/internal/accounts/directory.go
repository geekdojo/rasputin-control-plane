package accounts

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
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
	ID             string `json:"id"`
	Username       string `json:"username"`
	DisplayName    string `json:"displayName"`
	Email          string `json:"email"`
	EmailConfirmed bool   `json:"emailConfirmed"`
	Enabled        bool   `json:"enabled"`
	// Role is the person's own role, as OwnRole, kept for the page until
	// geekdojo/geekdojo-brain#1197 reads the fields below.
	Role string `json:"role"`
	// OwnRole is the built-in role among the person's own roles that covers
	// the others (authz.BuiltinCover), "" for none; OwnRoles every own role
	// the role table counts, as a RoleSet, [] for none
	// (geekdojo/geekdojo-brain#1288); EffectiveRoles every role they hold,
	// own and through groups, read through the table (RoleTable.Held), []
	// for none; RoleFrom, for each such role any of their groups carries,
	// those groups' names, sorted, absent when none
	// (geekdojo/geekdojo-brain#1195); Operations what those roles give,
	// self operations included, as GET /api/auth/me lists them.
	OwnRole        string               `json:"ownRole"`
	OwnRoles       []string             `json:"ownRoles"`
	EffectiveRoles []string             `json:"effectiveRoles"`
	RoleFrom       map[string][]string  `json:"roleFrom,omitempty"`
	Operations     []authz.OperationRef `json:"operations"`
	AppAccess      string               `json:"appAccess"`
	GroupIDs       []string             `json:"groupIds"`
	Waiting        bool                 `json:"waiting"`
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

// DesignatedRole is what a designation gives once setup finishes. Role is
// the old column's built-in role; Roles every designated console role,
// built-in and custom (Designation.Roles), omitted when none, which the
// page names (geekdojo/geekdojo-brain#1290).
type DesignatedRole struct {
	Role      string   `json:"role,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	AppAccess string   `json:"appAccess,omitempty"`
}

// Codes is a recovery-codes credential's remaining and total count.
type Codes struct {
	Remaining int `json:"remaining"`
	Total     int `json:"total"`
}

// DirectoryUsers are the reads Directory makes (*Users).
type DirectoryUsers interface {
	Directory(ctx context.Context) ([]Listed, error)
	OwnRolesByAccount(ctx context.Context) (map[string][]string, error)
	RoleGroups(ctx context.Context) ([]Group, error)
	GroupIDs(ctx context.Context, sub string) ([]string, error)
	CredentialList(ctx context.Context, sub string) ([]Credential, error)
	Locked(ctx context.Context, sub string) (bool, error)
	LastSignIn(ctx context.Context, sub string) (int64, error)
}

// DirectoryDeps are a Directory's collaborators.
type DirectoryDeps struct {
	Users        DirectoryUsers
	Designations DesignationLister
	// Roles is the current role table, through which each row's roles and
	// operations are read (geekdojo/geekdojo-brain#1288). Optional: nil
	// reads the built-in roles only, as For does over no table.
	Roles authz.RoleTables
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

// Groups is every group with the console roles it carries: the Accounts
// page's groups read (GET /api/accounts/groups, geekdojo/geekdojo-brain#1195).
func (d *Directory) Groups(ctx context.Context) ([]Group, error) {
	return d.d.Users.RoleGroups(ctx)
}

// ReadError is a failed read of the people list. Cause is a fixed word for
// the log (list, roles, group_roles, designations, groups, locked,
// credentials or events), never an account.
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
	roles, err := d.d.Users.OwnRolesByAccount(ctx)
	if err != nil {
		return nil, readErr("roles", err)
	}
	rgs, err := d.d.Users.RoleGroups(ctx)
	if err != nil {
		return nil, readErr("group_roles", err)
	}
	byID := make(map[string]Group, len(rgs))
	for _, g := range rgs {
		byID[g.ID] = g
	}
	ds, err := d.d.Designations.List(ctx)
	if err != nil {
		return nil, readErr("designations", err)
	}
	des := make(map[string]Designation, len(ds))
	for _, x := range ds {
		des[x.Sub] = x
	}
	t := tableOf(d.d.Roles)
	out := make([]PersonRow, 0, len(all))
	for _, a := range all {
		row, err := d.row(ctx, t, a, roles[a.ID], byID, des)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b PersonRow) int { return cmp.Or(cmp.Compare(a.Username, b.Username), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}

// row is one account's row: its own reads, then the facts, its roles read
// through t. It waits when it holds no console role at all, own or through
// a group, built-in or custom, the same test ConsoleRoleHolders makes
// (F-1195-02, geekdojo/geekdojo-brain#1288), so a passing fault of the
// table never fills the waiting list.
func (d *Directory) row(ctx context.Context, t *authz.RoleTable, a Listed, own []string, byID map[string]Group, des map[string]Designation) (PersonRow, error) {
	groups, err := d.d.Users.GroupIDs(ctx, a.ID)
	if err != nil {
		return PersonRow{}, readErr("groups", err)
	}
	held, from, anyRole := heldThrough(t, own, groups, byID)
	role := authz.BuiltinCover(own)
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
		Role: role, OwnRole: role, OwnRoles: t.Held(own, nil), EffectiveRoles: held, RoleFrom: from,
		Operations: authz.For(authz.Subject{Sub: a.ID, Roles: held, Table: t}).Operations(),
		AppAccess:  string(a.AppRole), GroupIDs: groups, Locked: locked, LastSignIn: last,
		Waiting: isWaiting(a.Enabled, anyRole, a.AppRole, x.Reason, designated)}
	if row.GroupIDs == nil {
		row.GroupIDs = []string{}
	}
	if designated && x.Reason != ReasonWaiting {
		row.Designated = &DesignatedRole{Role: x.ConsoleRole, Roles: slices.Clone(x.Roles), AppAccess: string(x.AppRole)}
	}
	row.SignIn, row.Codes = signInOf(creds)
	row.CodesLow = CodesLow(a.RequireMFA, row.Codes)
	return row, nil
}

// heldThrough is the roles a person holds with own roles own and the
// groups ids, read through t (RoleTable.Held), and for each role a group
// gives them, the names of those groups, sorted; nil when no group gives
// one. RoleFrom reads t too (F-1288-02), so it names only roles the held
// roles hold. anyRole is whether they hold any role at all, own or through
// a group, whether or not t counts it. A group the roles read no longer
// listed gives none.
func heldThrough(t *authz.RoleTable, own []string, ids []string, byID map[string]Group) ([]string, map[string][]string, bool) {
	anyRole := len(own) > 0
	var facts []authz.GroupFacts
	var from map[string][]string
	for _, id := range ids {
		g, ok := byID[id]
		if !ok {
			continue
		}
		anyRole = anyRole || len(g.Roles) > 0
		facts = append(facts, authz.GroupFacts{ID: id, Roles: g.Roles})
		for _, r := range t.Held(nil, []authz.GroupFacts{{Roles: g.Roles}}) {
			if from == nil {
				from = map[string][]string{}
			}
			from[r] = append(from[r], g.Name)
		}
	}
	for _, names := range from {
		slices.Sort(names)
	}
	return t.Held(own, facts), from, anyRole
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
