package radius

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// A person's network credentials (geekdojo/geekdojo-brain#1044, Identity
// 9.3). A request is decided before anything is held (CheckPassword,
// CheckIssue); the sign-in holds its values through a fresh sign-in
// (auth.SignIn.PrepareAction); the action submits the self job when the
// person comes back, its values held beside the job and its fresh mark set;
// and the job decides again under the accounts lock (credjobs.go).

// importPasswordMinChars is the shortest import password a device file is
// encrypted under (F-1044-05, ruled by Bryce on 2026-12-21: 8 characters;
// one constant).
const importPasswordMinChars = 8

// maxDeviceNameChars is the longest device name.
const maxDeviceNameChars = 64

// The refusal codes a request answers with.
const (
	// CodePasswordRefused is a network password the rules refuse.
	CodePasswordRefused = "network_password_refused"
	// CodeNotPermitted is a person whose grants, or RADIUS's state, do not
	// allow the request.
	CodeNotPermitted = "not_permitted"
	// CodeInvalid is a request whose platform, name or import password is
	// not valid.
	CodeInvalid = "invalid_request"
)

// The input refusals' sentences (ERR-MESSAGE).
const (
	sentenceDeviceName     = "A device name must be 1 to 64 characters, with no control characters."
	sentenceImportPassword = "An import password must be at least 8 characters."
	sentencePlatform       = "Choose apple, windows or linux as the device's platform."
)

// Refused is a request refused before anything is held: its code and the
// sentence a person reads.
type Refused struct{ Code, Sentence string }

func (e *Refused) Error() string { return "radius: the request is refused: " + e.Code }

// ErrCheckUnavailable wraps a read a request needed and could not make: the
// account or RADIUS's state. The request is refused (ERR-CLOSED).
var ErrCheckUnavailable = errors.New("radius: the request could not be checked")

// credAccounts reads an account (*KeycloakAccounts).
type credAccounts interface {
	ByID(ctx context.Context, id string) (NetworkAccount, error)
}

// credUsers writes an account's network attributes (*accounts.Users).
type credUsers interface {
	SetNetworkVerifier(ctx context.Context, sub string, v secret.Value) error
	EditNetworkDevices(ctx context.Context, sub string, edit func([]string) []string) error
	ClearNetworkVerifier(ctx context.Context, sub string) error
}

// credState reads RADIUS's state and forgets a cleared password (*Store).
type credState interface {
	Get(ctx context.Context) (State, error)
	ForgetCleared(ctx context.Context, accountID string) error
}

// credRunner submits a person's job (*jobs.Runner).
type credRunner interface {
	SubmitFor(ctx context.Context, by authz.Submitter, kind string, spec any, prepare func(jobID string) error) (*jobs.Job, error)
}

// freshMarks are the fresh sign-in marks (*accounts.Fresh), the same one
// the account changes' fresh action sets.
type freshMarks interface {
	Mark(jobID string)
	Take(jobID string) bool
	Drop(jobID string)
}

// CredentialDeps are the credentials' collaborators, from the composition
// root.
type CredentialDeps struct {
	Accounts credAccounts
	Users    credUsers
	// Lock is the one accounts lock every account write is made under.
	Lock  sync.Locker
	State credState
	// Deny is the shipped deny list.
	Deny DenyChecker
	// TrustDir holds the network-access CA; CADeps date and log its leaves.
	TrustDir string
	CADeps   tlsca.Deps
	// ControlplaneCA issues the RADIUS server's leaf: a device's anchor.
	ControlplaneCA *tlsca.CA
	ClusterID      string
	Runner         credRunner
	Fresh          freshMarks
	Downloads      *Downloads
	// SignOff ends the sessions a revoked certificate or a cleared network
	// password opened (geekdojo/geekdojo-brain#1046).
	SignOff signOffer
	// Rand draws keys, ids, salts and the file's encryption; Now dates the
	// device records.
	Rand io.Reader
	Now  func() time.Time
	Log  *slog.Logger
}

// Credentials is the network credentials' service: the requests, the two
// fresh-sign-in actions and the four workflows.
type Credentials struct {
	d     CredentialDeps
	holds *holds
	log   *slog.Logger
}

// NewCredentials checks d and returns the service. It does no I/O.
func NewCredentials(d CredentialDeps) (*Credentials, error) {
	if d.Accounts == nil || d.Users == nil || d.Lock == nil || d.State == nil || d.Deny == nil || d.TrustDir == "" ||
		d.CADeps.Log == nil || d.ControlplaneCA == nil || d.ClusterID == "" || d.Runner == nil || d.Fresh == nil ||
		d.Downloads == nil || d.SignOff == nil || d.Rand == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("radius: NewCredentials: a collaborator is missing")
	}
	return &Credentials{d: d, holds: &holds{m: map[string]held{}}, log: d.Log.With("component", "radius")}, nil
}

// facts reads the account and RADIUS's state, or ErrCheckUnavailable.
func (c *Credentials) facts(ctx context.Context, sub string) (NetworkAccount, State, error) {
	acct, err := c.d.Accounts.ByID(ctx, sub)
	if err != nil {
		return NetworkAccount{}, State{}, fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	st, err := c.d.State.Get(ctx)
	if err != nil {
		acct.Verifier.Destroy() // the caller never sees acct, so it cannot destroy it
		return NetworkAccount{}, State{}, fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	return acct, st, nil
}

// CheckPassword decides whether p may set pw as their network password,
// in order: the account and RADIUS's state are read (ErrCheckUnavailable),
// the grant (*Refused not_permitted), then the rules (*Refused
// network_password_refused, or ErrDenyListUnreadable, one ERROR record).
// Allowed, it returns what the fresh sign-in holds, which then owns pw.
func (c *Credentials) CheckPassword(ctx context.Context, p auth.Principal, pw secret.Value) (*PasswordPayload, error) {
	acct, st, err := c.facts(ctx, p.Sub)
	if err != nil {
		return nil, err
	}
	if s := passwordGrantRefusal(acct.Grants, st.PasswordWiFi); s != "" {
		return nil, &Refused{Code: CodeNotPermitted, Sentence: s}
	}
	sentence, err := CheckNetworkPassword(pw, c.d.Deny)
	if err != nil {
		c.log.LogAttrs(ctx, slog.LevelError, "The password deny list could not be read, so a network password was refused.",
			slog.String("event", "pwpolicy.list_unreadable"), slog.String("err", err.Error()))
		return nil, ErrDenyListUnreadable
	}
	if sentence != "" {
		return nil, &Refused{Code: CodePasswordRefused, Sentence: sentence}
	}
	return &PasswordPayload{Sub: p.Sub, Password: pw}, nil
}

// IssueRequest is a request for a device certificate, as the endpoint
// parsed it.
type IssueRequest struct {
	Platform       Platform
	Name           string
	ImportPassword secret.Value
}

// CheckIssue decides whether p may be issued a device certificate for in,
// in order: the platform, the name and the import password (*Refused
// invalid_request), the account and RADIUS's state are read
// (ErrCheckUnavailable), then the grant (*Refused not_permitted). Allowed,
// it returns what the fresh sign-in holds: the request, which it then owns,
// and p's console session, the only one the file is delivered to.
func (c *Credentials) CheckIssue(ctx context.Context, p auth.Principal, in IssueRequest) (*IssuePayload, error) {
	if _, ok := ParsePlatform(string(in.Platform)); !ok {
		return nil, &Refused{Code: CodeInvalid, Sentence: sentencePlatform}
	}
	if !validDeviceName(in.Name) {
		return nil, &Refused{Code: CodeInvalid, Sentence: sentenceDeviceName}
	}
	if utf8.RuneCount(in.ImportPassword.Reveal()) < importPasswordMinChars {
		return nil, &Refused{Code: CodeInvalid, Sentence: sentenceImportPassword}
	}
	acct, st, err := c.facts(ctx, p.Sub)
	if err != nil {
		return nil, err
	}
	if s := certificateGrantRefusal(acct.Grants, st.Enabled); s != "" {
		return nil, &Refused{Code: CodeNotPermitted, Sentence: s}
	}
	return &IssuePayload{Sub: p.Sub, Request: in, Session: p.Session}, nil
}

// validDeviceName reports whether name is 1 to 64 characters of valid UTF-8
// with no control character.
func validDeviceName(name string) bool {
	n := utf8.RuneCountInString(name)
	if !utf8.ValidString(name) || n < 1 || n > maxDeviceNameChars {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// PasswordPayload is what the fresh sign-in holds for a network password.
// Destroy destroys the password.
type PasswordPayload struct {
	Sub      string
	Password secret.Value
}

// Destroy destroys the password.
func (p *PasswordPayload) Destroy() { p.Password.Destroy() }

// IssuePayload is what the fresh sign-in holds for a device certificate:
// the request, and the console session it came from, the only one its file
// is delivered to. Destroy destroys the import password.
type IssuePayload struct {
	Sub     string
	Request IssueRequest
	Session auth.SessionRef
}

// Destroy destroys the import password.
func (p *IssuePayload) Destroy() { p.Request.ImportPassword.Destroy() }

// held is one job's values, beside the job and never in its spec.
type held struct {
	password secret.Value
	issue    IssueRequest
	session  auth.SessionRef
}

func (h held) destroy() {
	h.password.Destroy()
	h.issue.ImportPassword.Destroy()
}

// holds is the jobs' held values, by job id, in memory only: a restart drops
// each one, and the job then fails as no longer held.
type holds struct {
	mu sync.Mutex
	m  map[string]held
}

func (h *holds) put(jobID string, v held) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.m[jobID]; ok {
		old.destroy()
	}
	h.m[jobID] = v
}

func (h *holds) take(jobID string) (held, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.m[jobID]
	delete(h.m, jobID)
	return v, ok
}

func (h *holds) drop(jobID string) {
	if v, ok := h.take(jobID); ok {
		v.destroy()
	}
}

func (h *holds) size() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.m)
}

// SetPasswordAction is accounts.set_network_password's fresh-sign-in
// action.
type SetPasswordAction struct{ c *Credentials }

// IssueAction is accounts.issue_device_certificate's fresh-sign-in action.
type IssueAction struct{ c *Credentials }

// Actions are the two fresh-sign-in actions, by kind.
func (c *Credentials) Actions() map[string]auth.Action {
	return map[string]auth.Action{
		accounts.KindSetNetworkPassword:     &SetPasswordAction{c: c},
		accounts.KindIssueDeviceCertificate: &IssueAction{c: c},
	}
}

// networkFragment is the NETWORK section's anchor on Profile and on "Your
// account".
const networkFragment = "#network"

// errNoPayload is an action run with nothing to submit.
var errNoPayload = errors.New("radius: the action holds no request for this person")

// Run submits the job for p, with its own copy of the password held beside
// it and its fresh mark set: the sign-in destroys the payload once Run
// returns.
func (a *SetPasswordAction) Run(ctx context.Context, p auth.Principal, payload auth.ActionPayload) (string, error) {
	pl, ok := payload.(*PasswordPayload)
	if !ok || pl.Sub == "" || pl.Sub != p.Sub || pl.Password.Len() == 0 {
		return "", errNoPayload
	}
	return a.c.submit(ctx, p, accounts.KindSetNetworkPassword, held{password: secret.New(pl.Password.Reveal())})
}

// Run submits the job for p, with its own copy of the request held beside
// it and its fresh mark set.
func (a *IssueAction) Run(ctx context.Context, p auth.Principal, payload auth.ActionPayload) (string, error) {
	pl, ok := payload.(*IssuePayload)
	if !ok || pl.Sub == "" || pl.Sub != p.Sub || pl.Request.ImportPassword.Len() == 0 {
		return "", errNoPayload
	}
	in := pl.Request
	in.ImportPassword = secret.New(pl.Request.ImportPassword.Reveal())
	return a.c.submit(ctx, p, accounts.KindIssueDeviceCertificate, held{issue: in, session: pl.Session})
}

// submit submits kind for p's own account with v held and the fresh mark
// set before the job's first step can run, and returns the NETWORK section
// of the page p's session started it from: Profile for a console session,
// "Your account" for an account session, which has no Tasks page
// (geekdojo/geekdojo-brain#1047). A submission that fails drops what it
// held.
func (c *Credentials) submit(ctx context.Context, p auth.Principal, kind string, v held) (string, error) {
	id := ""
	_, err := c.d.Runner.SubmitFor(ctx, p.Submitter(), kind, accounts.AccountSpec{AccountID: p.Sub}, func(jobID string) error {
		id = jobID
		c.holds.put(jobID, v)
		c.d.Fresh.Mark(jobID)
		return nil
	})
	if err != nil {
		if id != "" {
			c.holds.drop(id)
			c.d.Fresh.Drop(id)
		} else {
			v.destroy()
		}
		return "", fmt.Errorf("radius: submit %s: %w", kind, err)
	}
	return auth.ProfilePath(p.Session.Kind) + networkFragment, nil
}

// TakeDownload is an issued file, once, for its owner from the console
// session that asked for it (Downloads.Take).
func (c *Credentials) TakeDownload(jobID, sub string, session auth.SessionRef) (DeviceFile, bool) {
	return c.d.Downloads.Take(jobID, sub, session)
}
