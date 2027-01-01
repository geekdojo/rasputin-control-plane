package ghapp

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The service's own refusals. Store failures come back as the secrets
// service's and the store's own errors, wrapped, so a caller matches either
// with errors.Is.
var (
	// ErrNoApp: no app has the ID the call names.
	ErrNoApp = errors.New("ghapp: no such app")
	// ErrNotGranted: Deps.Grants does not grant the app GitHub tokens. The
	// composition root passes the runner-pool grant (runnerpools.Grant,
	// geekdojo/geekdojo-brain#1228): only an app whose compose is a
	// runner-pool version recorded from a signed catalog is granted.
	ErrNotGranted = errors.New("ghapp: the app is not granted GitHub tokens")
	// ErrNotBound: the app has no GitHub App credential.
	ErrNotBound = errors.New("ghapp: the app has no GitHub App binding")
	// ErrSuspended: a rotation did not finish, so the binding issues nothing
	// until a rotation succeeds.
	ErrSuspended = errors.New("ghapp: the binding is suspended")
	// ErrConsentRequired: the request did not acknowledge the scope's residual
	// privilege. Nothing was parsed, called or written.
	ErrConsentRequired = errors.New("ghapp: the residual privilege was not acknowledged")
	// ErrKeyInvalid: the private key does not parse as one unencrypted RSA key
	// of at least 2048 bits, or a request with no binding carries no key.
	ErrKeyInvalid = errors.New("ghapp: the private key is not valid")
	// ErrScopeInvalid: the scope or its repository IDs break the rules, or a
	// personal account asked for organization scope.
	ErrScopeInvalid = errors.New("ghapp: the scope is not valid")
	// ErrRequestInvalid: the client ID or the installation ID is malformed.
	ErrRequestInvalid = errors.New("ghapp: the request is not valid")
	// ErrBindingMismatch: the client, installation, account or App differs
	// from the binding, which never changes once made.
	ErrBindingMismatch = errors.New("ghapp: the request does not match the binding")
	// ErrRefused: GitHub refused the call (401, 403, 404 or 422), or did not
	// list exactly the one installation.
	ErrRefused = errors.New("ghapp: GitHub refused")
	// ErrUnavailable: GitHub could not be reached, answered 5xx or another
	// status, or answered with something that is not its documented shape.
	ErrUnavailable = errors.New("ghapp: GitHub is unavailable")
	// ErrScopeRefused: GitHub reports a runner scope that Rasputin's policy
	// refuses (geekdojo/geekdojo-brain#1224). The error is a *ScopeError,
	// whose Sentence the owner reads.
	ErrScopeRefused = errors.New("ghapp: the runner scope was refused")
	// ErrNameInvalid: the scale set name is missing or malformed, or too long
	// to take the public group's suffix. Nothing was read, called or written.
	ErrNameInvalid = errors.New("ghapp: the scale set name is not valid")
	// ErrNameChanged: the scale set name differs from the bound one, which
	// never changes once bound. Nothing was written.
	ErrNameChanged = errors.New("ghapp: the scale set name differs from the bound one")
	// ErrStoredInvalid: the stored credential is not a version 1 document.
	ErrStoredInvalid = errors.New("ghapp: the stored credential is not valid")
	// ErrAppPublic: the GitHub App is public, so anyone could install it
	// (geekdojo/geekdojo-brain#1233). The error is an *AppPublicError.
	ErrAppPublic = errors.New("ghapp: the GitHub App is public")
)

// appNameRE bounds what of an App's name a sentence repeats: GitHub App
// names are letters, digits, spaces and a few marks.
var appNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,99}$`)

// AppPublicError is a GitHub App that GitHub answers anonymously, which only
// a public App is. Name and Slug are bounded before they are kept. It
// unwraps to ErrAppPublic.
type AppPublicError struct {
	Name string
	Slug string
}

// newAppPublicError keeps a's name and slug only when they are plain.
func newAppPublicError(a AppInfo) *AppPublicError {
	e := &AppPublicError{Slug: plain(a.Slug)}
	if appNameRE.MatchString(a.Name) {
		e.Name = a.Name
	}
	return e
}

func (e *AppPublicError) Error() string { return "ghapp: the GitHub App " + e.Slug + " is public" }

// Unwrap lets errors.Is match ErrAppPublic.
func (e *AppPublicError) Unwrap() error { return ErrAppPublic }

// Sentence is the message the owner reads: which App, why a public one stops
// the pool, and how to make it private.
func (e *AppPublicError) Sentence() string {
	app := "The GitHub App"
	switch {
	case e.Name != "" && e.Slug != "":
		app += " " + e.Name + " (" + e.Slug + ")"
	case e.Slug != "":
		app += " " + e.Slug
	}
	return app + " is public, so anyone on GitHub can install it. A second installation stops the pool, because Rasputin then refuses every token. " +
		"On GitHub, open the App's settings, choose Advanced, then under Danger zone choose Make private, then try again. " +
		"GitHub cannot make an App private while it is installed on another account, so uninstall it there first, or create a new private App."
}

// GitHubError is a failed GitHub call. It never holds a response body, a
// JWT or a token: only the call, the status, GitHub's request ID and, for a
// transport failure, its cause.
type GitHubError struct {
	// Op is list_installations or create_token.
	Op string
	// Status is the HTTP status, 0 when none was received.
	Status int
	// RequestID is GitHub's X-GitHub-Request-Id, when it sent one.
	RequestID string
	// Kind is ErrRefused or ErrUnavailable.
	Kind error
	// Err is the transport or decode cause, when there is one.
	Err error
}

func (e *GitHubError) Error() string {
	var b strings.Builder
	b.WriteString("ghapp: github ")
	b.WriteString(e.Op)
	if e.Status != 0 {
		b.WriteString(": status ")
		b.WriteString(strconv.Itoa(e.Status))
	}
	if errors.Is(e.Kind, ErrRefused) {
		b.WriteString(": refused")
	} else {
		b.WriteString(": unavailable")
	}
	if e.RequestID != "" {
		b.WriteString(" (request ")
		b.WriteString(e.RequestID)
		b.WriteString(")")
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap lets errors.Is match the kind and anything in the cause, such as
// context.DeadlineExceeded.
func (e *GitHubError) Unwrap() []error {
	out := []error{e.Kind}
	if e.Err != nil {
		out = append(out, e.Err)
	}
	return out
}

// LogAttrs are the error's fields, for the caller that logs it under its own
// correlation ID.
func (e *GitHubError) LogAttrs() []slog.Attr {
	attrs := []slog.Attr{
		slog.String("github_op", e.Op),
		slog.Int("github_status", e.Status),
		slog.String("github_request_id", e.RequestID),
	}
	if e.Err != nil {
		attrs = append(attrs, slog.String("github_cause", e.Err.Error()))
	}
	return attrs
}

// PermissionsError is the installation's granted permissions differing from
// the scope's set (F-1223-13). Differing holds each extra key and each key
// at another level with its granted level, and each missing key as "none".
// It holds nothing else from GitHub's answer.
type PermissionsError struct {
	Required  map[string]string
	Differing map[string]string
}

func (e *PermissionsError) Error() string {
	return "ghapp: the installation's permissions are not exactly " + permList(e.Required) + ": it differs in " + permList(e.Differing)
}

// Sentence is the message a person reads: the set the App needs and each key
// it differs in, with the level it has.
func (e *PermissionsError) Sentence() string {
	return "The GitHub App needs exactly " + permList(e.Required) + "; it differs in " + permList(e.Differing) +
		". Change the App's permissions on GitHub to exactly that set, then try again."
}

// LogAttrs are the required set and the differing keys.
func (e *PermissionsError) LogAttrs() []slog.Attr {
	return []slog.Attr{slog.String("required", permList(e.Required)), slog.String("differing", permList(e.Differing))}
}

// permList is "a: x, b: y", sorted by key.
func permList(m map[string]string) string {
	keys := slices.Sorted(maps.Keys(m))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %s", k, m[k]))
	}
	return strings.Join(parts, ", ")
}
