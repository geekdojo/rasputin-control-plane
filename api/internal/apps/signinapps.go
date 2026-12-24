package apps

// Who can sign in to what (geekdojo/geekdojo-brain#1029, Identity 7.5): the
// apps a person's sign-out reaches, as Profile's APPS block and the
// consequence sentences read them, and the back-channel target the logout
// relay resolves a client id to.

import (
	"context"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// signInStore is the apps ledger as SignInApps reads it (*Store).
type signInStore interface {
	Get(ctx context.Context, id string) (*App, error)
	List(ctx context.Context) ([]*App, error)
}

// SignInAppsDeps are SignInApps' collaborators. Access reports whether a
// person has app access at all: the composition root's adapter over the
// account's app role (a presence check, not a name).
type SignInAppsDeps struct {
	Store  signInStore
	Access func(ctx context.Context, sub string) (bool, error)
}

// SignInApps reads the apps people sign in to with their Rasputin account.
type SignInApps struct{ d SignInAppsDeps }

// NewSignInApps checks d and returns SignInApps. It does no I/O.
func NewSignInApps(d SignInAppsDeps) (*SignInApps, error) {
	if d.Store == nil || d.Access == nil {
		return nil, errors.New("apps: NewSignInApps: a collaborator is nil")
	}
	return &SignInApps{d: d}, nil
}

// SignInApp is one app a person can sign in to, and what signing out does
// to its own session.
type SignInApp struct {
	Name    string  `json:"name"`
	SignOut SignOut `json:"signOut"`
}

// signsIn are the apps with sign-in on whose client the identity service
// holds as it was written.
func (s *SignInApps) signsIn(ctx context.Context) ([]*App, error) {
	all, err := s.d.Store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("apps: the apps: %w", err)
	}
	var out []*App
	for _, a := range all {
		if signInOn(a) && clientHash(a.SSOClient) {
			out = append(out, a)
		}
	}
	return out, nil
}

// For is the apps sub can sign in to, with their sign-out: none for a
// person without app access.
func (s *SignInApps) For(ctx context.Context, sub string) ([]SignInApp, error) {
	ok, err := s.d.Access(ctx, sub)
	if err != nil {
		return nil, fmt.Errorf("apps: the person's app access: %w", err)
	}
	if !ok {
		return []SignInApp{}, nil
	}
	return s.All(ctx)
}

// All is every app with sign-in on, with its sign-out, whoever asks: the
// APPS page's catalog (geekdojo/geekdojo-brain#1032).
func (s *SignInApps) All(ctx context.Context) ([]SignInApp, error) {
	apps, err := s.signsIn(ctx)
	if err != nil {
		return nil, err
	}
	out := []SignInApp{}
	for _, a := range apps {
		out = append(out, SignInApp{Name: a.Name, SignOut: SignOutOf(a.SSO)})
	}
	return out, nil
}

// KeepSessions names the apps whose own session a sign-out leaves running,
// for the consequence sentences (accounts.AppSignIns).
func (s *SignInApps) KeepSessions(ctx context.Context) ([]string, error) {
	apps, err := s.signsIn(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range apps {
		if SignOutOf(a.SSO).Reach == ReachOwnSession {
			out = append(out, a.Name)
		}
	}
	return out, nil
}

// Target is where an app client's logout token is delivered: the app, its
// node, its web port there and its tile's back-channel path.
type Target struct {
	AppID, Name, Node string
	Port              int
	Path              string
}

// BackchannelTarget is clientID's delivery target, and true only for an
// app-<app id> client whose app's client record is a hash, whose tile
// declares back-channel logout and which has a published port. Any other
// client id is false with no error; a store read that fails is an error.
func (s *SignInApps) BackchannelTarget(ctx context.Context, clientID string) (Target, bool, error) {
	id, ok := flows.AppIDOf(clientID)
	if !ok || !proto.ValidAppID(id) {
		return Target{}, false, nil
	}
	a, err := s.d.Store.Get(ctx, id)
	switch {
	case err != nil:
		return Target{}, false, fmt.Errorf("apps: the app of %s: %w", clientID, err)
	case a == nil || a.SSO == nil || a.SSO.Logout == nil || !clientHash(a.SSOClient) || a.PublishedPort <= 0:
		return Target{}, false, nil
	}
	return Target{AppID: a.ID, Name: a.Name, Node: a.TargetNode, Port: a.PublishedPort, Path: a.SSO.Logout.BackchannelPath}, true, nil
}

// ConsequenceApps is SignInApps as the accounts' consequence sentences read
// it (accounts.AppSignIns): the apps that keep their own session. No tile
// declares that its app needs a confirmed email, so NeedConfirmedEmail names
// none, as before (accounts.NoAppSignIns).
type ConsequenceApps struct{ Apps *SignInApps }

// KeepSessions names the apps whose own session a sign-out leaves running.
func (c ConsequenceApps) KeepSessions(ctx context.Context) ([]string, error) {
	return c.Apps.KeepSessions(ctx)
}

// NeedConfirmedEmail names no app.
func (ConsequenceApps) NeedConfirmedEmail(context.Context) ([]string, error) { return nil, nil }
