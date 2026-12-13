package profile

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// ErrNotYours is the refusal of a credential id the caller does not hold,
// whether it is someone else's or does not exist (SEC-AUTHZ, F-319-04).
var ErrNotYours = errors.New("profile: that sign-in method isn't on your account")

// Requester decides an account change request (*accounts.Requests).
type Requester interface {
	Request(ctx context.Context, by authz.Submitter, sid string, in accounts.RequestInput) (accounts.Answer, error)
}

// ChangesDeps are a Changes' collaborators. NewChanges refuses a missing
// one.
type ChangesDeps struct {
	Requests    Requester
	Credentials CredentialLister
}

// Changes turns each Profile change into the self account change it is,
// for the caller's own account, decided by Requests exactly as POST
// /api/accounts/jobs decides it: the kind table authorizes, a removal needs
// its acknowledgement and then a fresh sign-in, and a value is held beside
// the job. A fresh sign-in it answers lands on Profile.
type Changes struct{ d ChangesDeps }

// NewChanges checks d and returns Changes. It does no I/O.
func NewChanges(d ChangesDeps) (*Changes, error) {
	if d.Requests == nil || d.Credentials == nil {
		return nil, errors.New("profile: NewChanges: a collaborator is nil")
	}
	return &Changes{d: d}, nil
}

// SetDisplayName asks for p's display name to become name. Changes owns
// name from then on.
func (c *Changes) SetDisplayName(ctx context.Context, p auth.Principal, name secret.Value) (accounts.Answer, error) {
	return c.request(ctx, p, accounts.RequestInput{Kind: accounts.KindSetDisplayName, Spec: spec(map[string]any{"accountId": p.Sub}),
		Value: name, HasValue: true})
}

// RenameCredential asks for p's credential id to be labelled label. An id
// p does not hold is ErrNotYours, and nothing is asked. Changes owns label
// from then on.
func (c *Changes) RenameCredential(ctx context.Context, p auth.Principal, id string, label secret.Value) (accounts.Answer, error) {
	if err := c.owns(ctx, p, id); err != nil {
		label.Destroy()
		return accounts.Answer{}, err
	}
	return c.request(ctx, p, accounts.RequestInput{Kind: accounts.KindRenameCredential,
		Spec: spec(map[string]any{"accountId": p.Sub, "credentialId": id}), Value: label, HasValue: true})
}

// RemoveCredential asks for p's credential id to be removed, carrying the
// acknowledgement's token ("" for none). An id p does not hold is
// ErrNotYours, and nothing is acknowledged, prepared or submitted.
func (c *Changes) RemoveCredential(ctx context.Context, p auth.Principal, id, token string) (accounts.Answer, error) {
	if err := c.owns(ctx, p, id); err != nil {
		return accounts.Answer{}, err
	}
	return c.request(ctx, p, accounts.RequestInput{Kind: accounts.KindRemoveCredential,
		Spec: spec(map[string]any{"accountId": p.Sub, "credentialId": id}), StateToken: token})
}

// SetRequireMFA asks for p's "require a second step" setting to be on or off.
func (c *Changes) SetRequireMFA(ctx context.Context, p auth.Principal, on bool, token string) (accounts.Answer, error) {
	return c.request(ctx, p, accounts.RequestInput{Kind: accounts.KindSetRequireMFA, Spec: spec(map[string]any{"accountId": p.Sub, "on": on}),
		StateToken: token})
}

// EndOtherSessions asks for every session of p's but the request's own to
// end: Requests keeps p's identity session.
func (c *Changes) EndOtherSessions(ctx context.Context, p auth.Principal) (accounts.Answer, error) {
	return c.request(ctx, p, accounts.RequestInput{Kind: accounts.KindSignOut, Spec: spec(map[string]any{"accountId": p.Sub})})
}

// owns checks id against p's own credentials. A read that fails is an
// error wrapping accounts.ErrIdentityUnavailable.
func (c *Changes) owns(ctx context.Context, p auth.Principal, id string) error {
	creds, err := c.d.Credentials.CredentialList(ctx, p.Sub)
	if err != nil {
		return errorf("read the account's credentials", errors.Join(accounts.ErrIdentityUnavailable, err))
	}
	if id == "" || !slices.ContainsFunc(creds, func(cr accounts.Credential) bool { return cr.ID == id }) {
		return ErrNotYours
	}
	return nil
}

// request decides in for p, from p's own identity session, and sends a
// fresh sign-in it answers back to the page of p's session's kind: Profile,
// or "Your account" at the app door.
func (c *Changes) request(ctx context.Context, p auth.Principal, in accounts.RequestInput) (accounts.Answer, error) {
	ans, err := c.d.Requests.Request(ctx, p.Submitter(), p.Session.SID, in)
	if err == nil && ans.Fresh != nil {
		ans.Fresh.Return = auth.ProfilePath(p.Session.Kind)
	}
	return ans, err
}

// spec is fields as a change's JSON spec. Its values are an id and a bool,
// which always encode.
func spec(fields map[string]any) json.RawMessage {
	b, _ := json.Marshal(fields)
	return b
}
