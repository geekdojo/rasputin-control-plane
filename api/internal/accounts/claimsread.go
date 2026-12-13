package accounts

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// The CLAIMS tab's read (geekdojo/geekdojo-brain#1021, ui.md §2.3): the
// custom claims with their kinds, allowed values and the apps receiving
// each; the apps a claim can be sent to; the claim names nobody defines
// (the built-in ones and each app's reserved ones); and each person's
// values. A read that fails is a *ReadError, never part of the answer.

// builtInClaims are the claims every token carries that the CLAIMS tab
// shows read-only.
var builtInClaims = []string{"preferred_username", "name", "email", "groups"}

// ClaimsUsers is the identity-service reads the claims read makes (*Users).
type ClaimsUsers interface {
	ClaimDefs(ctx context.Context) ([]ClaimDef, error)
	ClaimClients(ctx context.Context, known []string) (map[string][]string, error)
	ClaimValues(ctx context.Context) (map[string]map[string][]string, error)
}

// ClaimRow is one custom claim: its name, kind, allowed values (none for
// any) and the client ids of the apps that receive it.
type ClaimRow struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Values  []string `json:"values"`
	Clients []string `json:"clients"`
}

// ClaimAppRow is one app a claim can be sent to.
type ClaimAppRow struct {
	ClientID string `json:"clientId"`
	Name     string `json:"name"`
}

// FixedClaim is a claim name nobody defines: a built-in one (App empty), or
// one an app reads for its own access (App its name).
type FixedClaim struct {
	Name string `json:"name"`
	App  string `json:"app,omitempty"`
}

// Claims is the claims read.
type Claims struct {
	Claims []ClaimRow    `json:"claims"`
	Apps   []ClaimAppRow `json:"apps"`
	Fixed  []FixedClaim  `json:"fixed"`
	// Held is each account's values: account id, claim name, values.
	Held map[string]map[string][]string `json:"held"`
}

// ClaimsReader reads the claims.
type ClaimsReader struct {
	users ClaimsUsers
	apps  ClaimApps
}

// NewClaimsReader returns the claims read over users and apps. It refuses a
// nil collaborator and does no I/O.
func NewClaimsReader(users ClaimsUsers, apps ClaimApps) (*ClaimsReader, error) {
	if users == nil || apps == nil {
		return nil, errors.New("accounts: NewClaimsReader: a collaborator is nil")
	}
	return &ClaimsReader{users: users, apps: apps}, nil
}

// Read reads the claims. A failed read of the apps is a *ReadError with
// cause claim_apps, and of the definitions, the apps' scopes or the values
// one with cause claims.
func (c *ClaimsReader) Read(ctx context.Context) (Claims, error) {
	apps, err := c.apps.ClaimApps(ctx)
	if err != nil {
		return Claims{}, &ReadError{Cause: "claim_apps", Err: err}
	}
	defs, err := c.users.ClaimDefs(ctx)
	if err != nil {
		return Claims{}, &ReadError{Cause: "claims", Err: err}
	}
	sent, err := c.users.ClaimClients(ctx, clientIDs(apps))
	if err != nil {
		return Claims{}, &ReadError{Cause: "claims", Err: err}
	}
	held, err := c.users.ClaimValues(ctx)
	if err != nil {
		return Claims{}, &ReadError{Cause: "claims", Err: err}
	}
	out := Claims{Claims: []ClaimRow{}, Apps: []ClaimAppRow{}, Fixed: []FixedClaim{}, Held: held}
	for _, d := range defs {
		out.Claims = append(out.Claims, ClaimRow{Name: d.Name, Kind: d.Kind, Values: nonNil(d.Values), Clients: nonNil(sent[d.Name])})
	}
	slices.SortFunc(out.Claims, func(a, b ClaimRow) int { return strings.Compare(a.Name, b.Name) })
	for _, n := range builtInClaims {
		out.Fixed = append(out.Fixed, FixedClaim{Name: n})
	}
	for _, a := range apps {
		out.Apps = append(out.Apps, ClaimAppRow{ClientID: a.ClientID, Name: a.Name})
		for _, n := range a.Reserved {
			out.Fixed = append(out.Fixed, FixedClaim{Name: n, App: a.Name})
		}
	}
	return out, nil
}

// nonNil is vs, or an empty list for none, so the JSON is [] and never null.
func nonNil(vs []string) []string {
	if vs == nil {
		return []string{}
	}
	return vs
}
