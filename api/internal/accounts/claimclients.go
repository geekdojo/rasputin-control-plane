package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// The identity-service side of sending a custom claim to chosen apps
// (geekdojo/geekdojo-brain#1021; identity-authz.md §3.4): the claim's
// client scope, claim-<name>, is a default scope of each chosen app's
// client and of no other listed app's, so only those apps' tokens carry the
// claim. The realm's default scopes are never used: they would reach every
// future client without a check against its reserved names.

// clientUUID is the internal id of the client clientID, an exact match.
func (u *Users) clientUUID(ctx context.Context, clientID string) (string, error) {
	var clients []struct {
		ID       string `json:"id"`
		ClientID string `json:"clientId"`
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.realmPath()+"/clients?clientId="+url.QueryEscape(clientID), nil, &clients); err != nil {
		return "", fmt.Errorf("accounts: read the client %s: %w", clientID, err)
	}
	for _, c := range clients {
		if c.ClientID == clientID && c.ID != "" {
			return c.ID, nil
		}
	}
	return "", fmt.Errorf("accounts: no client %s", clientID)
}

// scopesPath is the client's default client scopes.
func (u *Users) scopesPath(uuid string) string {
	return u.realmPath() + "/clients/" + url.PathEscape(uuid) + "/default-client-scopes"
}

// SetClaimClients makes the claim name's client scope a default scope of
// each client in chosen and of no other client in known, the apps a claim
// can be sent to, and reads the result back: a mismatch is ErrNotKept.
// Removing a scope a client does not hold counts as removed. With no known
// client it does nothing.
func (u *Users) SetClaimClients(ctx context.Context, name string, chosen, known []string) error {
	if name == "" {
		return errors.New("accounts: no claim name")
	}
	for _, c := range chosen {
		if !slices.Contains(known, c) {
			return fmt.Errorf("accounts: the client %s can't receive claims", c)
		}
	}
	if len(known) == 0 {
		return nil
	}
	scope, err := u.scopeID(ctx, claimScopePrefix+name)
	switch {
	case err != nil:
		return err
	case scope == "":
		return ErrNotKept
	}
	for _, c := range known {
		id, err := u.clientUUID(ctx, c)
		if err != nil {
			return err
		}
		p := u.scopesPath(id) + "/" + url.PathEscape(scope)
		if slices.Contains(chosen, c) {
			if _, err := u.d.Admin.Admin(ctx, http.MethodPut, p, nil, nil); err != nil {
				return fmt.Errorf("accounts: add the claim's scope to the client %s: %w", c, err)
			}
			continue
		}
		if _, err := u.d.Admin.Admin(ctx, http.MethodDelete, p, nil, nil); err != nil && !errors.Is(err, idclient.ErrNotFound) {
			return fmt.Errorf("accounts: remove the claim's scope from the client %s: %w", c, err)
		}
	}
	got, err := u.ClaimClients(ctx, known)
	if err != nil {
		return fmt.Errorf("accounts: read the change back: %w", err)
	}
	if !sameSet(got[name], chosen) {
		return ErrNotKept
	}
	return nil
}

// ClaimClients is, by claim name, the clients in known whose default
// scopes hold that claim's scope.
func (u *Users) ClaimClients(ctx context.Context, known []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, c := range known {
		id, err := u.clientUUID(ctx, c)
		if err != nil {
			return nil, err
		}
		var scopes []struct {
			Name string `json:"name"`
		}
		if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.scopesPath(id), nil, &scopes); err != nil {
			return nil, fmt.Errorf("accounts: read the client %s's scopes: %w", c, err)
		}
		for _, s := range scopes {
			if name, ok := strings.CutPrefix(s.Name, claimScopePrefix); ok && name != "" {
				out[name] = append(out[name], c)
			}
		}
	}
	return out, nil
}

// ClaimDefs is the custom claims the user profile declares, each read back
// from the attribute profileAttribute wrote: many values make a list, the
// integer validator a number, the length validator text, and the options
// alone a boolean; a non-boolean's options are its allowed values. An
// attribute of no such shape is an error, never a guess.
func (u *Users) ClaimDefs(ctx context.Context) ([]ClaimDef, error) {
	p, err := u.profile(ctx)
	if err != nil {
		return nil, err
	}
	attrs, _ := p["attributes"].([]any)
	var out []ClaimDef
	for _, a := range attrs {
		m, _ := a.(map[string]any)
		n, _ := m["name"].(string)
		name, ok := strings.CutPrefix(n, flows.ClaimPrefix)
		if !ok || name == "" {
			continue
		}
		d, err := claimDefOf(name, m)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// claimDefOf is the claim name as its profile attribute m declares it.
func claimDefOf(name string, m map[string]any) (ClaimDef, error) {
	v, _ := m["validations"].(map[string]any)
	multi, _ := m["multivalued"].(bool)
	var options []string
	if o, ok := v["options"].(map[string]any); ok {
		list, _ := o["options"].([]any)
		for _, x := range list {
			if s, ok := x.(string); ok {
				options = append(options, s)
			}
		}
	}
	_, integer := v["integer"]
	_, length := v["length"]
	d := ClaimDef{Name: name, Values: options}
	switch {
	case multi:
		d.Kind = ClaimList
	case integer:
		d.Kind = ClaimNumber
	case length:
		d.Kind = ClaimText
	case sameSet(options, []string{"true", "false"}):
		d.Kind, d.Values = ClaimBoolean, nil
	default:
		return ClaimDef{}, fmt.Errorf("accounts: the claim %s's attribute has no kind Rasputin writes", name)
	}
	return d, nil
}

// ClaimValues is every account's claim values: account id, then claim
// name, then values, from the full listing.
func (u *Users) ClaimValues(ctx context.Context) (map[string]map[string][]string, error) {
	reps, err := u.listed(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string][]string{}
	for _, rep := range reps {
		attrs, _ := rep["attributes"].(map[string]any)
		for attr := range attrs {
			name, ok := strings.CutPrefix(attr, flows.ClaimPrefix)
			if !ok || name == "" {
				continue
			}
			vs := attrValues(rep, attr)
			if len(vs) == 0 {
				continue
			}
			id, _ := rep["id"].(string)
			if out[id] == nil {
				out[id] = map[string][]string{}
			}
			out[id][name] = vs
		}
	}
	return out, nil
}
