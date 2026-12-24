package converge

// The app clients (geekdojo/geekdojo-brain#1027, Identity 7.3; app-sso.md
// §4): EnsureAppClient writes one app's client as flows.RenderAppClient
// renders it and reads it back, and RemoveAppClient deletes it. Both hold the
// realm lock and use the converger's Admin session.
//
// Ensure owns the client's scopes only where flows.OwnedScope says so: a
// custom claim's claim-<name> scope, which accounts attaches, is never
// removed and never compared (F-1027-16).

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// AppClientOutcome is what EnsureAppClient did.
type AppClientOutcome struct {
	// Created is a client that did not exist before this call.
	Created bool
}

// errAppClientDiffers is a read-back that does not equal what was written.
var errAppClientDiffers = errors.New("converge: the app client still differs after it was written")

// scopeRef is a client scope as a client's scope listings return it.
type scopeRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// appClientState is one reading of an app client.
type appClientState struct {
	rep      map[string]json.RawMessage
	id       string
	defaults []scopeRef
	optional []scopeRef
	mappers  []appMapperRead
}

// appMapperRead is a client mapper as listed, with its id.
type appMapperRead struct {
	flows.AppMapper
	ID string `json:"id"`
}

// EnsureAppClient creates or updates a's client, sets its scopes and its one
// claim mapper (the role mapper, or the rasputin groups mapper for a
// groups-shaped app; any other mapper is deleted), and reads it all back. A
// difference left after the writes is an error.
func (c *Converger) EnsureAppClient(ctx context.Context, a flows.AppClient) (AppClientOutcome, error) {
	return c.EnsureClientRules(ctx, flows.RenderAppClient(a))
}

// EnsureClientRules is EnsureAppClient for rules already rendered: an
// outside OIDC client's (flows.RenderAppClient) or an outside SAML client's
// (flows.RenderSAMLClient), through the same writes and read-back
// (geekdojo/geekdojo-brain#1032).
func (c *Converger) EnsureClientRules(ctx context.Context, want flows.AppClientRules) (AppClientOutcome, error) {
	c.d.Lock.Lock()
	defer c.d.Lock.Unlock()
	var top []struct{ ID, Alias string }
	if err := c.get(ctx, "/authentication/flows", &top); err != nil {
		return AppClientOutcome{}, err
	}
	flowID := ""
	for _, f := range top {
		if f.Alias == want.Binding.Alias() {
			flowID = f.ID
		}
	}
	if flowID == "" {
		return AppClientOutcome{}, fmt.Errorf("converge: the sign-in flow %s is missing", want.Binding.Alias())
	}
	var out AppClientOutcome
	st, found, err := c.readAppClient(ctx, want.ClientID)
	if err != nil {
		return out, err
	}
	body := appClientBody(want, st.rep, flowID)
	if !found {
		out.Created = true
		if err := c.send(ctx, http.MethodPost, "/clients", body); err != nil {
			return out, err
		}
		if st, found, err = c.readAppClient(ctx, want.ClientID); err != nil {
			return out, err
		}
		if !found {
			return out, fmt.Errorf("converge: client %s was created but cannot be read", want.ClientID)
		}
	} else if err := c.send(ctx, http.MethodPut, "/clients/"+url.PathEscape(st.id), body); err != nil {
		return out, err
	}
	if err := c.writeAppScopes(ctx, st, want); err != nil {
		return out, err
	}
	if err := c.writeAppMappers(ctx, st, want); err != nil {
		return out, err
	}
	after, found, err := c.readAppClient(ctx, want.ClientID)
	if err != nil {
		return out, err
	}
	if !found {
		return out, fmt.Errorf("converge: client %s is missing after it was written", want.ClientID)
	}
	if fields := appClientDiff(want, after, flowID); len(fields) > 0 {
		return out, fmt.Errorf("%w: %v", errAppClientDiffers, fields)
	}
	return out, nil
}

// RemoveAppClient deletes clientID's client. An absent client, or one gone
// by the time it is deleted, counts as done.
func (c *Converger) RemoveAppClient(ctx context.Context, clientID string) error {
	c.d.Lock.Lock()
	defer c.d.Lock.Unlock()
	st, found, err := c.readAppClient(ctx, clientID)
	if err != nil || !found {
		return err
	}
	err = c.send(ctx, http.MethodDelete, "/clients/"+url.PathEscape(st.id), nil)
	if errors.Is(err, idclient.ErrNotFound) {
		return nil
	}
	return err
}

// readAppClient reads clientID's representation, scopes and mappers. found
// is false when no client has that id.
func (c *Converger) readAppClient(ctx context.Context, clientID string) (appClientState, bool, error) {
	var st appClientState
	var list []map[string]json.RawMessage
	if err := c.get(ctx, "/clients?clientId="+url.QueryEscape(clientID), &list); err != nil {
		return st, false, err
	}
	for _, rep := range list {
		var id, cid string
		_ = json.Unmarshal(rep["id"], &id)
		_ = json.Unmarshal(rep["clientId"], &cid)
		if cid == clientID && id != "" {
			st.rep, st.id = rep, id
		}
	}
	if st.id == "" {
		return st, false, nil
	}
	base := "/clients/" + url.PathEscape(st.id)
	if err := c.get(ctx, base+"/default-client-scopes", &st.defaults); err != nil {
		return st, false, err
	}
	if err := c.get(ctx, base+"/optional-client-scopes", &st.optional); err != nil {
		return st, false, err
	}
	if err := c.get(ctx, base+"/protocol-mappers/models", &st.mappers); err != nil {
		return st, false, err
	}
	return st, true, nil
}

// appClientBody is the representation written: the one read (nil for a new
// client) with every owned field set over it. Owned attributes are set over
// the attributes as read, "" for one held absent, so none of the others is
// dropped.
func appClientBody(want flows.AppClientRules, have map[string]json.RawMessage, flowID string) map[string]any {
	body := map[string]any{}
	for k, v := range have {
		body[k] = v
	}
	attrs := map[string]string{}
	if raw, ok := have["attributes"]; ok {
		_ = json.Unmarshal(raw, &attrs)
	}
	maps.Copy(attrs, want.Attributes)
	// Scopes and mappers are written through their own endpoints.
	for _, k := range []string{"defaultClientScopes", "optionalClientScopes", "protocolMappers"} {
		delete(body, k)
	}
	body["clientId"] = want.ClientID
	body["protocol"] = cmp.Or(want.Protocol, "openid-connect")
	if want.Name != "" {
		body["name"] = want.Name
	}
	for k, v := range want.Switches {
		body[k] = v
	}
	if want.Secret != "" {
		body["clientAuthenticatorType"] = "client-secret"
		body["secret"] = want.Secret
	} else {
		delete(body, "secret")
	}
	body["redirectUris"] = want.RedirectURIs
	body["webOrigins"] = want.WebOrigins
	body["attributes"] = attrs
	body["authenticationFlowBindingOverrides"] = map[string]string{"browser": flowID}
	return body
}

// writeAppScopes makes st's owned scopes equal want's: removals first, then
// additions, so a scope moving between default and optional is never bound
// twice. A claim- scope is never touched.
func (c *Converger) writeAppScopes(ctx context.Context, st appClientState, want flows.AppClientRules) error {
	var realmScopes []scopeRef
	if err := c.get(ctx, "/client-scopes", &realmScopes); err != nil {
		return err
	}
	ids := map[string]string{}
	for _, s := range realmScopes {
		ids[s.Name] = s.ID
	}
	adds, removes := appScopeDiff(st, want)
	base := "/clients/" + url.PathEscape(st.id) + "/"
	for _, w := range removes {
		if err := c.send(ctx, http.MethodDelete, base+w.kind+"-client-scopes/"+url.PathEscape(w.id), nil); err != nil {
			return err
		}
	}
	for _, w := range adds {
		id := ids[w.name]
		if id == "" {
			return fmt.Errorf("converge: client scope %s missing for client %s", w.name, want.ClientID)
		}
		if err := c.send(ctx, http.MethodPut, base+w.kind+"-client-scopes/"+url.PathEscape(id), nil); err != nil {
			return err
		}
	}
	return nil
}

// appScopeWrite is one scope to bind or unbind, by kind.
type appScopeWrite struct{ kind, name, id string }

// appScopeDiff is the owned-set diff: each rendered scope the client lacks
// is added, and each owned scope bound but not rendered is removed
// (F-1027-16). It never names a claim- scope.
func appScopeDiff(st appClientState, want flows.AppClientRules) (adds, removes []appScopeWrite) {
	for _, k := range []struct {
		kind string
		want []string
		have []scopeRef
	}{{"default", want.DefaultScopes, st.defaults}, {"optional", want.OptionalScopes, st.optional}} {
		for _, h := range k.have {
			if flows.OwnedScope(h.Name) && !slices.Contains(k.want, h.Name) {
				removes = append(removes, appScopeWrite{kind: k.kind, name: h.Name, id: h.ID})
			}
		}
		for _, name := range k.want {
			if !slices.ContainsFunc(k.have, func(s scopeRef) bool { return s.Name == name }) {
				adds = append(adds, appScopeWrite{kind: k.kind, name: name})
			}
		}
	}
	return adds, removes
}

// writeAppMappers makes the client's own mappers want's: each other one is
// deleted, a differing one replaced, and a missing one created.
func (c *Converger) writeAppMappers(ctx context.Context, st appClientState, want flows.AppClientRules) error {
	base := "/clients/" + url.PathEscape(st.id) + "/protocol-mappers/models"
	kept := map[string]bool{}
	for _, m := range st.mappers {
		if slices.ContainsFunc(want.Mappers, func(w flows.AppMapper) bool { return sameMapper(w, m.AppMapper) }) && !kept[m.Name] {
			kept[m.Name] = true
			continue
		}
		if err := c.send(ctx, http.MethodDelete, base+"/"+url.PathEscape(m.ID), nil); err != nil {
			return err
		}
	}
	for _, w := range want.Mappers {
		if kept[w.Name] {
			continue
		}
		if err := c.send(ctx, http.MethodPost, base, w); err != nil {
			return err
		}
	}
	return nil
}

func sameMapper(a, b flows.AppMapper) bool {
	return a.Name == b.Name && a.Protocol == b.Protocol && a.ProtocolMapper == b.ProtocolMapper && maps.Equal(a.Config, b.Config)
}

// appClientDiff names each owned field of st that differs from want. A
// claim- scope is never compared.
func appClientDiff(want flows.AppClientRules, st appClientState, flowID string) []string {
	var fields []string
	for _, name := range flows.AppClientSwitches() {
		var got bool
		raw, ok := st.rep[name]
		if !ok || json.Unmarshal(raw, &got) != nil || got != want.Switches[name] {
			fields = append(fields, name)
		}
	}
	var secret string
	_ = json.Unmarshal(st.rep["secret"], &secret)
	if want.Secret != "" && secret != want.Secret {
		fields = append(fields, "secret")
	}
	if want.Name != "" {
		var name string
		_ = json.Unmarshal(st.rep["name"], &name)
		if name != want.Name {
			fields = append(fields, "name")
		}
	}
	var uris, origins []string
	_ = json.Unmarshal(st.rep["redirectUris"], &uris)
	_ = json.Unmarshal(st.rep["webOrigins"], &origins)
	if !sameSet(uris, want.RedirectURIs) {
		fields = append(fields, "redirectUris")
	}
	if len(origins) != 0 {
		fields = append(fields, "webOrigins")
	}
	var attrs map[string]string
	_ = json.Unmarshal(st.rep["attributes"], &attrs)
	for _, k := range slices.Sorted(maps.Keys(want.Attributes)) {
		if attrs[k] != want.Attributes[k] {
			fields = append(fields, "attributes."+k)
		}
	}
	var bindings map[string]string
	_ = json.Unmarshal(st.rep["authenticationFlowBindingOverrides"], &bindings)
	if bindings["browser"] != flowID {
		fields = append(fields, "binding")
	}
	if adds, removes := appScopeDiff(st, want); len(adds)+len(removes) > 0 {
		fields = append(fields, "scopes")
	}
	if len(st.mappers) != len(want.Mappers) {
		fields = append(fields, "mappers")
	} else {
		for _, w := range want.Mappers {
			if !slices.ContainsFunc(st.mappers, func(m appMapperRead) bool { return sameMapper(w, m.AppMapper) }) {
				fields = append(fields, "mappers")
				break
			}
		}
	}
	return fields
}

// SeedBindings sets the bindings from the api's own records before the first
// reading (F-987-28): converge's Inputs, which read only the database. main
// calls it once at start, before the doors mount. An error leaves the
// defensive pause in place.
func (c *Converger) SeedBindings(ctx context.Context) error {
	in, err := c.d.Inputs(ctx)
	if err != nil {
		return fmt.Errorf("converge: seed the bindings: %w", err)
	}
	c.setBindings(in.AppBindings)
	return nil
}
