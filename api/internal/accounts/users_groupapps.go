package accounts

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// The identity-service side of a group's apps (geekdojo/geekdojo-brain#1196,
// register rows T327 and T328): each listed client's admin-only, multivalued
// rasputin_groups_<clientId> declaration and its client-level rasputin
// groups mapper, and each account's values of those attributes. Every caller
// holds the one accounts lock.

// groupsMappersPath is the client's own protocol mappers.
func (u *Users) groupsMappersPath(uuid string) string {
	return u.realmPath() + "/clients/" + url.PathEscape(uuid) + "/protocol-mappers/models"
}

// clientMappers is the client clientID's own protocol mappers, and its
// internal id. A client the realm doesn't hold is an error.
func (u *Users) clientMappers(ctx context.Context, clientID string) (string, []map[string]any, error) {
	uuid, err := u.clientUUID(ctx, clientID)
	if err != nil {
		return "", nil, err
	}
	var ms []map[string]any
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.groupsMappersPath(uuid), nil, &ms); err != nil {
		return "", nil, fmt.Errorf("accounts: read the client %s's mappers: %w", clientID, err)
	}
	return uuid, ms, nil
}

// GroupsClaimTaken reports whether another of the client's own mappers,
// any but rasputin groups, already writes the groups claim, so the app
// can't also receive group names (ruling 3: raised, never merged). A client
// the realm doesn't hold is an error.
func (u *Users) GroupsClaimTaken(ctx context.Context, clientID string) (bool, error) {
	_, ms, err := u.clientMappers(ctx, clientID)
	if err != nil {
		return false, err
	}
	for _, m := range ms {
		cfg, _ := m["config"].(map[string]any)
		if m["name"] != flows.GroupsMapperName && cfg["claim.name"] == "groups" {
			return true, nil
		}
	}
	return false, nil
}

// groupsDeclaration is the profile attribute for attr: admin-only and
// multivalued.
func groupsDeclaration(attr string) map[string]any {
	return map[string]any{"name": attr, "displayName": attr, "permissions": flows.AdminOnlyPermissions(), "multivalued": true}
}

// declaredRight reports whether the profile p declares attr admin-only and
// multivalued.
func declaredRight(p map[string]any, attr string) bool {
	attrs, _ := p["attributes"].([]any)
	for _, a := range attrs {
		m, _ := a.(map[string]any)
		if m["name"] == attr {
			return flows.SameJSON(m["permissions"], flows.AdminOnlyPermissions()) && m["multivalued"] == true
		}
	}
	return false
}

// EnsureGroupsClient makes the client clientID able to receive group names:
// the profile declares rasputin_groups_<clientId> admin-only and multivalued
// (a declaration with other permissions is replaced), and the client's
// rasputin groups mapper sends it as groups (flows.GroupsMapper, the one
// definition a groups-shaped app client's render shares, so the tile sweep
// and this write agree; geekdojo/geekdojo-brain#1205), created or replaced,
// never duplicated. No other mapper is touched. Both
// are read back: a missing one is ErrNotKept.
func (u *Users) EnsureGroupsClient(ctx context.Context, clientID string) error {
	attr := groupsAttr(clientID)
	p, err := u.profile(ctx)
	if err != nil {
		return err
	}
	if !declaredRight(p, attr) {
		if err := u.editProfile(ctx, func(attrs []any) []any {
			return append(withoutAttr(attrs, attr), groupsDeclaration(attr))
		}); err != nil {
			return err
		}
	}
	uuid, ms, err := u.clientMappers(ctx, clientID)
	if err != nil {
		return err
	}
	want := flows.GroupsMapper(clientID)
	cfg := map[string]any{}
	for k, v := range want.Config {
		cfg[k] = v
	}
	m := map[string]any{"name": want.Name, "protocol": want.Protocol, "protocolMapper": want.ProtocolMapper,
		"consentRequired": false, "config": cfg}
	path := u.groupsMappersPath(uuid)
	if i := slices.IndexFunc(ms, func(x map[string]any) bool { return x["name"] == flows.GroupsMapperName }); i >= 0 {
		id, _ := ms[i]["id"].(string)
		m["id"] = id
		if _, err := u.d.Admin.Admin(ctx, http.MethodPut, path+"/"+url.PathEscape(id), m, nil); err != nil {
			return fmt.Errorf("accounts: replace the client %s's groups mapper: %w", clientID, err)
		}
	} else if _, err := u.d.Admin.Admin(ctx, http.MethodPost, path, m, nil); err != nil {
		return fmt.Errorf("accounts: add the client %s's groups mapper: %w", clientID, err)
	}
	if p, err = u.profile(ctx); err != nil {
		return fmt.Errorf("accounts: read the change back: %w", err)
	}
	if _, ms, err = u.clientMappers(ctx, clientID); err != nil {
		return fmt.Errorf("accounts: read the change back: %w", err)
	}
	if !declaredRight(p, attr) || !slices.ContainsFunc(ms, groupsMapperKept(want)) {
		return ErrNotKept
	}
	return nil
}

// groupsMapperKept matches the rasputin groups mapper want as written: its
// name and protocol mapper, and a read config holding every key want sends,
// with its value.
func groupsMapperKept(want flows.AppMapper) func(map[string]any) bool {
	return func(m map[string]any) bool {
		cfg, _ := m["config"].(map[string]any)
		if m["name"] != want.Name || m["protocolMapper"] != want.ProtocolMapper {
			return false
		}
		for k, v := range want.Config {
			if cfg[k] != v {
				return false
			}
		}
		return true
	}
}

// GroupsAttrs is every account's rasputin_groups_* values: account id, then
// attribute, then values, from the full listing. An account with none is
// not in it.
func (u *Users) GroupsAttrs(ctx context.Context) (map[string]map[string][]string, error) {
	reps, err := u.listed(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string][]string{}
	for _, rep := range reps {
		id, _ := rep["id"].(string)
		if vs := groupsAttrsOf(rep); len(vs) > 0 {
			out[id] = vs
		}
	}
	return out, nil
}

// groupsAttrsOf is a representation's rasputin_groups_* attributes that hold
// a value.
func groupsAttrsOf(rep map[string]any) map[string][]string {
	attrs, _ := rep["attributes"].(map[string]any)
	out := map[string][]string{}
	for name := range attrs {
		if !strings.HasPrefix(name, flows.GroupsAttrPrefix) {
			continue
		}
		if vs := attrValues(rep, name); len(vs) > 0 {
			out[name] = vs
		}
	}
	return out
}

// DeclaredGroupsAttrs is the rasputin_groups_* attributes the user profile
// declares, by name.
func (u *Users) DeclaredGroupsAttrs(ctx context.Context) (map[string]bool, error) {
	p, err := u.profile(ctx)
	if err != nil {
		return nil, err
	}
	attrs, _ := p["attributes"].([]any)
	out := map[string]bool{}
	for _, a := range attrs {
		m, _ := a.(map[string]any)
		if n, _ := m["name"].(string); strings.HasPrefix(n, flows.GroupsAttrPrefix) {
			out[n] = true
		}
	}
	return out, nil
}

// SetGroupsAttrs makes want the account's whole set of rasputin_groups_*
// attributes, an attribute absent from want removed, and every other
// attribute left as read; then reads them back: another set is ErrNotKept.
// An account that doesn't exist is an error wrapping idclient.ErrNotFound.
func (u *Users) SetGroupsAttrs(ctx context.Context, sub string, want map[string][]string) error {
	err := u.write(ctx, sub, func(_, attrs map[string]any) {
		for name := range attrs {
			if strings.HasPrefix(name, flows.GroupsAttrPrefix) {
				delete(attrs, name)
			}
		}
		for name, vs := range want {
			if len(vs) == 0 {
				continue
			}
			out := make([]any, 0, len(vs))
			for _, v := range vs {
				out = append(out, v)
			}
			attrs[name] = out
		}
	})
	if err != nil {
		return err
	}
	rep, err := u.raw(ctx, sub)
	if err != nil {
		return fmt.Errorf("accounts: read the change back: %w", err)
	}
	if !sameGroupsAttrs(groupsAttrsOf(rep), want) {
		return ErrNotKept
	}
	return nil
}

// sameGroupsAttrs reports whether a and b hold the same values for the same
// attributes, an empty list counting as absent.
func sameGroupsAttrs(a, b map[string][]string) bool {
	names := map[string]bool{}
	for n, vs := range a {
		if len(vs) > 0 {
			names[n] = true
		}
	}
	for n, vs := range b {
		if len(vs) > 0 {
			names[n] = true
		}
	}
	for n := range names {
		if len(a[n]) == 0 || len(b[n]) == 0 || !sameSet(a[n], b[n]) {
			return false
		}
	}
	return true
}
