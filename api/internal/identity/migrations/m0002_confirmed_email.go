package migrations

// m0002: the confirmed email (geekdojo/geekdojo-brain#1027, Identity 7.3;
// app-sso.md §4.2, §5.1). An app client binds the realm's built-in email
// scope, because that is the scope an app asks for by name. Its stock mappers
// hand over whatever address the person typed, and email_verified beside it.
// So this makes that scope carry exactly one mapper, "confirmed email", which
// reads the confirmed address alone (rasputin_email), and deletes every other
// mapper on it. It also creates rasputin-app-email and its mapper on a realm
// imported before the baseline defined it (v2026.11.3's), and leaves the
// baseline's own unchanged. It is idempotent: a realm already in that state
// is read and nothing is written.

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
)

// ConfirmedEmailMapper is the one "confirmed email" mapper, identical to the
// baseline's rasputin-app-email mapper (identity/realm-baseline.json).
func ConfirmedEmailMapper() ScopeMapper {
	return ScopeMapper{
		Name: "confirmed email", Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-attribute-mapper",
		Config: map[string]string{
			"user.attribute": "rasputin_email", "claim.name": "email", "jsonType.label": "String",
			"multivalued": "false", "id.token.claim": "true", "access.token.claim": "true",
			"userinfo.token.claim": "true", "introspection.token.claim": "true",
		},
	}
}

// ScopeMapper is a client scope's protocol mapper as the Admin API
// represents it.
type ScopeMapper struct {
	ID             string            `json:"id,omitempty"`
	Name           string            `json:"name"`
	Protocol       string            `json:"protocol"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

// same reports whether m is want, ignoring the id.
func (m ScopeMapper) same(want ScopeMapper) bool {
	return m.Name == want.Name && m.Protocol == want.Protocol && m.ProtocolMapper == want.ProtocolMapper &&
		maps.Equal(m.Config, want.Config)
}

// The two scopes m0002 writes.
const (
	emailScope    = "email"
	appEmailScope = "rasputin-app-email"
)

func applyConfirmedEmail(ctx context.Context, env Env) error {
	base := "/admin/realms/" + url.PathEscape(env.Realm) + "/client-scopes"
	var scopes []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if _, err := env.Admin.Admin(ctx, http.MethodGet, base, nil, &scopes); err != nil {
		return err
	}
	ids := map[string]string{}
	for _, s := range scopes {
		ids[s.Name] = s.ID
	}
	want := ConfirmedEmailMapper()

	if _, ok := ids[appEmailScope]; !ok {
		body := map[string]any{
			"name": appEmailScope, "protocol": "openid-connect",
			"attributes":      map[string]string{"include.in.token.scope": "false", "display.on.consent.screen": "false"},
			"protocolMappers": []ScopeMapper{want},
		}
		if _, err := env.Admin.Admin(ctx, http.MethodPost, base, body, nil); err != nil {
			return err
		}
	} else if err := ensureMapper(ctx, env, base, ids[appEmailScope], want, false); err != nil {
		return err
	}

	id, ok := ids[emailScope]
	if !ok {
		return fmt.Errorf("migrations: the realm has no %s client scope", emailScope)
	}
	return ensureMapper(ctx, env, base, id, want, true)
}

// ensureMapper makes scope id carry want. With only set, every other mapper
// on it is deleted, and a mapper named like want that differs is replaced;
// without, a scope that already has a mapper by want's name is left alone.
func ensureMapper(ctx context.Context, env Env, base, id string, want ScopeMapper, only bool) error {
	models := base + "/" + url.PathEscape(id) + "/protocol-mappers/models"
	var have []ScopeMapper
	if _, err := env.Admin.Admin(ctx, http.MethodGet, models, nil, &have); err != nil {
		return err
	}
	present := false
	for _, m := range have {
		switch {
		case m.same(want) && !present:
			present = true
		case !only && m.Name == want.Name:
			present = true
		case only:
			if _, err := env.Admin.Admin(ctx, http.MethodDelete, models+"/"+url.PathEscape(m.ID), nil, nil); err != nil {
				return err
			}
		}
	}
	if present {
		return nil
	}
	_, err := env.Admin.Admin(ctx, http.MethodPost, models, want, nil)
	return err
}
