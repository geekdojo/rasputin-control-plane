package migrations

// m0001: the realm's one signing key (geekdojo/geekdojo-brain#1033,
// Identity 7.9). The baseline signs with Keycloak's rsa-generated provider,
// whose certificate expires and which Keycloak can re-mint. This installs
// the api-minted rasputin-signing key (a certificate that never expires and
// an explicit rasputin- kid), and only then deletes rsa-generated, so the
// realm always has an RS256 key. It is idempotent: an installed
// rasputin-signing is never minted again, and an absent rsa-generated is not
// deleted.

import (
	"context"
	"net/http"
	"net/url"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
)

// baselineSigningProvider is the baseline's generated RS256 key provider.
const baselineSigningProvider = "rsa-generated"

func applySigningKey(ctx context.Context, env Env) error {
	base := "/admin/realms/" + url.PathEscape(env.Realm)
	var comps []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if _, err := env.Admin.Admin(ctx, http.MethodGet, base+"/components?type="+url.QueryEscape(signingkey.KeyProviderType), nil, &comps); err != nil {
		return err
	}
	installed := false
	var generated []string
	for _, c := range comps {
		switch c.Name {
		case signingkey.ComponentName:
			installed = true
		case baselineSigningProvider:
			generated = append(generated, c.ID)
		}
	}
	if !installed {
		var realm struct {
			ID string `json:"id"`
		}
		if _, err := env.Admin.Admin(ctx, http.MethodGet, base, nil, &realm); err != nil {
			return err
		}
		m, err := signingkey.Mint(env.Rand, env.Now(), env.Realm)
		if err != nil {
			return err
		}
		_, err = env.Admin.Admin(ctx, http.MethodPost, base+"/components", m.Component(realm.ID), nil)
		m.Destroy()
		if err != nil {
			return err
		}
	}
	for _, id := range generated {
		if _, err := env.Admin.Admin(ctx, http.MethodDelete, base+"/components/"+url.PathEscape(id), nil, nil); err != nil {
			return err
		}
	}
	return nil
}
