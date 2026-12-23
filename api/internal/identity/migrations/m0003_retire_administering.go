package migrations

// m0003: retire the administering sign-in flow (geekdojo/geekdojo-brain#1032,
// Identity 7.8; Bryce, 2026-12-22: "drop it"). The baseline froze its
// top-level flow, and converge built its sub-flows and configs on every
// realm it ran on; the variant is gone, so converge no longer owns it. This
// deletes the top-level flow by its id, which deletes its sub-flows and
// their configs too (third-party-capabilities T412). A realm without it is
// read and nothing is written.

import (
	"context"
	"net/http"
	"net/url"
)

// administeringAlias is the retired flow's top-level alias.
const administeringAlias = "rasputin-signin-administering"

func applyRetireAdministering(ctx context.Context, env Env) error {
	base := "/admin/realms/" + url.PathEscape(env.Realm) + "/authentication/flows"
	var top []struct {
		ID    string `json:"id"`
		Alias string `json:"alias"`
	}
	if _, err := env.Admin.Admin(ctx, http.MethodGet, base, nil, &top); err != nil {
		return err
	}
	for _, f := range top {
		if f.Alias == administeringAlias && f.ID != "" {
			_, err := env.Admin.Admin(ctx, http.MethodDelete, base+"/"+url.PathEscape(f.ID), nil, nil)
			return err
		}
	}
	return nil
}
