package api

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// ssoBundleTile is a live, installable tile that signs people in with the
// cluster's account (Immich's shape), valid at contract 1.9.
func ssoBundleTile() tileschema.BundleTile {
	bt := oneTileBundle(upgradeCatalogVersion, "photos").Tiles[0]
	image := "e/photos:1@sha256:" + strings.Repeat("d", 64)
	bt.Tile.Status = ""
	bt.Tile.Requires = []string{tileschema.CapabilityWebPort, tileschema.CapabilitySSO}
	bt.Tile.Ports = []tileschema.Port{{Name: "web", Container: 2283, Published: 2283, Web: true}}
	bt.Tile.SSO = &tileschema.SSO{
		Delivery: "manual", Client: "public", PKCE: true, URLs: "request", AccountKey: "sub", ClaimShape: "role",
		RedirectPaths: []string{"/auth/login"},
		Role:          &tileschema.SSORole{Claim: "photos_role", Shape: "string"},
		Logout:        &tileschema.SSOLogout{BackchannelPath: "/api/oauth/backchannel-logout"},
	}
	bt.Compose = "services:\n  photos:\n    image: " + image + "\n    environment:\n      NODE_EXTRA_CA_CERTS: /etc/rasputin/ca.pem\n" +
		"    configs: [{source: rasputin_ca, target: /etc/rasputin/ca.pem, mode: 0444}]\n" +
		"configs:\n  rasputin_ca: {environment: RASPUTIN_PLATFORM_CA_PEM}\n"
	bt.Tile.ComposeYAML = bt.Compose
	bt.Safety = tileschema.SafetyFacts{Images: []string{image}}
	return bt
}

// TC-1029-30 (TC-1026-24): installing an sso tile through the catalog
// stores its sso block exactly; a plain tile's app has none.
func TestCatalogInstall_TC1029_30_KeepsSSO(t *testing.T) {
	bt := ssoBundleTile()
	if err := tileschema.ValidateTile(bt.Tile); err != nil {
		t.Fatalf("the fixture is not a valid sso tile: %v", err)
	}
	f, cookie, _, _ := upgradeFixtureWith(t, bt)
	w := f.do(t, http.MethodPost, "/api/catalog/photos/install", `{"targetNode":"n1"}`, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("install: %d %s", w.Code, w.Body.String())
	}
	created := decodeBody[apps.App](t, w.Body.String())
	got, err := f.appsStore.Get(f.ctx, created.ID)
	if err != nil || got == nil {
		t.Fatalf("Get: %v, %v", got, err)
	}
	if !reflect.DeepEqual(got.SSO, bt.Tile.SSO) {
		t.Errorf("stored sso %+v, want %+v", got.SSO, bt.Tile.SSO)
	}
	w = f.do(t, http.MethodPost, "/api/catalog/jellyfin/install", `{"targetNode":"n1"}`, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("install jellyfin: %d %s", w.Code, w.Body.String())
	}
	plain := decodeBody[apps.App](t, w.Body.String())
	if got, err := f.appsStore.Get(f.ctx, plain.ID); err != nil || got == nil || got.SSO != nil {
		t.Errorf("a plain tile's app: %+v %v, want no sso", got, err)
	}
}
