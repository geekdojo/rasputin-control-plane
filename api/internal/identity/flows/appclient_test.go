package flows

import (
	"slices"
	"testing"
)

const testAppID = "01JQ3K7Z9V2M8X4N6R5T0B1C2D"

func confidentialApp() AppClient {
	return AppClient{
		ClientID: AppClientID(testAppID), AppID: testAppID, Kind: KindConfidential,
		RedirectURIs:    []string{"https://vw.c1.internal/oidc/callback", "https://vw.lan.c1.internal/oidc/callback"},
		NativeRedirects: []string{"com.example.app://callback"},
		PostLogoutURIs:  []string{"https://vw.c1.internal/", "https://vw.lan.c1.internal/"},
		Scopes:          []string{"openid", "email", "profile", "offline_access"},
		RoleClaim:       "app_role", RoleShape: "list",
	}
}

// TC-1027-04: the client settings per app-sso.md §4.2, for each kind.
func TestRenderAppClient_TC1027_04(t *testing.T) {
	r := RenderAppClient(confidentialApp())
	if r.Switches["publicClient"] || r.Secret != "${vault.app-"+testAppID+"-oidc}" {
		t.Errorf("confidential: publicClient %t secret %q", r.Switches["publicClient"], r.Secret)
	}
	for _, off := range []string{"implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled",
		"consentRequired", "fullScopeAllowed", "frontchannelLogout", "bearerOnly"} {
		if v, ok := r.Switches[off]; !ok || v {
			t.Errorf("%s = %t (owned %t), want false", off, v, ok)
		}
	}
	if !r.Switches["standardFlowEnabled"] || !r.Switches["enabled"] {
		t.Error("the standard flow is not on")
	}
	for _, k := range []string{"oauth2.device.authorization.grant.enabled", "oidc.ciba.grant.enabled", "standard.token.exchange.enabled"} {
		if r.Attributes[k] != "false" {
			t.Errorf("%s = %q, want false", k, r.Attributes[k])
		}
	}
	if r.Attributes[attrPKCE] != "" {
		t.Errorf("PKCE %q without pkce on a confidential client", r.Attributes[attrPKCE])
	}
	wantURIs := []string{"com.example.app://callback", "https://vw.c1.internal/oidc/callback", "https://vw.lan.c1.internal/oidc/callback"}
	if !slices.Equal(r.RedirectURIs, wantURIs) {
		t.Errorf("redirectUris %v, want %v", r.RedirectURIs, wantURIs)
	}
	if got := r.Attributes[attrLogout]; got != "https://vw.c1.internal/##https://vw.lan.c1.internal/" {
		t.Errorf("post-logout %q", got)
	}
	if len(r.WebOrigins) != 0 {
		t.Errorf("webOrigins %v, want empty", r.WebOrigins)
	}
	if !slices.Equal(r.DefaultScopes, []string{"basic", "email", "profile"}) || !slices.Equal(r.OptionalScopes, []string{"offline_access"}) {
		t.Errorf("scopes default %v optional %v", r.DefaultScopes, r.OptionalScopes)
	}
	for _, s := range slices.Concat(r.DefaultScopes, r.OptionalScopes) {
		if s == "rasputin-app-email" || s == "roles" || s == "openid" {
			t.Errorf("scope %s must never be bound", s)
		}
	}
	if len(r.Mappers) != 1 || r.Mappers[0].Config["multivalued"] != "true" || r.Mappers[0].Config["claim.name"] != "app_role" ||
		r.Mappers[0].Config["user.attribute"] != AppRoleAttribute || r.Mappers[0].ProtocolMapper != "oidc-usermodel-attribute-mapper" {
		t.Errorf("mappers %+v", r.Mappers)
	}
	if r.Attributes[attrLifespan] != "" {
		t.Errorf("lifespan %q with none set", r.Attributes[attrLifespan])
	}
	if r.Attributes[AttrDoor] != "app" || r.Attributes[AttrApp] != testAppID || r.Binding != AppClients {
		t.Errorf("door %q app %q binding %v", r.Attributes[AttrDoor], r.Attributes[AttrApp], r.Binding)
	}

	pub := confidentialApp()
	pub.Kind, pub.RoleShape, pub.AccessTokenSeconds, pub.Scopes = KindPublic, "string", 600, []string{"openid"}
	p := RenderAppClient(pub)
	if !p.Switches["publicClient"] || p.Secret != "" || p.Attributes[attrPKCE] != "S256" {
		t.Errorf("public: publicClient %t secret %q pkce %q", p.Switches["publicClient"], p.Secret, p.Attributes[attrPKCE])
	}
	if p.Mappers[0].Config["multivalued"] != "false" || p.Attributes[attrLifespan] != "600" {
		t.Errorf("public: multivalued %q lifespan %q", p.Mappers[0].Config["multivalued"], p.Attributes[attrLifespan])
	}
	if !slices.Equal(p.DefaultScopes, []string{"basic"}) || len(p.OptionalScopes) != 0 {
		t.Errorf("openid alone binds %v %v, want basic only", p.DefaultScopes, p.OptionalScopes)
	}

	own := confidentialApp()
	own.Kind, own.PKCE, own.RoleClaim = KindOwnerSecret, true, ""
	o := RenderAppClient(own)
	// TC-1028-02: a tile with no role gets the default role claim, not none.
	if o.Switches["publicClient"] || o.Secret != SecretRef(testAppID) || o.Attributes[attrPKCE] != "S256" ||
		len(o.Mappers) != 1 || o.Mappers[0].Config["claim.name"] != DefaultRoleClaim {
		t.Errorf("owner-secret: %+v", o)
	}
}

// TC-1027-04: the hash is stable, and changes with any owned field.
func TestAppClientRules_Hash_TC1027_04(t *testing.T) {
	base := RenderAppClient(confidentialApp()).Hash()
	if RenderAppClient(confidentialApp()).Hash() != base || len(base) != 64 {
		t.Fatal("the hash is not stable")
	}
	for name, change := range map[string]func(*AppClient){
		"redirect":  func(a *AppClient) { a.RedirectURIs = a.RedirectURIs[:1] },
		"native":    func(a *AppClient) { a.NativeRedirects = nil },
		"logout":    func(a *AppClient) { a.PostLogoutURIs = nil },
		"scopes":    func(a *AppClient) { a.Scopes = []string{"openid"} },
		"role":      func(a *AppClient) { a.RoleShape = "string" },
		"kind":      func(a *AppClient) { a.Kind = KindPublic },
		"pkce":      func(a *AppClient) { a.PKCE = true },
		"lifespan":  func(a *AppClient) { a.AccessTokenSeconds = 300 },
		"client id": func(a *AppClient) { a.ClientID = "app-other" },
	} {
		a := confidentialApp()
		change(&a)
		if RenderAppClient(a).Hash() == base {
			t.Errorf("%s: the hash did not change", name)
		}
	}
}

// TC-1027-04 (F-1027-16): OwnedScope is false for every claim- scope, true
// for every other.
func TestOwnedScope_TC1027_04(t *testing.T) {
	for _, s := range []string{"claim-team", "claim-", "claim-x-y"} {
		if OwnedScope(s) {
			t.Errorf("OwnedScope(%q) = true", s)
		}
	}
	for _, s := range []string{"basic", "email", "roles", "web-origins", "offline_access", "acr", "claims"} {
		if !OwnedScope(s) {
			t.Errorf("OwnedScope(%q) = false", s)
		}
	}
	if id, ok := AppIDOf(AppClientID(testAppID)); !ok || id != testAppID {
		t.Errorf("AppIDOf = %q %t", id, ok)
	}
	if _, ok := AppIDOf("rasputin-console"); ok {
		t.Error("an own client read as an app client")
	}
}
