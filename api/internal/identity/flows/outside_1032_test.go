package flows

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TC-1032-01: each variant's value is written out and pinned (ARCH-ID); 4,
// the retired administering variant's, belongs to none.
func TestVariant_TC1032_01_Values(t *testing.T) {
	want := map[Variant]int{HomeConsole: 0, HomeMesh: 1, AppAccount: 2, AppClients: 3, AdminsFirst: 5, NetworkDevices: 6}
	if len(Variants) != 6 {
		t.Fatalf("Variants has %d members, want 6", len(Variants))
	}
	for _, v := range Variants {
		n, ok := want[v]
		if !ok || int(v) != n {
			t.Errorf("variant %s = %d, want %d (listed %v)", v.Alias(), int(v), n, ok)
		}
		if int(v) == 4 {
			t.Errorf("variant %s holds the retired value 4", v.Alias())
		}
		if v.Stricter() != (int(v) == 5 || int(v) == 6) {
			t.Errorf("%s Stricter %v", v.Alias(), v.Stricter())
		}
	}
	if Variant(4).Alias() != "" {
		t.Errorf("Variant(4).Alias() = %q, want empty", Variant(4).Alias())
	}
	if _, ok := VariantByAlias("rasputin-signin-administering"); ok {
		t.Error("the administering alias still resolves")
	}
}

// TC-1032-02: no flow holds the administering branch or sentence; the
// any-door second-step marker stays admin-only; the theme lacks the key.
func TestRender_TC1032_02_AdministeringGone(t *testing.T) {
	const sentence = "Signing in to this app needs a second step."
	r := Render(Inputs{})
	for alias, nodes := range r.Flows {
		for _, s := range Flatten(alias, nodes) {
			if strings.Contains(s.Alias, "every-account") || strings.Contains(s.ConfigAlias, "every-account") {
				t.Errorf("%s holds %+v", alias, s)
			}
			if strings.HasPrefix(s.Config[denyMessageKey], sentence) {
				t.Errorf("%s denies with the administering sentence", alias)
			}
		}
	}
	if slices.Contains(Aliases(), "rasputin-signin-administering") {
		t.Error("Aliases still lists the administering flow")
	}
	if _, ok := AdminOnlyAttributes[MarkerSecondStepAny]; !ok {
		t.Errorf("%s is no longer admin-only", MarkerSecondStepAny)
	}
	theme := filepath.Join("..", "..", "..", "..", "ui", "identity-theme", "src", "login", "messages", "messages_en.properties")
	b, err := os.ReadFile(theme)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "rasputinDenyOutsideServerSecondStep") {
		t.Error("the theme still holds rasputinDenyOutsideServerSecondStep")
	}
}

// hashVectors are six catalog apps, one of each shape, rendered before
// geekdojo/geekdojo-brain#1032 to the pinned hashes below.
func hashVectors() map[string]AppClient {
	base := func(k ClientKind) AppClient {
		return AppClient{ClientID: AppClientID(testAppID), AppID: testAppID, Kind: k,
			RedirectURIs: []string{"https://vw.c1.internal/oidc/callback"}, PostLogoutURIs: []string{"https://vw.c1.internal/"},
			Scopes: []string{"openid", "email", "profile"}}
	}
	pub := base(KindPublic)
	owner := base(KindOwnerSecret)
	owner.PKCE = true
	groups := base(KindConfidential)
	groups.GroupsShape = true
	first := base(KindConfidential)
	first.AdminsFirst = true
	first.RoleClaim, first.RoleShape = "role", "string"
	back := base(KindConfidential)
	back.BackchannelURL = "https://api.c1.internal/api/identity/logout/app-x"
	back.AccessTokenSeconds = 600
	return map[string]AppClient{"public": pub, "confidential": confidentialApp(), "owner-typed": owner,
		"groups": groups, "admins-first": first, "backchannel": back}
}

// TC-1032-03: the Protocol and Name fields and the vault-key change leave
// every catalog app client's Hash as it was before them.
func TestRenderAppClient_TC1032_03_HashesPinned(t *testing.T) {
	pinned := map[string]string{
		"public":       "f79eab532f3cf8f4086bd4434d09f6c553aa98903d6cd72fcb3d2f3410939a43",
		"confidential": "43eede15feaca3074b11aeb8624017955f8a6723dddb2c0f6f5b874219c2ff6d",
		"owner-typed":  "0eca18888f844791fd17324894686dd12f237757161413211d0dc7e23caed4b4",
		"groups":       "32d2148443a3b2fa0e8aa8952a6ba5bf4af2b920ffe7fabd9f035c7378509c7b",
		"admins-first": "2f8dceeb6340c3250f5683981b46b709d2b88de56cbaca881d2633f24f66aae8",
		"backchannel":  "8fad80dbd078546d87c7487710f13ae26dcbd0c666d80a5b7e3081e256dd1996",
	}
	for name, a := range hashVectors() {
		if got := RenderAppClient(a).Hash(); got != pinned[name] {
			t.Errorf("%s: Hash %s, want %s", name, got, pinned[name])
		}
	}
	if VaultKey("x") != "app-x-oidc" || ClientVaultKey("ext-1") != "ext-1-oidc" {
		t.Errorf("VaultKey(x) = %q, ClientVaultKey(ext-1) = %q", VaultKey("x"), ClientVaultKey("ext-1"))
	}
	if SecretRef("x") != "${vault.app-x-oidc}" {
		t.Errorf("SecretRef(x) = %q", SecretRef("x"))
	}
	if r := RenderAppClient(confidentialApp()); r.Secret != SecretRef(testAppID) || r.Protocol != "" || r.Name != "" {
		t.Errorf("confidential app: secret %q protocol %q name %q", r.Secret, r.Protocol, r.Name)
	}
	// F-1032-22: a catalog app's reference follows its app id even when its
	// client id is another; only an outside client, with no app id, is keyed
	// by its client id.
	other := confidentialApp()
	other.ClientID = "rules-other-app"
	if r := RenderAppClient(other); r.Secret != SecretRef(testAppID) {
		t.Errorf("catalog app with client id %q: secret %q, want %q", other.ClientID, r.Secret, SecretRef(testAppID))
	}
	if r := RenderAppClient(AppClient{ClientID: "ext-1", Kind: KindOwnerSecret}); r.Secret != "${vault.ext-1-oidc}" {
		t.Errorf("outside client: secret %q, want ${vault.ext-1-oidc}", r.Secret)
	}
}

// TC-1032-04: an outside SAML device and server render to the listed client.
func TestRenderSAMLClient_TC1032_04(t *testing.T) {
	acs := []string{"https://fw.example/saml/acs", "https://fw2.example/saml/acs"}
	wantAttrs := map[string]string{
		"saml.server.signature": "true", "saml.assertion.signature": "true", "saml.signature.algorithm": "RSA_SHA256",
		"saml.client.signature": "false", "saml.encrypt": "false", "saml.artifact.binding": "false",
		"saml.force.post.binding": "true", "saml_name_id_format": "username", "saml_force_name_id_format": "true",
		"saml_assertion_consumer_url_post": acs[0],
	}
	for _, device := range []bool{true, false} {
		r := RenderSAMLClient(SAMLClient{EntityID: "https://fw.example/saml", Name: "Firebox", ACS: acs, RoleAttribute: "role", Device: device})
		if r.Protocol != "saml" || r.ClientID != "https://fw.example/saml" || r.Name != "Firebox" {
			t.Errorf("device %v: protocol %q client %q name %q", device, r.Protocol, r.ClientID, r.Name)
		}
		if !slices.Equal(r.RedirectURIs, acs) || len(r.DefaultScopes) != 0 || len(r.OptionalScopes) != 0 || r.DefaultScopes == nil {
			t.Errorf("device %v: redirects %v scopes %v %v", device, r.RedirectURIs, r.DefaultScopes, r.OptionalScopes)
		}
		set := map[string]string{}
		for k, v := range r.Attributes {
			if v != "" {
				set[k] = v
			}
		}
		if !maps.Equal(set, wantAttrs) {
			t.Errorf("device %v: attributes %v, want %v", device, set, wantAttrs)
		}
		for _, k := range []string{"saml_single_logout_service_url_post", "saml_single_logout_service_url_redirect",
			"saml_artifact_resolution_service_url", "saml.metadata.descriptor.url", "saml_idp_initiated_sso_url_name"} {
			if v, ok := r.Attributes[k]; !ok || v != "" {
				t.Errorf("device %v: %s = %q (owned %v), want held absent", device, k, v, ok)
			}
		}
		wantAttr, wantBinding := "rasputin_app_role", AppClients
		if device {
			wantAttr, wantBinding = "rasputin_network", NetworkDevices
		}
		// The config is exactly what the identity service stores back: no key
		// whose value is "" (F-1032-21).
		wantConfig := map[string]string{
			"user.attribute": wantAttr, "attribute.name": "role", "attribute.nameformat": "Basic", "aggregate.attrs": "false",
		}
		if len(r.Mappers) != 1 || r.Mappers[0].Name != "rasputin role" || r.Mappers[0].ProtocolMapper != "saml-user-attribute-mapper" ||
			!maps.Equal(r.Mappers[0].Config, wantConfig) {
			t.Errorf("device %v: mappers %+v, want config %v", device, r.Mappers, wantConfig)
		}
		if r.Binding != wantBinding || !r.Switches["enabled"] {
			t.Errorf("device %v: binding %v enabled %v", device, r.Binding, r.Switches["enabled"])
		}
		if r.Secret != "" {
			t.Errorf("device %v: secret %q", device, r.Secret)
		}
	}
	if r := RenderSAMLClient(SAMLClient{EntityID: "urn:x:y", ACS: acs, Device: true}); len(r.Mappers) != 0 {
		t.Errorf("no role attribute: mappers %+v, want none", r.Mappers)
	}
}
