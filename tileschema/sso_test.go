package tileschema

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// withSSOKnown registers tile.sso for one test, so the sso rules run through
// the same ValidateTile path the publisher and the reader will take once the
// switch-on story records the capability. No test in this package runs in
// parallel, so the shared map is safe to touch (TC-780-07's precedent).
func withSSOKnown(t *testing.T) {
	t.Helper()
	KnownCapabilities[CapabilitySSO] = true
	t.Cleanup(func() { delete(KnownCapabilities, CapabilitySSO) })
}

func intPtr(v int) *int { return &v }

// caCompose is a compose whose service mounts the controlplane CA as §3.2
// writes it, plus the extra environment lines given.
func caCompose(service string, env ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "services:\n  %s:\n    environment:\n", service)
	for _, e := range env {
		fmt.Fprintf(&b, "      %s\n", e)
	}
	fmt.Fprintf(&b, "    configs: [{source: rasputin_ca, target: /etc/rasputin/ca.pem, mode: 0444}]\n")
	fmt.Fprintf(&b, "configs:\n  rasputin_ca: {environment: RASPUTIN_PLATFORM_CA_PEM}\n")
	return b.String()
}

// caConfigs is what the publisher reads from caCompose.
func caConfigs(service string, mode *int) ComposeConfigs {
	return ComposeConfigs{
		EnvSources: map[string]string{"rasputin_ca": PlatformCAPEMKey},
		Mounts:     []ConfigMount{{Service: service, Config: "rasputin_ca", Mode: mode}},
	}
}

// vaultwardenTile is TC-1025-22's Vaultwarden: env, confidential, single,
// offline_access, a 600-second token, compose as app-sso.md §3.2. It also
// carries ${secret:admin-token}, a value no refusal may ever name.
func vaultwardenTile() Tile {
	t := okTile()
	t.ID = "vaultwarden"
	t.Requires = []string{CapabilityTileSecrets, CapabilitySSO}
	t.ComposeYAML = caCompose("vaultwarden",
		"DOMAIN: ${RASPUTIN_PLATFORM_APP_URL}",
		"SSO_ENABLED: ${RASPUTIN_PLATFORM_SSO_ENABLED}",
		"SSO_ONLY: ${RASPUTIN_PLATFORM_SSO_ENABLED}",
		"SIGNUPS_ALLOWED: ${RASPUTIN_PLATFORM_LOCAL_LOGIN}",
		"SSO_AUTHORITY: ${RASPUTIN_PLATFORM_ISSUER}",
		"SSO_CLIENT_ID: ${RASPUTIN_PLATFORM_CLIENT_ID}",
		"SSO_CLIENT_SECRET: ${secret:oidc-client-secret}",
		"ADMIN_TOKEN: ${secret:admin-token}",
		`SSO_SCOPES: "email profile offline_access"`,
		"SSL_CERT_FILE: /etc/rasputin/ca.pem",
		"SSL_CERT_DIR: /etc/ssl/certs",
	)
	t.SSO = &SSO{
		Delivery: "env", Client: "confidential", URLs: "single", AccountKey: "sub", ClaimShape: "role",
		RedirectPaths:         []string{"/identity/connect/oidc-signin"},
		Scopes:                []string{"email", "profile", "offline_access"},
		MinAccessTokenSeconds: 600,
	}
	return t
}

// immichTile is TC-1025-22's Immich: manual, public + pkce, request, a native
// redirect, role immich_role, back-channel logout on a plaintext web port.
func immichTile() Tile {
	t := okTile()
	t.ID = "immich"
	t.Requires = []string{CapabilitySSO}
	t.ComposeYAML = caCompose("immich-server", "NODE_EXTRA_CA_CERTS: /etc/rasputin/ca.pem")
	t.SSO = &SSO{
		Delivery: "manual", Client: "public", PKCE: true, URLs: "request", AccountKey: "sub", ClaimShape: "role",
		RedirectPaths:   []string{"/auth/login", "/user-settings"},
		NativeRedirects: []string{"app.immich:///oauth-callback"},
		Role:            &SSORole{Claim: "immich_role", Shape: "string"},
		Logout:          &SSOLogout{BackchannelPath: "/api/oauth/backchannel-logout"},
	}
	return t
}

// audiobookshelfTile is TC-1025-22's Audiobookshelf: manual, owner-secret,
// request, a native redirect, role groups. The owner types the client secret
// into the app, so the compose never uses it.
func audiobookshelfTile() Tile {
	t := okTile()
	t.ID = "audiobookshelf"
	t.Requires = []string{CapabilityOperatorSecrets, CapabilitySSO}
	t.OperatorSecrets = []OperatorSecret{{Name: SSOClientSecretName, Label: "OpenID client secret"}}
	t.ComposeYAML = caCompose("audiobookshelf", "NODE_EXTRA_CA_CERTS: /etc/rasputin/ca.pem")
	t.SSO = &SSO{
		Delivery: "manual", Client: "owner-secret", URLs: "request", AccountKey: "sub", ClaimShape: "role",
		RedirectPaths:   []string{"/auth/openid/callback", "/auth/openid/mobile-redirect"},
		NativeRedirects: []string{"audiobookshelf://oauth"},
		Role:            &SSORole{Claim: "groups", Shape: "list"},
	}
	return t
}

// homeAssistantTile is TC-1025-22's Home Assistant: manual, public + pkce,
// role roles.
func homeAssistantTile() Tile {
	t := okTile()
	t.ID = "home-assistant"
	t.Requires = []string{CapabilitySSO}
	t.ComposeYAML = caCompose("homeassistant")
	t.SSO = &SSO{
		Delivery: "manual", Client: "public", PKCE: true, URLs: "request", AccountKey: "username", ClaimShape: "role",
		RedirectPaths: []string{"/auth/oidc/callback"},
		Role:          &SSORole{Claim: "roles", Shape: "list"},
	}
	return t
}

// ssoRefusal is one tile the sso rules refuse, and the fragments its error
// must carry.
type ssoRefusal struct {
	tc, why string
	base    func() Tile
	mut     func(*Tile)
	want    []string
}

// ssoRefusals is every TC-1025-01 to -16 refusal, shared by the error test and
// the TC-1025-23 sentence test so the two cover the same rows.
func ssoRefusals() []ssoRefusal {
	vw := vaultwardenTile
	var rows []ssoRefusal
	add := func(tc, why string, base func() Tile, mut func(*Tile), want ...string) {
		rows = append(rows, ssoRefusal{tc, why, base, mut, want})
	}

	// TC-1025-01: sso without tile.sso.
	add("TC-1025-01", "sso block without tile.sso", vw, func(x *Tile) { x.Requires = []string{CapabilityTileSecrets} },
		"requires", `"tile.sso"`, "add it")
	// TC-1025-02: tile.sso without sso.
	add("TC-1025-02", "tile.sso without sso", vw, func(x *Tile) { x.SSO = nil }, `"tile.sso"`, "sso block is missing")

	// TC-1025-03: the four required enums, absent (the zero value), blank and
	// unknown, and an empty block.
	legal := map[string]string{"delivery": "env|manual", "client": "confidential|public|owner-secret", "urls": "request|single", "accountKey": "sub|username"}
	set := map[string]func(*SSO, string){
		"delivery":   func(s *SSO, v string) { s.Delivery = v },
		"client":     func(s *SSO, v string) { s.Client = v },
		"urls":       func(s *SSO, v string) { s.URLs = v },
		"accountKey": func(s *SSO, v string) { s.AccountKey = v },
	}
	for _, field := range []string{"delivery", "client", "urls", "accountKey"} {
		for _, v := range []string{"", "  ", "oidc"} {
			field, v := field, v
			add("TC-1025-03", fmt.Sprintf("%s %q", field, v), vw, func(x *Tile) { set[field](x.SSO, v) },
				"sso."+field, legal[field], "no default")
		}
	}
	add("TC-1025-03", "empty sso block", vw, func(x *Tile) { x.SSO = &SSO{} }, "sso.delivery", "env|manual", "no default")

	// TC-1025-04 to -06: delivery and client, both ways, and PKCE.
	add("TC-1025-04", "manual with confidential", vw, func(x *Tile) { x.SSO.Delivery = "manual" },
		"sso.delivery", "sso.client", `"public"`, `"owner-secret"`)
	add("TC-1025-05", "public without pkce", immichTile, func(x *Tile) { x.SSO.PKCE = false },
		"sso.pkce", "public client requires PKCE")
	add("TC-1025-06", "env with public", immichTile, func(x *Tile) { x.SSO.Delivery = "env" },
		"sso.client", "sso.delivery", "public and owner-secret clients are for manual delivery")
	add("TC-1025-06", "env with owner-secret", audiobookshelfTile, func(x *Tile) { x.SSO.Delivery = "env" },
		"sso.client", "sso.delivery", "public and owner-secret clients are for manual delivery")

	// TC-1025-07: the confidential client's secret.
	add("TC-1025-07", "(a) confidential without tile.secrets", vw, func(x *Tile) {
		x.Requires = []string{CapabilitySSO}
		x.ComposeYAML = caCompose("vaultwarden", "SSO_AUTHORITY: ${RASPUTIN_PLATFORM_ISSUER}")
	}, `"tile.secrets"`)
	add("TC-1025-07", "(b) compose never uses the client secret", vw, func(x *Tile) {
		x.ComposeYAML = strings.Replace(x.ComposeYAML, "${secret:oidc-client-secret}", "literal", 1)
	}, "${secret:oidc-client-secret}")

	// TC-1025-08: owner-secret and the validateOperatorSecrets exemption.
	add("TC-1025-08", "(a) owner-secret without the declaration", audiobookshelfTile, func(x *Tile) {
		x.OperatorSecrets = nil
		x.Requires = []string{CapabilitySSO}
	}, "operatorSecrets", `"oidc-client-secret"`)
	add("TC-1025-08", "(c) unused declaration on a confidential client", vw, func(x *Tile) {
		x.Requires = append(x.Requires, CapabilityOperatorSecrets)
		x.OperatorSecrets = []OperatorSecret{{Name: SSOClientSecretName, Label: "Client secret"}}
		x.ComposeYAML = strings.Replace(x.ComposeYAML, "${secret:oidc-client-secret}", "literal", 1)
	}, "the compose never uses ${secret:oidc-client-secret}")
	add("TC-1025-08", "(d) unused declaration on a tile without sso", okTile, func(x *Tile) {
		x.ID = "plain-declares"
		x.Requires = []string{CapabilityOperatorSecrets}
		x.OperatorSecrets = []OperatorSecret{{Name: SSOClientSecretName, Label: "Client secret"}}
	}, "the compose never uses ${secret:oidc-client-secret}")
	add("TC-1025-08", "(e) owner-secret declaring a different unused secret", audiobookshelfTile, func(x *Tile) {
		x.OperatorSecrets = []OperatorSecret{{Name: "other", Label: "Other"}}
	}, "the compose never uses ${secret:other}")

	// TC-1025-09: the web port, and a plaintext one for the back-channel.
	add("TC-1025-09", "no web port", vw, func(x *Tile) { x.Ports[0].Web = false }, "web port")
	add("TC-1025-09", "back-channel on a tls web port", immichTile, func(x *Tile) { x.Ports[0].TLS = true },
		"backchannelPath", "plaintext")

	// TC-1025-10: exact paths in all three places.
	for _, bad := range []string{"/cb*", "/cb?x", "/cb#x", "/c b", `/c\b`, "/a/../b", "//evil", "cb", ""} {
		bad := bad
		q := fmt.Sprintf("%q", bad)
		add("TC-1025-10", "redirectPaths "+q, vw, func(x *Tile) { x.SSO.RedirectPaths = []string{"/ok", bad} },
			"sso.redirectPaths[1] "+q, "wildcards and query strings are not allowed")
		add("TC-1025-10", "postLogoutPaths "+q, vw, func(x *Tile) { x.SSO.PostLogoutPaths = []string{bad} },
			"sso.postLogoutPaths[0] "+q, "wildcards and query strings are not allowed")
		add("TC-1025-10", "backchannelPath "+q, immichTile, func(x *Tile) { x.SSO.Logout.BackchannelPath = bad },
			"sso.logout.backchannelPath "+q, "wildcards and query strings are not allowed")
	}
	add("TC-1025-10", "absent redirectPaths", vw, func(x *Tile) { x.SSO.RedirectPaths = nil }, "sso.redirectPaths is empty")
	add("TC-1025-10", "empty redirectPaths", vw, func(x *Tile) { x.SSO.RedirectPaths = []string{} }, "sso.redirectPaths is empty")

	// TC-1025-11: native redirects.
	for _, c := range []struct{ uri, defect string }{
		{"http://x/cb", `scheme "http"`},
		{"https://x/cb", `scheme "https"`},
		{"app.immich:///cb*", "wildcard or fragment"},
		{"app.immich:///cb#f", "wildcard or fragment"},
		{"noscheme", "no <scheme>://"},
		{"javascript://x", `scheme "javascript"`},
		{"JavaScript://x", `scheme "javascript"`},
		{"javascript:alert(1)", "no <scheme>://"},
		{"data://x", `scheme "data"`},
		{"file:///x", `scheme "file"`},
		{"vbscript://x", `scheme "vbscript"`},
		{"blob://x", `scheme "blob"`},
		{"about://x", `scheme "about"`},
		{"ftp://x", `scheme "ftp"`},
		{"ws://x", `scheme "ws"`},
		{"wss://x", `scheme "wss"`},
		{"%zz://x", "does not parse"},
	} {
		c := c
		add("TC-1025-11", c.uri, immichTile, func(x *Tile) { x.SSO.NativeRedirects = []string{c.uri} },
			"sso.nativeRedirects[0]", c.defect)
	}

	// TC-1025-12: scopes, and groups is not one.
	add("TC-1025-12", "scope groups", vw, func(x *Tile) { x.SSO.Scopes = []string{"groups"} },
		`sso.scopes[0] "groups"`, "openid|email|profile|offline_access")
	add("TC-1025-12", "scope admin", vw, func(x *Tile) { x.SSO.Scopes = []string{"openid", "admin"} },
		`sso.scopes[1] "admin"`, "openid|email|profile|offline_access")

	// TC-1025-13: the role claim and shape.
	add("TC-1025-13", "shape absent", immichTile, func(x *Tile) { x.SSO.Role.Shape = "" }, "sso.role.shape", "list|string")
	add("TC-1025-13", "shape map", immichTile, func(x *Tile) { x.SSO.Role.Shape = "map" }, "sso.role.shape", "list|string")
	for _, claim := range []string{"", "Role", "1role", "a-b", "a.b", strings.Repeat("a", 64)} {
		claim := claim
		add("TC-1025-13", "claim "+claim, immichTile, func(x *Tile) { x.SSO.Role.Claim = claim },
			"sso.role.claim", "lowercase letter")
	}
	for _, claim := range []string{
		"sub", "iss", "aud", "exp", "iat", "nbf", "jti", "auth_time", "nonce", "acr", "amr", "azp",
		"sid", "at_hash", "c_hash", "typ", "scope", "session_state",
		"email", "email_verified", "name", "given_name", "family_name", "middle_name", "nickname",
		"preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo",
		"locale", "updated_at", "address", "phone_number", "phone_number_verified",
		"rasputin_roles",
	} {
		claim := claim
		add("TC-1025-13", "reserved claim "+claim, immichTile, func(x *Tile) { x.SSO.Role.Claim = claim },
			fmt.Sprintf("sso.role.claim %q is reserved", claim))
	}

	// TC-1025-14: the access-token floor.
	for _, v := range []int{-1, SSOMaxAccessTokenSeconds + 1} {
		v := v
		add("TC-1025-14", fmt.Sprint(v), vw, func(x *Tile) { x.SSO.MinAccessTokenSeconds = v },
			"sso.minAccessTokenSeconds", "0 to 600")
	}

	// TC-1025-15: cross-site posts.
	for _, v := range []string{"login", ""} {
		v := v
		add("TC-1025-15", fmt.Sprintf("%q", v), vw, func(x *Tile) { x.SSO.CrossSitePosts = []string{v} },
			"sso.crossSitePosts[0]", "auth|logout")
	}

	// TC-1025-16: the platform reference scan.
	for _, name := range []string{"RASPUTIN_PLATFORM_ISSUERX", "RASPUTIN_PLATFORM_TOKEN"} {
		name := name
		add("TC-1025-16", name, vw, func(x *Tile) { x.ComposeYAML += "# ${" + name + "}\n" },
			name+", which is not a platform value", strings.Join(platformEnvKeysWant, "|"))
	}
	add("TC-1025-16", "platform reference without sso", okTile, func(x *Tile) {
		x.ID = "plain-platform"
		x.ComposeYAML = "services:\n  app:\n    environment:\n      ISSUER: ${RASPUTIN_PLATFORM_ISSUER}\n"
	}, "RASPUTIN_PLATFORM_ISSUER", "no sso block")

	// TC-1205-01: a missing or blank claim shape is refused with the
	// required-enum sentence.
	for _, v := range []string{"", "   "} {
		v := v
		add("TC-1205-01", fmt.Sprintf("claimShape %q", v), vw, func(x *Tile) { x.SSO.ClaimShape = v },
			"sso.claimShape is required", "groups|role", "no default")
	}
	// TC-1205-02: an unknown claim shape is refused and named.
	for _, v := range []string{"groups,role", "Groups", "both"} {
		v := v
		add("TC-1205-02", fmt.Sprintf("claimShape %q", v), vw, func(x *Tile) { x.SSO.ClaimShape = v },
			fmt.Sprintf("sso.claimShape %q is not one of", v), "groups|role", "there is no default")
	}
	// TC-1205-03: groups together with a role block is a doubled shape.
	add("TC-1205-03", "claimShape groups with a role block", vw, func(x *Tile) {
		x.SSO.ClaimShape = "groups"
		x.SSO.Role = &SSORole{Claim: "groups", Shape: "list"}
	}, `sso.claimShape is "groups" but sso.role is also declared`, "an app receives one shape",
		"remove sso.role", `declare claimShape "role"`)
	return rows
}

// platformEnvKeysWant is §3.1's closed set, written out rather than read from
// the code under test.
var platformEnvKeysWant = []string{
	"RASPUTIN_PLATFORM_ISSUER",
	"RASPUTIN_PLATFORM_DISCOVERY_URL",
	"RASPUTIN_PLATFORM_CLIENT_ID",
	"RASPUTIN_PLATFORM_APP_URL",
	"RASPUTIN_PLATFORM_SSO_ENABLED",
	"RASPUTIN_PLATFORM_LOCAL_LOGIN",
	"RASPUTIN_PLATFORM_CA_PEM",
}

func (r ssoRefusal) tile() Tile {
	t := r.base()
	r.mut(&t)
	return t
}

// TC-1025-01 to -16: every refusal, through ValidateTile, names its field and
// its fix. TC-1025-23, first half: each error is a lowercase Go error with no
// closing full stop, and names no secret value.
func TestValidateTileRefusesABadSSOBlock(t *testing.T) {
	withSSOKnown(t)
	for _, r := range ssoRefusals() {
		t.Run(r.tc+" "+r.why, func(t *testing.T) {
			tile := r.tile()
			err := ValidateTile(tile)
			if err == nil {
				t.Fatalf("%s: accepted a tile with %s", r.tc, r.why)
			}
			msg := err.Error()
			for _, w := range r.want {
				if !strings.Contains(msg, w) {
					t.Errorf("%s: refusal %q does not contain %q", r.tc, msg, w)
				}
			}
			// TC-1025-23: ERR-MESSAGE's Go note (F-1025-11).
			if first, _ := utf8.DecodeRuneInString(msg); !unicode.IsLower(first) {
				t.Errorf("TC-1025-23 %s: error %q does not start lowercase", r.tc, msg)
			}
			if strings.HasSuffix(msg, ".") {
				t.Errorf("TC-1025-23 %s: error %q ends with a full stop", r.tc, msg)
			}
			assertNamesNoSecretValue(t, tile, msg)
		})
	}
}

// assertNamesNoSecretValue fails if msg names any ${secret:} token other than
// the client secret or one the tile itself declares, or the admin-token the
// Vaultwarden fixture carries but no refusal is about.
func assertNamesNoSecretValue(t *testing.T, tile Tile, msg string) {
	t.Helper()
	if strings.Contains(msg, "admin-token") {
		t.Errorf("TC-1025-23: %q names the admin-token secret", msg)
	}
	allowed := map[string]bool{SSOClientSecretName: true}
	for _, s := range tile.OperatorSecrets {
		allowed[s.Name] = true
	}
	rest := msg
	for {
		i := strings.Index(rest, SecretTokenPrefix)
		if i < 0 {
			return
		}
		rest = rest[i+len(SecretTokenPrefix):]
		name, _, _ := strings.Cut(rest, "}")
		if !allowed[name] {
			t.Errorf("TC-1025-23: %q names ${secret:%s}, which no field of the refusal authored", msg, name)
		}
	}
}

// bundleOf is a bundle of the given tiles, each with its compose moved beside
// it as the wire carries it.
func bundleOf(t *testing.T, tiles ...Tile) []byte {
	t.Helper()
	b := okBundle()
	b.Tiles = nil
	for _, tile := range tiles {
		compose := tile.ComposeYAML
		tile.ComposeYAML = ""
		b.Tiles = append(b.Tiles, BundleTile{Tile: tile, Compose: compose, Safety: okFacts()})
	}
	return mustJSON(t, b)
}

// TC-1025-23, second half: through ParseFetchedBundle, each refusal reaches
// the operator as a TileRejection whose Reason is the error as a sentence.
func TestSSORefusalReasonsAreSentences(t *testing.T) {
	withSSOKnown(t)
	for _, r := range ssoRefusals() {
		t.Run(r.tc+" "+r.why, func(t *testing.T) {
			tile := r.tile()
			tile.ID = "refused-tile"
			verr := ValidateTile(tile)
			if verr == nil {
				t.Fatalf("%s: ValidateTile accepted it", r.tc)
			}
			got, rejected, err := ParseFetchedBundle(bundleOf(t, tile, okTile()))
			if err != nil {
				t.Fatalf("one refused tile must cost one tile: %v", err)
			}
			if len(got.Tiles) != 1 || got.Tiles[0].Tile.ID != okTile().ID {
				t.Fatalf("want only the plain tile kept, got %+v", got.Tiles)
			}
			if len(rejected) != 1 || rejected[0].ID != "refused-tile" {
				t.Fatalf("want one rejection for refused-tile, got %+v", rejected)
			}
			reason := rejected[0].Reason
			msg := verr.Error()
			if want := strings.ToUpper(msg[:1]) + msg[1:] + "."; reason != want {
				t.Errorf("Reason = %q, want the error as a sentence %q", reason, want)
			}
			if first, _ := utf8.DecodeRuneInString(reason); !unicode.IsUpper(first) || !strings.HasSuffix(reason, ".") {
				t.Errorf("Reason %q is not a sentence", reason)
			}
			assertNamesNoSecretValue(t, tile, reason)
		})
	}
}

// TC-1025-01: with no registration, an sso tile that dropped tile.sso from
// requires passes the must-understand loop and is refused by rule 1.
func TestSSOBlockWithoutCapabilityIsRefusedAtThisHead(t *testing.T) {
	tile := vaultwardenTile()
	tile.Requires = []string{CapabilityTileSecrets}
	err := ValidateTile(tile)
	if err == nil {
		t.Fatal("an sso block without tile.sso in requires was accepted")
	}
	for _, w := range []string{"requires", `"tile.sso"`, "add it"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("refusal %q does not contain %q", err, w)
		}
	}
	if strings.Contains(err.Error(), "unknown capability") {
		t.Errorf("refusal %q is the must-understand one, not rule 1", err)
	}
}

// TC-1025-02, second half: `"sso": null` decodes as absent and is refused.
func TestSSONullIsAbsent(t *testing.T) {
	withSSOKnown(t)
	raw := mustJSON(t, vaultwardenTile())
	raw = []byte(strings.Replace(string(raw), `"sso":{`, `"sso":null,"was":{`, 1))
	var tile Tile
	if err := json.Unmarshal(raw, &tile); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if tile.SSO != nil {
		t.Fatalf(`"sso": null decoded to %+v, want nil`, tile.SSO)
	}
	tile.ComposeYAML = vaultwardenTile().ComposeYAML
	err := ValidateTile(tile)
	if err == nil || !strings.Contains(err.Error(), "sso block is missing") {
		t.Fatalf(`"sso": null with tile.sso: got %v, want the missing-block refusal`, err)
	}
}

// TC-1025-04 to -09, -12 to -15 and -22: each accepted shape returns nil.
func TestValidateTileAcceptsSSOShapes(t *testing.T) {
	withSSOKnown(t)
	cases := []struct {
		tc, why string
		base    func() Tile
		mut     func(*Tile)
	}{
		{"TC-1025-04", "manual with public and pkce", immichTile, func(*Tile) {}},
		{"TC-1025-04", "manual with owner-secret", audiobookshelfTile, func(*Tile) {}},
		{"TC-1025-05", "public with pkce", homeAssistantTile, func(*Tile) {}},
		{"TC-1025-06", "env with confidential", vaultwardenTile, func(*Tile) {}},
		{"TC-1025-07", "(c) preview with no compose", vaultwardenTile, func(x *Tile) {
			x.Status = StatusPreview
			x.ComposeYAML = ""
		}},
		{"TC-1025-08", "(b) owner-secret declaring an unused client secret", audiobookshelfTile, func(*Tile) {}},
		{"TC-1025-09", "back-channel on a plaintext web port", immichTile, func(*Tile) {}},
		{"TC-1025-10", "the four shipped paths", vaultwardenTile, func(x *Tile) {
			x.SSO.RedirectPaths = []string{"/identity/connect/oidc-signin", "/auth/login", "/api/auth/callback/custom", "/auth/oidc/callback"}
			x.SSO.PostLogoutPaths = []string{"/auth/login"}
		}},
		{"TC-1025-11", "audiobookshelf native redirect", audiobookshelfTile, func(*Tile) {}},
		{"TC-1025-11", "immich native redirect", immichTile, func(*Tile) {}},
		{"TC-1025-13", "absent role", vaultwardenTile, func(x *Tile) { x.SSO.Role = nil }},
		{"TC-1025-15", "auth and logout", vaultwardenTile, func(x *Tile) { x.SSO.CrossSitePosts = []string{"auth", "logout"} }},
	}
	for _, claim := range []string{"immich_role", "groups", "roles"} {
		for _, shape := range []string{"list", "string"} {
			claim, shape := claim, shape
			cases = append(cases, struct {
				tc, why string
				base    func() Tile
				mut     func(*Tile)
			}{"TC-1025-13", claim + " " + shape, immichTile, func(x *Tile) { x.SSO.Role = &SSORole{Claim: claim, Shape: shape} }})
		}
	}
	for _, v := range []int{0, 300, SSOMaxAccessTokenSeconds} {
		v := v
		cases = append(cases, struct {
			tc, why string
			base    func() Tile
			mut     func(*Tile)
		}{"TC-1025-14", fmt.Sprint(v), vaultwardenTile, func(x *Tile) { x.SSO.MinAccessTokenSeconds = v }})
	}
	all := []string{"openid", "email", "profile", "offline_access"}
	for mask := range 1 << len(all) {
		var subset []string
		for i, s := range all {
			if mask&(1<<i) != 0 {
				subset = append(subset, s)
			}
		}
		cases = append(cases, struct {
			tc, why string
			base    func() Tile
			mut     func(*Tile)
		}{"TC-1025-12", fmt.Sprint(subset), vaultwardenTile, func(x *Tile) { x.SSO.Scopes = subset }})
	}
	for _, c := range cases {
		t.Run(c.tc+" "+c.why, func(t *testing.T) {
			tile := c.base()
			c.mut(&tile)
			if err := ValidateTile(tile); err != nil {
				t.Fatalf("%s: %s was refused: %v", c.tc, c.why, err)
			}
		})
	}
}

// TC-1025-12: no JSON field anywhere under SSO is named groups. The shape is
// declared by claimShape (geekdojo/geekdojo-brain#1205), never by a field of
// that name, so one claim still never carries two meanings.
func TestSSOHasNoGroupsField(t *testing.T) {
	for _, line := range wireSurface(reflect.TypeOf(SSO{})) {
		path, _, _ := strings.Cut(line, " ")
		parts := strings.Split(path, ".")
		if strings.TrimSuffix(parts[len(parts)-1], "[]") == "groups" {
			t.Errorf("SSO has a JSON field named groups: %q", line)
		}
	}
}

// TC-1025-14: the ceiling is the exported constant, 600.
func TestSSOMaxAccessTokenSeconds(t *testing.T) {
	if SSOMaxAccessTokenSeconds != 600 {
		t.Fatalf("SSOMaxAccessTokenSeconds = %d, want 600", SSOMaxAccessTokenSeconds)
	}
}

// TC-1025-16: an sso tile may use all seven platform names, the bare config
// source included; a tile without sso may use none, registered or not.
func TestPlatformReferenceScan(t *testing.T) {
	t.Run("all seven on an sso tile", func(t *testing.T) {
		withSSOKnown(t)
		tile := vaultwardenTile()
		for _, k := range platformEnvKeysWant {
			tile.ComposeYAML += "# ${" + k + "}\n"
		}
		if !strings.Contains(tile.ComposeYAML, "environment: RASPUTIN_PLATFORM_CA_PEM") {
			t.Fatal("fixture lost the bare config source")
		}
		if err := ValidateTile(tile); err != nil {
			t.Fatalf("an sso tile using the seven platform names was refused: %v", err)
		}
	})
	plain := okTile()
	plain.ComposeYAML = "services:\n  app:\n    environment:\n      ISSUER: ${RASPUTIN_PLATFORM_ISSUER}\n"
	for _, registered := range []bool{false, true} {
		t.Run(fmt.Sprintf("no sso, registered %v", registered), func(t *testing.T) {
			if registered {
				withSSOKnown(t)
			}
			err := ValidateTile(plain)
			if err == nil || !strings.Contains(err.Error(), "RASPUTIN_PLATFORM_ISSUER") || !strings.Contains(err.Error(), "no sso block") {
				t.Fatalf("a platform reference without sso: got %v, want the no-sso refusal", err)
			}
		})
	}
}

// TC-1025-17: the closed set, the CA key, and a copy each call.
func TestPlatformEnvKeys(t *testing.T) {
	got := PlatformEnvKeys()
	if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(platformEnvKeysWant))) {
		t.Fatalf("PlatformEnvKeys() = %v, want %v", got, platformEnvKeysWant)
	}
	if PlatformCAPEMKey != "RASPUTIN_PLATFORM_CA_PEM" || !slices.Contains(got, PlatformCAPEMKey) {
		t.Fatalf("PlatformCAPEMKey = %q, want RASPUTIN_PLATFORM_CA_PEM in the set", PlatformCAPEMKey)
	}
	got[0] = "OVERWRITTEN"
	if again := PlatformEnvKeys(); slices.Contains(again, "OVERWRITTEN") || len(again) != 7 {
		t.Fatalf("overwriting the returned slice changed the set: %v", again)
	}
}

// TC-1025-18: the publisher-only CA check.
func TestValidateSSOCAConfig(t *testing.T) {
	vw := vaultwardenTile()
	refused := []struct {
		why  string
		cfg  ComposeConfigs
		want []string
	}{
		{"no CA config", ComposeConfigs{}, []string{"configs", PlatformCAPEMKey, "write"}},
		{"file-sourced", ComposeConfigs{
			EnvSources: map[string]string{},
			Mounts:     []ConfigMount{{Service: "vaultwarden", Config: "rasputin_ca"}},
		}, []string{"configs", PlatformCAPEMKey, "write"}},
		{"mounted into no service", ComposeConfigs{EnvSources: map[string]string{"rasputin_ca": PlatformCAPEMKey}},
			[]string{"configs", PlatformCAPEMKey, "mounted into no service", "write"}},
		{"mode 0644", caConfigs("vaultwarden", intPtr(0o644)), []string{"configs", PlatformCAPEMKey, "0644", "mode 0444"}},
	}
	for _, c := range refused {
		t.Run(c.why, func(t *testing.T) {
			err := ValidateSSOCAConfig(vw, c.cfg)
			if err == nil {
				t.Fatalf("%s was accepted", c.why)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("refusal %q does not contain %q", err, w)
				}
			}
		})
	}
	preview := vaultwardenTile()
	preview.Status = StatusPreview
	preview.ComposeYAML = ""
	accepted := []struct {
		why  string
		tile Tile
		cfg  ComposeConfigs
	}{
		{"mode unset", vw, caConfigs("vaultwarden", nil)},
		{"mode 0444", vw, caConfigs("vaultwarden", intPtr(0o444))},
		{"tile without sso", okTile(), ComposeConfigs{}},
		{"preview sso tile with no compose", preview, ComposeConfigs{}},
	}
	for _, c := range accepted {
		t.Run(c.why, func(t *testing.T) {
			if err := ValidateSSOCAConfig(c.tile, c.cfg); err != nil {
				t.Fatalf("%s was refused: %v", c.why, err)
			}
		})
	}
	t.Run("ValidateTile never performs it", func(t *testing.T) {
		withSSOKnown(t)
		tile := vaultwardenTile()
		tile.ComposeYAML = strings.Replace(tile.ComposeYAML, "environment: RASPUTIN_PLATFORM_CA_PEM", "file: ./ca.pem", 1)
		if err := ValidateTile(tile); err != nil {
			t.Fatalf("ValidateTile refused an sso tile over its CA config: %v", err)
		}
	})
}

// TC-1025-19: at this head, with no registration, a bundle of one valid sso
// tile and one plain tile keeps the plain tile and rejects the sso tile alone.
func TestParseFetchedBundleRefusesTheSSOTileAlone(t *testing.T) {
	got, rejected, err := ParseFetchedBundle(bundleOf(t, vaultwardenTile(), okTile()))
	if err != nil {
		t.Fatalf("one sso tile must cost one tile, not the bundle: %v", err)
	}
	if len(got.Tiles) != 1 || got.Tiles[0].Tile.ID != okTile().ID {
		t.Fatalf("want only the plain tile kept, got %+v", got.Tiles)
	}
	if len(rejected) != 1 || rejected[0].ID != "vaultwarden" {
		t.Fatalf("want one rejection for vaultwarden, got %+v", rejected)
	}
	for _, w := range []string{`"tile.sso"`, "contract 1.8"} {
		if !strings.Contains(rejected[0].Reason, w) {
			t.Errorf("Reason %q does not contain %q", rejected[0].Reason, w)
		}
	}
}

// TC-1025-20: tile.sso is declared but not in the history, the known set is
// unchanged, and the surface gains the sso fields with no capability line and
// no groups line. The version itself is TestContractVersion.
func TestSSOIsNotRecordedAtThisHead(t *testing.T) {
	if minor, ok := CapabilityMinor(CapabilitySSO); ok || minor != 0 {
		t.Fatalf("CapabilityMinor(%q) = %d, %v; want 0, false", CapabilitySSO, minor, ok)
	}
	if len(KnownCapabilities) != 4 || KnownCapabilities[CapabilitySSO] {
		t.Fatalf("KnownCapabilities = %v, want the 4 existing entries without %q", KnownCapabilities, CapabilitySSO)
	}
	surface := contractSurface()
	if !slices.Contains(surface, "tiles[].tile.sso.delivery string") {
		t.Error("the surface lacks tiles[].tile.sso.delivery")
	}
	for _, line := range surface {
		if strings.HasPrefix(line, "capability "+CapabilitySSO) {
			t.Errorf("the surface records %q", line)
		}
		if strings.Contains(line, "groups") {
			t.Errorf("the surface has a groups line: %q", line)
		}
	}
}

// TC-1025-24: the off switch is the must-understand refusal. At this head
// tile.sso is unknown, a valid sso tile gets exactly that sentence, an sso
// tile that would also fail an sso rule gets it too (the loop runs first), and
// a plain tile validates.
func TestSSOTileIsRefusedByMustUnderstandAtThisHead(t *testing.T) {
	if KnownCapabilities[CapabilitySSO] {
		t.Fatalf("%q is known at this head; the switch-on story edits this assertion when it records it", CapabilitySSO)
	}
	want := `requires unknown capability "tile.sso", which this control plane (contract 1.8) does not know: refusing this tile rather than loading it without it`
	wildcard := vaultwardenTile()
	wildcard.SSO.RedirectPaths = []string{"/cb*"}
	for name, tile := range map[string]Tile{"valid": vaultwardenTile(), "wildcard redirect": wildcard} {
		err := ValidateTile(tile)
		if err == nil || err.Error() != want {
			t.Errorf("%s sso tile: got %v, want %q", name, err, want)
		}
	}
	if err := ValidateTile(okTile()); err != nil {
		t.Errorf("a plain tile was refused: %v", err)
	}
}

// TC-1025-25: a preview sso tile is checked like any other: accepted when
// valid, refused on a bad redirect path, and refused by must-understand
// without the registration.
func TestPreviewSSOTile(t *testing.T) {
	preview := func() Tile {
		tile := vaultwardenTile()
		tile.Status = StatusPreview
		tile.ComposeYAML = ""
		return tile
	}
	t.Run("unregistered", func(t *testing.T) {
		err := ValidateTile(preview())
		if err == nil || !strings.Contains(err.Error(), `requires unknown capability "tile.sso"`) {
			t.Fatalf("got %v, want the must-understand refusal", err)
		}
	})
	t.Run("registered", func(t *testing.T) {
		withSSOKnown(t)
		if err := ValidateTile(preview()); err != nil {
			t.Fatalf("a valid preview sso tile was refused: %v", err)
		}
		bad := preview()
		bad.SSO.RedirectPaths = []string{"/cb*"}
		err := ValidateTile(bad)
		if err == nil || !strings.Contains(err.Error(), `sso.redirectPaths[0] "/cb*"`) {
			t.Fatalf("got %v, want the redirectPaths refusal", err)
		}
	})
}

// TC-1025-22: the four shipped shapes pass ValidateTile and the CA check.
func TestShippedSSOShapes(t *testing.T) {
	withSSOKnown(t)
	for _, c := range []struct {
		tile    Tile
		service string
	}{
		{vaultwardenTile(), "vaultwarden"},
		{immichTile(), "immich-server"},
		{audiobookshelfTile(), "audiobookshelf"},
		{homeAssistantTile(), "homeassistant"},
	} {
		t.Run(c.tile.ID, func(t *testing.T) {
			if err := ValidateTile(c.tile); err != nil {
				t.Fatalf("ValidateTile: %v", err)
			}
			if err := ValidateSSOCAConfig(c.tile, caConfigs(c.service, intPtr(0o444))); err != nil {
				t.Fatalf("ValidateSSOCAConfig: %v", err)
			}
		})
	}
}

// TC-1027-04 (the client kinds RenderAppClient reads): each of the three
// kinds answers exactly one of its two questions as a vault-backed client.
func TestSSO_ClientKinds(t *testing.T) {
	for _, c := range []struct {
		client                     string
		public, owner, vaultBacked bool
	}{
		{ssoClientConfidential, false, false, true},
		{ssoClientPublic, true, false, false},
		{ssoClientOwnerSecret, false, true, true},
		{"", false, false, false},
	} {
		s := SSO{Client: c.client}
		if s.PublicClient() != c.public || s.OwnerSecretClient() != c.owner || s.VaultBackedClient() != c.vaultBacked {
			t.Errorf("client %q: public %t owner %t vault %t, want %t %t %t", c.client,
				s.PublicClient(), s.OwnerSecretClient(), s.VaultBackedClient(), c.public, c.owner, c.vaultBacked)
		}
	}
}

// TC-1205-04: the three legal declarations validate, and GroupsShape is true
// for the groups declaration only.
func TestValidateTileAcceptsClaimShapes(t *testing.T) {
	withSSOKnown(t)
	for _, c := range []struct {
		why    string
		base   func() Tile
		mut    func(*Tile)
		groups bool
	}{
		{"(a) groups with no role block", vaultwardenTile, func(x *Tile) { x.SSO.ClaimShape = SSOClaimShapeGroups; x.SSO.Role = nil }, true},
		{"(b) role with a role block", immichTile, func(x *Tile) { x.SSO.ClaimShape = SSOClaimShapeRole }, false},
		{"(c) role with no role block", vaultwardenTile, func(x *Tile) { x.SSO.ClaimShape = SSOClaimShapeRole; x.SSO.Role = nil }, false},
	} {
		t.Run(c.why, func(t *testing.T) {
			tile := c.base()
			c.mut(&tile)
			if err := ValidateTile(tile); err != nil {
				t.Fatalf("TC-1205-04 %s was refused: %v", c.why, err)
			}
			if got := tile.SSO.GroupsShape(); got != c.groups {
				t.Errorf("TC-1205-04 %s: GroupsShape() = %t, want %t", c.why, got, c.groups)
			}
		})
	}
	if (SSO{}).GroupsShape() {
		t.Error("an undeclared shape reports GroupsShape")
	}
}
