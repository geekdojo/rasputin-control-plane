package tileschema

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// CapabilitySSO is the Requires capability a tile names when it carries an sso
// block: the app signs people in through the cluster's own sign-in
// (geekdojo/geekdojo-brain#1025, app-sso.md §2).
//
// It is recorded in capabilityIntroducedIn at contract 1.9
// (geekdojo/geekdojo-brain#1029, Identity 7.5), the switch-on: from then on a
// build knows it, so an sso tile that lists it in requires is validated by
// validateSSO, and a build before 1.9 still refuses it through the
// must-understand loop in ValidateTile.
const CapabilitySSO = "tile.sso"

// SSOClientSecretName is the ${secret:<name>} name that carries an app's OIDC
// client secret: derived for a confidential client, typed by the owner for an
// owner-secret one.
const SSOClientSecretName = "oidc-client-secret"

// SSOMaxAccessTokenSeconds is the most an sso block may ask for in
// minAccessTokenSeconds. 600 is the one bound on record (app-sso.md §4.2,
// Vaultwarden's client at 10 minutes); a larger value needs its own record
// first. It is a validation bound, not a timer.
const SSOMaxAccessTokenSeconds = 600

// PlatformCAPEMKey is the platform value carrying the controlplane CA, which a
// tile mounts into its OIDC client's container as a compose config
// (app-sso.md §3.2).
const PlatformCAPEMKey = "RASPUTIN_PLATFORM_CA_PEM"

// The other six platform values (app-sso.md §3.1). The deploy path fills
// each by name (geekdojo/geekdojo-brain#1026), so each has its constant here,
// beside the set they make up.
const (
	// PlatformIssuerKey carries the cluster's app sign-in issuer URL.
	PlatformIssuerKey = "RASPUTIN_PLATFORM_ISSUER"
	// PlatformDiscoveryURLKey carries the issuer's OpenID discovery document URL.
	PlatformDiscoveryURLKey = "RASPUTIN_PLATFORM_DISCOVERY_URL"
	// PlatformClientIDKey carries the app's OIDC client id.
	PlatformClientIDKey = "RASPUTIN_PLATFORM_CLIENT_ID"
	// PlatformAppURLKey carries the app's own https address.
	PlatformAppURLKey = "RASPUTIN_PLATFORM_APP_URL"
	// PlatformSSOEnabledKey is "true" when the app signs people in through the
	// cluster.
	PlatformSSOEnabledKey = "RASPUTIN_PLATFORM_SSO_ENABLED"
	// PlatformLocalLoginKey is the inverse of PlatformSSOEnabledKey: "true"
	// when the app keeps its own login.
	PlatformLocalLoginKey = "RASPUTIN_PLATFORM_LOCAL_LOGIN"
)

// platformEnvKeys is the closed set of platform values a compose may reference
// (app-sso.md §3.1). Read it through PlatformEnvKeys.
var platformEnvKeys = []string{
	PlatformIssuerKey,
	PlatformDiscoveryURLKey,
	PlatformClientIDKey,
	PlatformAppURLKey,
	PlatformSSOEnabledKey,
	PlatformLocalLoginKey,
	PlatformCAPEMKey,
}

// PlatformEnvKeys returns the closed set of RASPUTIN_PLATFORM_ names a compose
// may reference. It is the one home of that set: the validator here and the
// deploy path that fills the values both read it. The slice is a fresh copy.
func PlatformEnvKeys() []string { return slices.Clone(platformEnvKeys) }

// SSO is a tile's app sign-in declaration (app-sso.md §2.1). Every field is a
// declaration about the app; none holds a value, so nothing here is secret.
//
// The block declares one claim shape per app in ClaimShape: the app receives
// the administrator's group names or a role, never both (Bryce, 2026-12-21,
// geekdojo/geekdojo-brain#1196, which supersedes C13's "no groups field"
// here). One claim still never carries two meanings.
type SSO struct {
	// ClaimShape is which claim shape the app receives: SSOClaimShapeGroups
	// (the group names chosen for it) or SSOClaimShapeRole (its role, named by
	// Role or the default claim). It is required and has no default.
	ClaimShape string `json:"claimShape"`
	// Delivery is how the client settings reach the app: env through the
	// compose, or manual where the owner pastes them into the app.
	Delivery string `json:"delivery"`
	// Client is confidential, public (manual only, PKCE required) or
	// owner-secret (manual only, the owner types the secret into the app).
	Client string `json:"client"`
	// PKCE says the app sends a code challenge.
	PKCE bool `json:"pkce,omitempty"`
	// URLs is request (the app builds callbacks from the request host) or
	// single (from one configured address).
	URLs string `json:"urls"`
	// RedirectPaths are exact callback paths, expanded per route host.
	RedirectPaths []string `json:"redirectPaths"`
	// NativeRedirects are exact custom-scheme URIs for the app's own clients.
	NativeRedirects []string `json:"nativeRedirects,omitempty"`
	// PostLogoutPaths are exact paths the app returns to after sign-out.
	PostLogoutPaths []string `json:"postLogoutPaths,omitempty"`
	// Scopes is a subset of openid, email, profile and offline_access.
	Scopes []string `json:"scopes,omitempty"`
	// Role names the claim carrying the app role, or is absent.
	Role *SSORole `json:"role,omitempty"`
	// FirstUserIsAdmin says the first person to sign in becomes the app's
	// administrator (app-sso.md §6).
	FirstUserIsAdmin bool `json:"firstUserIsAdmin,omitempty"`
	// AccountKey is what the app keys accounts on: sub or username (§8).
	AccountKey string `json:"accountKey"`
	// Logout carries the back-channel logout path, where the app has one.
	Logout *SSOLogout `json:"logout,omitempty"`
	// RefreshChecksIdP, SessionBound and LocalCredentials feed the honest
	// sign-out line on the drawer and the account page (§7.3).
	RefreshChecksIdP bool     `json:"refreshChecksIdP,omitempty"`
	SessionBound     string   `json:"sessionBound,omitempty"`
	LocalCredentials []string `json:"localCredentials,omitempty"`
	// MinAccessTokenSeconds is the shortest access-token lifetime the app
	// works with, 0 to SSOMaxAccessTokenSeconds.
	MinAccessTokenSeconds int `json:"minAccessTokenSeconds,omitempty"`
	// FormPost lets the app use response_mode=form_post.
	FormPost bool `json:"formPost,omitempty"`
	// CrossSitePosts lists the cross-site POSTs the app door allows: auth,
	// logout.
	CrossSitePosts []string `json:"crossSitePosts,omitempty"`
}

// SSORole names the claim the app reads its role from, and its shape.
type SSORole struct {
	Claim string `json:"claim"`
	Shape string `json:"shape"`
}

// SSOLogout is the app's back-channel logout endpoint.
type SSOLogout struct {
	BackchannelPath string `json:"backchannelPath"`
}

const (
	ssoDeliveryEnv    = "env"
	ssoDeliveryManual = "manual"

	ssoClientConfidential = "confidential"
	ssoClientPublic       = "public"
	ssoClientOwnerSecret  = "owner-secret"
)

// The two claim shapes an sso block may declare in ClaimShape
// (geekdojo/geekdojo-brain#1205).
const (
	// SSOClaimShapeGroups: the app receives the group names the administrator
	// chose for it, as a groups claim, and no role.
	SSOClaimShapeGroups = "groups"
	// SSOClaimShapeRole: the app receives its role claim, and no groups.
	SSOClaimShapeRole = "role"
)

// The closed sets, each an ordered slice for the message and a set derived
// from it for the check, as backup.go does.
var (
	ssoDeliveries     = []string{ssoDeliveryEnv, ssoDeliveryManual}
	ssoClients        = []string{ssoClientConfidential, ssoClientPublic, ssoClientOwnerSecret}
	ssoURLModes       = []string{"request", "single"}
	ssoScopes         = []string{"openid", "email", "profile", "offline_access"}
	ssoRoleShapes     = []string{"list", "string"}
	ssoAccountKeys    = []string{"sub", "username"}
	ssoCrossSitePosts = []string{"auth", "logout"}
	ssoClaimShapes    = []string{SSOClaimShapeGroups, SSOClaimShapeRole}

	validSSOScope         = closedSet(ssoScopes)
	validSSORoleShape     = closedSet(ssoRoleShapes)
	validSSOCrossSitePost = closedSet(ssoCrossSitePosts)
	validPlatformEnvKey   = closedSet(platformEnvKeys)
)

// ssoDeniedNativeSchemes are refused in nativeRedirects by name. An app picks
// its own scheme, so this is a deny list of dangerous ones, not an allow list.
var ssoDeniedNativeSchemes = closedSet([]string{
	"javascript", "data", "vbscript", "file", "blob", "about", "ftp", "ws", "wss", "http", "https",
})

// DeniedNativeScheme reports whether scheme is one a native redirect may not
// use: the one deny list a tile's nativeRedirects and an outside app's
// declared custom scheme both check (geekdojo/geekdojo-brain#1032).
func DeniedNativeScheme(scheme string) bool { return ssoDeniedNativeSchemes[scheme] }

// ssoReservedClaims are claim names a role claim may not take: the registered
// JWT and OIDC claims, the standard-scope claims and rasputin_roles. groups is
// deliberately absent (app-sso.md §2.2).
var ssoReservedClaims = closedSet([]string{
	"sub", "iss", "aud", "exp", "iat", "nbf", "jti", "auth_time", "nonce", "acr", "amr", "azp",
	"sid", "at_hash", "c_hash", "typ", "scope", "session_state",
	"email", "email_verified", "name", "given_name", "family_name", "middle_name", "nickname",
	"preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo",
	"locale", "updated_at", "address", "phone_number", "phone_number_verified",
	"rasputin_roles",
})

var (
	ssoClaimPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	platformRefPattern = regexp.MustCompile(`RASPUTIN_PLATFORM_[A-Z0-9_]+`)
)

// validateSSO enforces app-sso.md §2.2 on the tile's sso block. tokens is the
// ${secret:} scan ValidateTile has already made.
func validateSSO(t Tile, tokens []SecretToken) error {
	listed := requires(t, CapabilitySSO)
	if t.SSO == nil {
		if listed {
			return fmt.Errorf("requires lists %q but the sso block is missing: add the sso block, or remove %q from requires", CapabilitySSO, CapabilitySSO)
		}
		return nil
	}
	if !listed {
		return fmt.Errorf("the tile has an sso block but requires does not list %q: add it, so a control plane that cannot act on the block refuses this tile", CapabilitySSO)
	}
	s := *t.SSO

	for _, f := range []struct {
		field, value string
		legal        []string
	}{
		{"delivery", s.Delivery, ssoDeliveries},
		{"client", s.Client, ssoClients},
		{"urls", s.URLs, ssoURLModes},
		{"accountKey", s.AccountKey, ssoAccountKeys},
		{"claimShape", s.ClaimShape, ssoClaimShapes},
	} {
		if err := ssoRequiredEnum(f.field, f.value, f.legal); err != nil {
			return err
		}
	}
	if s.ClaimShape == SSOClaimShapeGroups && s.Role != nil {
		return fmt.Errorf("sso.claimShape is %q but sso.role is also declared: an app receives one shape, group names or a role, never both, so remove sso.role or declare claimShape %q",
			SSOClaimShapeGroups, SSOClaimShapeRole)
	}

	manualClient := s.Client == ssoClientPublic || s.Client == ssoClientOwnerSecret
	if s.Delivery == ssoDeliveryManual && !manualClient {
		return fmt.Errorf("sso.delivery %q needs sso.client %q or %q, not %q: a manual app is never shown a platform secret",
			ssoDeliveryManual, ssoClientPublic, ssoClientOwnerSecret, s.Client)
	}
	if s.Delivery != ssoDeliveryManual && manualClient {
		return fmt.Errorf("sso.client %q is for sso.delivery %q only: public and owner-secret clients are for manual delivery, so declare client %q for delivery %q",
			s.Client, ssoDeliveryManual, ssoClientConfidential, s.Delivery)
	}
	if s.Client == ssoClientPublic && !s.PKCE {
		return fmt.Errorf("sso.pkce must be true: a public client requires PKCE, so set pkce to true")
	}

	switch s.Client {
	case ssoClientConfidential:
		if !requires(t, CapabilityTileSecrets) {
			return fmt.Errorf("sso.client %q needs %q in requires: the client secret reaches the app as %s%s}",
				ssoClientConfidential, CapabilityTileSecrets, SecretTokenPrefix, SSOClientSecretName)
		}
		if strings.TrimSpace(t.ComposeYAML) != "" && !slices.ContainsFunc(tokens, func(tok SecretToken) bool { return tok.Name == SSOClientSecretName }) {
			return fmt.Errorf("sso.client %q: the compose never uses %s%s}, so the app would never get its client secret: pass it to the app's client-secret setting",
				ssoClientConfidential, SecretTokenPrefix, SSOClientSecretName)
		}
	case ssoClientOwnerSecret:
		if _, ok := OperatorSecretByName(t.OperatorSecrets, SSOClientSecretName); !ok {
			return fmt.Errorf("sso.client %q needs operatorSecrets to declare %q: the owner types that one value into both places",
				ssoClientOwnerSecret, SSOClientSecretName)
		}
	}

	if t.WebPort() == 0 {
		return fmt.Errorf("an sso tile needs a web port: mark the port the app serves sign-in on as web")
	}
	if s.Logout != nil {
		if t.WebPortTLS() {
			return fmt.Errorf("sso.logout.backchannelPath needs a plaintext web port: the agent posts the logout token over the node's loopback, so drop tls from the web port or drop the back-channel path")
		}
		if err := ssoPath("sso.logout.backchannelPath", s.Logout.BackchannelPath); err != nil {
			return err
		}
	}

	if len(s.RedirectPaths) == 0 {
		return fmt.Errorf("sso.redirectPaths is empty: declare at least one exact callback path")
	}
	for i, p := range s.RedirectPaths {
		if err := ssoPath(fmt.Sprintf("sso.redirectPaths[%d]", i), p); err != nil {
			return err
		}
	}
	for i, p := range s.PostLogoutPaths {
		if err := ssoPath(fmt.Sprintf("sso.postLogoutPaths[%d]", i), p); err != nil {
			return err
		}
	}
	for i, r := range s.NativeRedirects {
		if err := ssoNativeRedirect(i, r); err != nil {
			return err
		}
	}

	for i, sc := range s.Scopes {
		if !validSSOScope[sc] {
			return fmt.Errorf("sso.scopes[%d] %q is not one of %s", i, sc, legalValues(ssoScopes))
		}
	}

	if s.Role != nil {
		claim := s.Role.Claim
		if !ssoClaimPattern.MatchString(claim) {
			return fmt.Errorf("sso.role.claim %q must start with a lowercase letter and hold only [a-z0-9_], at most 63 characters", claim)
		}
		if ssoReservedClaims[claim] {
			return fmt.Errorf("sso.role.claim %q is reserved: the client already receives a claim of that name, so choose another name", claim)
		}
		if !validSSORoleShape[s.Role.Shape] {
			return fmt.Errorf("sso.role.shape %q is not one of %s, and there is no default: declare one", s.Role.Shape, legalValues(ssoRoleShapes))
		}
	}

	if s.MinAccessTokenSeconds < 0 || s.MinAccessTokenSeconds > SSOMaxAccessTokenSeconds {
		return fmt.Errorf("sso.minAccessTokenSeconds %d is out of range: choose 0 to %d", s.MinAccessTokenSeconds, SSOMaxAccessTokenSeconds)
	}

	for i, p := range s.CrossSitePosts {
		if !validSSOCrossSitePost[p] {
			return fmt.Errorf("sso.crossSitePosts[%d] %q is not one of %s", i, p, legalValues(ssoCrossSitePosts))
		}
	}
	return nil
}

// ssoRequiredEnum refuses an absent, blank or unknown value of a required
// sso field. There is no default, for the reason validateVolumes gives.
func ssoRequiredEnum(field, value string, legal []string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("sso.%s is required and has no default: declare one of %s", field, legalValues(legal))
	}
	if !slices.Contains(legal, value) {
		return fmt.Errorf("sso.%s %q is not one of %s, and there is no default: declare one of them", field, value, legalValues(legal))
	}
	return nil
}

// CheckSSOPath refuses anything but an exact absolute path from a fixed
// alphabet, naming field in its error. It is the one home of the rule an sso
// block's paths obey, which the back-channel logout command an agent posts to
// checks too (proto.AppLogoutCmd, geekdojo/geekdojo-brain#1029).
func CheckSSOPath(field, p string) error { return ssoPath(field, p) }

// ssoPath refuses anything but an exact absolute path from a fixed alphabet.
// No wildcards and no query: Keycloak's wildcard redirect handling was
// CVE-2026-7504, an open redirect.
func ssoPath(field, p string) error {
	bad := !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "..")
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._~-", r)) {
			bad = true
		}
	}
	if bad {
		return fmt.Errorf("%s %q must be an exact path: start with one /, use only [A-Za-z0-9/._~-] and no .., because wildcards and query strings are not allowed", field, p)
	}
	return nil
}

// ssoNativeRedirect refuses a native redirect that is not an exact
// <scheme>://… URI on a scheme an app can own.
func ssoNativeRedirect(i int, r string) error {
	u, err := url.Parse(r)
	if err != nil {
		return fmt.Errorf("sso.nativeRedirects[%d] %q does not parse as a URI: write it as <scheme>://<path>", i, r)
	}
	if u.Scheme == "" || !strings.Contains(r, "://") {
		return fmt.Errorf("sso.nativeRedirects[%d] %q has no <scheme>://: write the app's own scheme, as in app.immich:///oauth-callback", i, r)
	}
	if DeniedNativeScheme(u.Scheme) {
		return fmt.Errorf("sso.nativeRedirects[%d] %q uses scheme %q, which is refused: a native redirect uses the app's own custom scheme, and web callbacks go in redirectPaths", i, r, u.Scheme)
	}
	if strings.Contains(r, "*") || strings.Contains(r, "#") {
		return fmt.Errorf("sso.nativeRedirects[%d] %q must be exact: remove the wildcard or fragment", i, r)
	}
	return nil
}

// scanPlatformRefs returns every RASPUTIN_PLATFORM_ name in compose, in order.
// It is textual, like ScanSecretTokens: no YAML parser enters the reader.
func scanPlatformRefs(compose string) []string {
	return platformRefPattern.FindAllString(compose, -1)
}

// validatePlatformRefs refuses a compose referencing a platform value outside
// the closed set, or referencing any platform value without an sso block.
func validatePlatformRefs(t Tile) error {
	for _, ref := range scanPlatformRefs(t.ComposeYAML) {
		if t.SSO == nil {
			return fmt.Errorf("compose references %s but the tile has no sso block: platform values are filled only for an app that signs in through the cluster, so add the sso block or remove the reference", ref)
		}
		if !validPlatformEnvKey[ref] {
			return fmt.Errorf("compose references %s, which is not a platform value: use one of %s", ref, legalValues(platformEnvKeys))
		}
	}
	return nil
}

// GroupsShape reports whether the block declares the groups claim shape: the
// app receives group names and no role (geekdojo/geekdojo-brain#1205).
func (s SSO) GroupsShape() bool { return s.ClaimShape == SSOClaimShapeGroups }

// PublicClient reports whether the block declares a public client: one with
// no secret, which signs in with PKCE alone (geekdojo/geekdojo-brain#1027).
func (s SSO) PublicClient() bool { return s.Client == ssoClientPublic }

// OwnerSecretClient reports whether the block declares an owner-secret
// client: the owner types its secret into the app and into the app's
// secrets, as SSOClientSecretName (geekdojo/geekdojo-brain#1027).
func (s SSO) OwnerSecretClient() bool { return s.Client == ssoClientOwnerSecret }

// VaultBackedClient reports whether the client has a secret the identity
// service reads from its vault: a confidential or an owner-secret client.
// A public client has none (geekdojo/geekdojo-brain#1027).
func (s SSO) VaultBackedClient() bool {
	return s.Client == ssoClientConfidential || s.Client == ssoClientOwnerSecret
}
