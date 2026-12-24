package flows

// The app clients (geekdojo/geekdojo-brain#1027, Identity 7.3; app-sso.md
// §4.2): the client every app whose tile signs people in gets, rendered from
// what the api knows about the app. It is pure, like the own clients' rules
// beside it; converge's EnsureAppClient applies what it renders and reads it
// back.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// ClientKind is an app client's kind, as its tile's sso.client names it.
type ClientKind string

// The three kinds (tileschema's sso.client).
const (
	KindConfidential ClientKind = "confidential"
	KindPublic       ClientKind = "public"
	KindOwnerSecret  ClientKind = "owner-secret"
)

// The attributes an app client carries for the door and the theme
// (signin-origin.md §5.2).
const (
	AttrDoor     = "rasputin.door"
	AttrApp      = "rasputin.app"
	attrPKCE     = "pkce.code.challenge.method"
	attrLogout   = "post.logout.redirect.uris"
	attrLifespan = "access.token.lifespan"
)

// The back-channel logout attributes a client owns (OIDC Back-Channel Logout
// 1.0): the URL the identity service posts a logout token to, and, while one
// is set, the session id it requires in every logout token.
const (
	AttrBackchannelURL     = "backchannel.logout.url"
	AttrBackchannelSession = "backchannel.logout.session.required"
)

// BackchannelAttributes are a client's owned attributes for its back-channel
// logout URL u, the one rule the own clients (converge) and the app clients
// (RenderAppClient) render through (geekdojo/geekdojo-brain#1029). Without a
// URL it is held absent and the session flag is left as the identity service
// has it (its own default, which only matters once a URL is set).
func BackchannelAttributes(u string) map[string]string {
	if u == "" {
		return map[string]string{AttrBackchannelURL: ""}
	}
	return map[string]string{AttrBackchannelURL: u, AttrBackchannelSession: "true"}
}

// appClientPrefix starts every app client's id: app-<appID>.
const appClientPrefix = "app-"

// claimScopePrefix starts the name of a custom claim's client scope, which
// accounts attaches to app clients itself (accounts/users_definitions.go,
// claimScopePrefix). An app client never owns one (F-1027-16).
const claimScopePrefix = "claim-"

// AppRoleAttribute is the user attribute the app role is read from.
const AppRoleAttribute = "rasputin_app_role"

// AppRoleMapperName is the app client's one protocol mapper's name.
const AppRoleMapperName = "rasputin app role"

// DefaultRoleClaim is the claim a tile that declares no role gets: the app
// role as a string under its attribute's own name, so every app client's
// token carries the app role claim (IA-F6; geekdojo/geekdojo-brain#1028).
const DefaultRoleClaim = AppRoleAttribute

// AppClient is what the api knows about one app's sign-in client.
type AppClient struct {
	ClientID, AppID string
	Kind            ClientKind
	PKCE            bool
	// RedirectURIs are the route-host expansions of the tile's redirect
	// paths; NativeRedirects the tile's custom-scheme URIs, verbatim; and
	// PostLogoutURIs the route-host expansions of its post-logout paths.
	RedirectURIs, NativeRedirects, PostLogoutURIs []string
	// Scopes are the tile's scopes: a subset of openid, email, profile and
	// offline_access.
	Scopes []string
	// RoleClaim and RoleShape are the tile's role claim and its shape (list
	// or string); "" for a tile with no role.
	RoleClaim, RoleShape string
	// AccessTokenSeconds is the tile's minAccessTokenSeconds; 0 keeps the
	// realm's.
	AccessTokenSeconds int
	// GroupsShape says the tile declares the groups claim shape: the client
	// sends the person's group names for this app (GroupsMapper) and no role,
	// and RoleClaim and RoleShape are ignored (geekdojo/geekdojo-brain#1205).
	GroupsShape bool
	// AdminsFirst binds the client to the administrators-first flow instead
	// of the app-client flow: its tile makes its first user its
	// administrator and no first sign-in has been recorded
	// (geekdojo/geekdojo-brain#1028).
	AdminsFirst bool
	// BackchannelURL is where the identity service posts the client's logout
	// token, the api's relay route for this client; "" for an app whose tile
	// declares no back-channel logout (geekdojo/geekdojo-brain#1029).
	BackchannelURL string
}

// AppMapper is one protocol mapper as the Admin API represents it.
type AppMapper struct {
	Name           string            `json:"name"`
	Protocol       string            `json:"protocol"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

// AppClientRules is everything an app client's representation owns.
type AppClientRules struct {
	ClientID string `json:"clientId"`
	// Protocol is the client's protocol: "" is openid-connect, and "saml"
	// is an outside SAML client (RenderSAMLClient). Name is the client's
	// display name, "" for none. Both are omitempty, so no app client's Hash
	// changes for them (geekdojo/geekdojo-brain#1032).
	Protocol string `json:"protocol,omitempty"`
	Name     string `json:"name,omitempty"`
	// Switches are the client's boolean fields, by name.
	Switches map[string]bool `json:"switches"`
	// Secret is the client's vault reference, "" for a public client.
	Secret       string   `json:"secret"`
	RedirectURIs []string `json:"redirectUris"`
	WebOrigins   []string `json:"webOrigins"`
	// Attributes are the owned attributes; "" holds one absent.
	Attributes     map[string]string `json:"attributes"`
	DefaultScopes  []string          `json:"defaultScopes"`
	OptionalScopes []string          `json:"optionalScopes"`
	// Mappers are the client's own protocol mappers: exactly the one claim
	// mapper (claimMapper), the role mapper or, for a groups-shaped app, the
	// rasputin groups mapper.
	Mappers []AppMapper `json:"mappers"`
	// Binding is the browser flow the client signs in by.
	Binding Variant `json:"binding"`
}

// appClientSwitches are the boolean fields an app client owns, off but for
// enabled and the standard flow; publicClient follows the kind.
func appClientSwitches(public bool) map[string]bool {
	return map[string]bool{
		"enabled": true, "standardFlowEnabled": true, "implicitFlowEnabled": false,
		"directAccessGrantsEnabled": false, "serviceAccountsEnabled": false, "publicClient": public,
		"consentRequired": false, "fullScopeAllowed": false, "frontchannelLogout": false, "bearerOnly": false,
	}
}

// AppClientSwitches are the owned switch names, in a fixed order.
func AppClientSwitches() []string { return sortedKeys(appClientSwitches(false)) }

// RenderAppClient is the client a renders to (app-sso.md §4.2).
func RenderAppClient(a AppClient) AppClientRules {
	public := a.Kind == KindPublic
	r := AppClientRules{
		ClientID:     a.ClientID,
		Switches:     appClientSwitches(public),
		RedirectURIs: sortedUnique(slices.Concat(a.RedirectURIs, a.NativeRedirects)),
		WebOrigins:   []string{},
		Attributes: map[string]string{
			AttrDoor: string(DoorApp), AttrApp: a.AppID,
			"oauth2.device.authorization.grant.enabled": "false",
			"oidc.ciba.grant.enabled":                   "false",
			"standard.token.exchange.enabled":           "false",
			attrPKCE:                                    "",
			attrLogout:                                  strings.Join(sortedUnique(a.PostLogoutURIs), "##"),
			attrLifespan:                                "",
		},
		DefaultScopes:  []string{"basic"},
		OptionalScopes: []string{},
		Mappers:        []AppMapper{claimMapper(a)},
		Binding:        AppClients,
	}
	if a.AdminsFirst {
		r.Binding = AdminsFirst
	}
	maps.Copy(r.Attributes, BackchannelAttributes(a.BackchannelURL))
	if !public {
		r.Secret = clientSecretRef(a)
	}
	if a.PKCE || public {
		r.Attributes[attrPKCE] = "S256"
	}
	if a.AccessTokenSeconds > 0 {
		r.Attributes[attrLifespan] = strconv.Itoa(a.AccessTokenSeconds)
	}
	for _, s := range a.Scopes {
		switch s {
		case "email", "profile":
			r.DefaultScopes = append(r.DefaultScopes, s)
		case "offline_access":
			r.OptionalScopes = append(r.OptionalScopes, s)
		}
	}
	r.DefaultScopes, r.OptionalScopes = sortedUnique(r.DefaultScopes), sortedUnique(r.OptionalScopes)
	return r
}

// claimMapper is the client's one claim mapper: each app gets exactly one
// claim shape (Bryce, 2026-12-21). A groups-shaped app gets GroupsMapper and
// no role mapper, whatever RoleClaim holds (geekdojo/geekdojo-brain#1205).
// Otherwise a tile that declares a role keeps its claim and shape, and one
// that declares none gets DefaultRoleClaim as a string.
func claimMapper(a AppClient) AppMapper {
	if a.GroupsShape {
		return GroupsMapper(a.ClientID)
	}
	claim, list := DefaultRoleClaim, false
	if a.RoleClaim != "" {
		claim, list = a.RoleClaim, a.RoleShape == "list"
	}
	return AppMapper{
		Name: AppRoleMapperName, Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-attribute-mapper",
		Config: map[string]string{
			"user.attribute": AppRoleAttribute, "claim.name": claim, "jsonType.label": "String",
			"multivalued":    strconv.FormatBool(list),
			"id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true",
			"introspection.token.claim": "true",
		},
	}
}

// Hash is the sha256 of r's JSON, in hex: it changes exactly when an owned
// field does.
func (r AppClientRules) Hash() string {
	// The rules hold strings, bools, ints, and slices and maps of them,
	// which always encode; maps encode in key order.
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// AppClientID is appID's client id.
func AppClientID(appID string) string { return appClientPrefix + appID }

// AppIDOf is the app id a client id names, and whether it is an app
// client's id at all. The id is not checked to be an app id's shape.
func AppIDOf(clientID string) (string, bool) {
	id, ok := strings.CutPrefix(clientID, appClientPrefix)
	return id, ok && id != ""
}

// VaultKey is appID's client secret's key in the identity service's file
// vault.
func VaultKey(appID string) string { return ClientVaultKey(AppClientID(appID)) }

// ClientVaultKey is client clientID's secret's key in the identity service's
// file vault: an app client's and an outside client's alike
// (geekdojo/geekdojo-brain#1032).
func ClientVaultKey(clientID string) string { return clientID + "-oidc" }

// clientSecretRef is the vault reference a's secret field holds: a catalog
// app's is keyed by its app id (SecretRef), whatever its client id, and only
// an outside client, which has no app id, is keyed by its client id
// (geekdojo/geekdojo-brain#1032; F-1032-22).
func clientSecretRef(a AppClient) string {
	if a.AppID != "" {
		return SecretRef(a.AppID)
	}
	return "${vault." + ClientVaultKey(a.ClientID) + "}"
}

// SecretRef is the vault reference an app client's secret field holds.
func SecretRef(appID string) string { return "${vault." + VaultKey(appID) + "}" }

// OwnedScope reports whether an app client owns the client scope name: every
// scope but a custom claim's, which accounts attaches (F-1027-16).
func OwnedScope(name string) bool { return !strings.HasPrefix(name, claimScopePrefix) }

// sortedUnique is a sorted copy of s without repeats, never nil.
func sortedUnique(s []string) []string {
	out := append([]string{}, s...)
	slices.Sort(out)
	return slices.Compact(out)
}
