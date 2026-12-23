package door

import (
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
)

// Kind is which door a handler is: policy's, re-exported so a caller names
// door.Home.
type Kind = policy.Kind

// The two doors.
const (
	Home = policy.Home
	App  = policy.App
)

// realmPrefix is the one realm the doors serve.
const realmPrefix = "/realms/rasputin/"

// Route is one allowlisted path (signin-origin.md §5.2). Every request a
// door serves matches exactly one; everything else is the 404 door page.
// Each is an open route with its reason, beside the console's openRoutes:
// a door request carries no Rasputin session.
type Route struct {
	// Pattern is the ServeMux path pattern, with no method and no host.
	Pattern string
	// Methods are the methods it is forwarded with; any other gets the door
	// page, never the mux's 405.
	Methods []string
	// Doors are the doors that serve it.
	Doors []Kind
	// Kind decides the checks it gets, the client rule among them
	// (policy.RouteKind).
	Kind policy.RouteKind
	// Reason is why it answers without a session, in one line.
	Reason string
}

var (
	both     = []Kind{Home, App}
	homeOnly = []Kind{Home}
	appOnly  = []Kind{App}
	get      = []string{"GET"}
	post     = []string{"POST"}
	getPost  = []string{"GET", "POST"}
	getPatch = []string{"GET", "PATCH"}
	patchDel = []string{"PATCH", "DELETE"}
	put      = []string{"PUT"}
	del      = []string{"DELETE"}
)

// oidc is a path under the realm's openid-connect protocol.
func oidc(p string) string { return realmPrefix + "protocol/openid-connect/" + p }

// actions is a login-actions path.
func actions(p string) string { return realmPrefix + "login-actions/" + p }

// routes is the allowlist, as data.
var routes = []Route{
	{oidc("auth"), getPost, both, policy.RouteAuth, "the authorization request: the sign-in page a person reaches from an app"},
	{oidc("token"), post, both, policy.RouteToken, "an app exchanges its code or refreshes its token; the client authenticates itself"},
	{oidc("certs"), get, both, policy.RouteCerts, "the realm's public signing keys, which every app verifies tokens with"},
	{oidc("userinfo"), getPost, both, policy.RouteUserinfo, "an app reads the signed-in person's claims with its access token"},
	{oidc("logout"), getPost, both, policy.RouteLogout, "sign-out from an app, which asks the person first"},
	{oidc("logout/logout-confirm"), getPost, both, policy.RouteLogoutConfirm, "the sign-out confirmation the logout page posts"},
	{realmPrefix + ".well-known/openid-configuration", get, both, policy.RouteDiscovery, "the realm's discovery document, which every app reads its endpoints from"},
	{actions("authenticate"), getPost, both, policy.RouteAuthenticate, "the sign-in form's own steps: the password, the second step, a passkey"},
	{actions("required-action"), getPost, both, policy.RouteRequiredAction, "a required step after sign-in, such as a new password or a passkey"},
	{actions("restart"), get, both, policy.RouteRestart, "starts the sign-in again from its first page"},
	{actions("detached-info"), get, both, policy.RouteDetachedInfo, "an information page shown after a sign-in step ends the flow"},
	{actions("reset-credentials"), getPost, both, policy.RouteResetCredential, "a password reset, only for the door's own reset client"},
	{oidc("registrations"), get, homeOnly, policy.RouteRegistrations, "account creation on the home network, only for the console"},
	{actions("registration"), getPost, homeOnly, policy.RouteRegistration, "the account creation form's own step, only for the console"},
	{realmPrefix + "protocol/saml", getPost, appOnly, policy.RouteSAML, "a SAML device's sign-in, at the app door only"},
	{realmPrefix + "protocol/saml/descriptor", get, appOnly, policy.RouteSAMLDescriptor, "the realm's SAML metadata a device is set up from, at the app door only"},
	{"/resources/{v}/login/rasputin/{file...}", get, both, policy.RouteTheme, "Rasputin's login theme files the theme build lists, at the resource version learned from the running service only"},
	{"/resources/{v}/common/keycloak/{file...}", get, both, policy.RouteTheme, "the shared theme files the login theme build lists, at the resource version learned from the running service only"},
	{signinPrefix + "{file...}", get, both, policy.RouteSignin, "the door's own page styles and images, served from memory and never forwarded"},
	{"/api/auth/reset-done", get, appOnly, policy.RouteResetDone, "the app door's reset client returns here; it ends the person's sessions and mints none"},
	// "Your account" (geekdojo/geekdojo-brain#319): served by the api's
	// account mux (Config.Account), which is the list's other half
	// (api.accountRoutes). Every route but the sign-in's own and the page's
	// answers 401 without an account session; the mux's own gate decides.
	{"/api/auth/status", get, appOnly, policy.RouteAccount, "the account sign-in's state; it reads the account session, if any, and grants nothing"},
	{"/api/auth/me", get, appOnly, policy.RouteAccount, "the signed-in account, 401 without an account session"},
	{"/api/auth/logout", post, appOnly, policy.RouteAccount, "ends the account session the request carries"},
	{"/api/auth/signin", get, appOnly, policy.RouteAccount, "starts the account sign-in at this door, which is how a session is made"},
	{"/api/auth/callback", get, appOnly, policy.RouteAccount, "the account sign-in's return, checked by its state, PKCE and ID token"},
	{"/api/me/network", get, appOnly, policy.RouteAccount, "the caller's own network credentials, behind the account session"},
	{"/api/me/network/password", post, appOnly, policy.RouteAccount, "sets the caller's own network password after a fresh sign-in, behind the account session"},
	{"/api/me/network/certificates", post, appOnly, policy.RouteAccount, "asks for a Wi-Fi certificate for the caller after a fresh sign-in, behind the account session"},
	{"/api/me/network/certificates/{id}", []string{"DELETE"}, appOnly, policy.RouteAccount, "revokes one of the caller's own Wi-Fi certificates, behind the account session"},
	{"/api/me/network/certificates/{jobId}/download", post, appOnly, policy.RouteAccount, "the caller's own new Wi-Fi certificate file, once, behind the account session"},
	{"/api/me", getPatch, appOnly, policy.RouteAccount, "the caller's own account, behind the account session"},
	{"/api/me/credentials", get, appOnly, policy.RouteAccount, "the caller's own sign-in methods, behind the account session"},
	{"/api/me/apps", get, appOnly, policy.RouteAccount, "the apps the caller signs in to and what signing out does to each, behind the account session"},
	{"/api/me/credentials/{id}", patchDel, appOnly, policy.RouteAccount, "renames or removes the caller's own sign-in method, behind the account session"},
	{"/api/me/require-mfa", put, appOnly, policy.RouteAccount, "the caller's own require-a-second-step setting, behind the account session"},
	{"/api/me/sessions/end-others", post, appOnly, policy.RouteAccount, "signs the caller out everywhere else, behind the account session"},
	{"/api/me/sign-in-methods", post, appOnly, policy.RouteAccount, "adds a sign-in method to the caller's own account, behind the account session"},
	{"/api/me/devices", get, appOnly, policy.RouteAccount, "the caller's own private-network devices, behind the account session"},
	{"/api/me/devices/{id}", del, appOnly, policy.RouteAccount, "removes the caller's own private-network device, behind the account session"},
	{"/api/mesh/client", get, appOnly, policy.RouteAccount, "how to add a device to the private network, behind the account session"},
	{"/ws/me", get, appOnly, policy.RouteAccount, "tells an open Your account page to read again, behind the account session"},
	{"/account", get, appOnly, policy.RouteAccount, "the Your account page, which holds no data until its reads are signed in"},
	{"/_next/{file...}", get, appOnly, policy.RouteAccount, "the Your account page's own script and style files, which hold no data"},
	{"/{$}", get, appOnly, policy.RouteAccount, "sends the browser to Your account"},
}

// Routes are the routes door serves.
func Routes(door Kind) []Route {
	var out []Route
	for _, r := range routes {
		if slices.Contains(r.Doors, door) {
			out = append(out, r)
		}
	}
	return out
}
