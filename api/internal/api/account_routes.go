package api

import (
	"errors"
	"net/http"
	"os"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// "Your account" at the app door (geekdojo/geekdojo-brain#319): the account
// mux the app door, signin.<cid>.internal, hands its account routes to
// (door.Config.Account). It serves one list, accountRoutes, and nothing
// else: the account sign-in's own routes, the caller's own account under
// /api/me, /ws/me, and the "Your account" page with its scripts. Its
// sessions are account sessions (auth.RequireAccountSession): the self
// task's operations only, from the account cookie alone. Its origin
// allowlist is the app door's origin alone, so no other site, the
// console's included, may call it.

// accountRouteKind is how an account route is served.
type accountRouteKind int

const (
	// accountSignin is an account sign-in route (auth.RegisterAccountRoutes):
	// open, as the console's sign-in routes are.
	accountSignin accountRouteKind = iota
	// accountSelf is a route of the caller's own account, behind the
	// account session and the self operation it declares.
	accountSelf
	// accountPage is the "Your account" page and its script files, from
	// the UI export (uiHandler, under its page policy).
	accountPage
	// accountRoot sends the browser to "Your account".
	accountRoot
)

// accountRoute is one route the account mux serves.
type accountRoute struct {
	pattern string
	kind    accountRouteKind
	// op is the operation an accountSelf route declares
	// (geekdojo/geekdojo-brain#1285): the same one the console mux declares
	// for the route.
	op string
	// self is an accountSelf route's handler: the same one the console mux
	// serves the route with.
	self func(*Server, http.ResponseWriter, *http.Request)
}

// accountRoutes is every route the account mux serves, as data. door's
// RouteAccount routes are this list's paths and methods
// (TestAccountRoutes_TC319_40_DoorTable).
var accountRoutes = []accountRoute{
	{pattern: "GET /api/auth/status", kind: accountSignin},
	{pattern: "GET /api/auth/me", kind: accountSignin},
	{pattern: "POST /api/auth/logout", kind: accountSignin},
	{pattern: "GET /api/auth/signin", kind: accountSignin},
	{pattern: "GET /api/auth/callback", kind: accountSignin},
	// A person's own network credentials (geekdojo/geekdojo-brain#1047).
	{pattern: "GET /api/me/network", kind: accountSelf, op: "me.read", self: (*Server).handleMyNetwork},
	{pattern: "POST /api/me/network/password", kind: accountSelf, op: "accounts.set_network_password", self: (*Server).handleNetworkPassword},
	{pattern: "POST /api/me/network/certificates", kind: accountSelf, op: "accounts.issue_device_certificate", self: (*Server).handleNetworkCertificate},
	{pattern: "DELETE /api/me/network/certificates/{id}", kind: accountSelf, op: "me.edit", self: (*Server).handleRevokeMyCertificate},
	{pattern: "POST /api/me/network/certificates/{jobId}/download", kind: accountSelf, op: "me.read", self: (*Server).handleNetworkDownload},
	{pattern: "POST /api/me/sign-in-methods", kind: accountSelf, op: "me.add_sign_in_method", self: (*Server).handleAddSignInMethod},
	{pattern: "GET /api/me", kind: accountSelf, op: "me.read", self: (*Server).handleProfileAccount},
	{pattern: "PATCH /api/me", kind: accountSelf, op: "me.edit", self: (*Server).handleProfileName},
	{pattern: "GET /api/me/credentials", kind: accountSelf, op: "me.read", self: (*Server).handleProfileCredentials},
	{pattern: "GET /api/me/apps", kind: accountSelf, op: "me.read", self: (*Server).handleMyApps},
	{pattern: "PATCH /api/me/credentials/{id}", kind: accountSelf, op: "accounts.rename_credential", self: (*Server).handleProfileRename},
	{pattern: "DELETE /api/me/credentials/{id}", kind: accountSelf, op: "accounts.remove_credential", self: (*Server).handleProfileRemove},
	{pattern: "PUT /api/me/require-mfa", kind: accountSelf, op: "accounts.set_require_mfa", self: (*Server).handleProfileRequireMFA},
	{pattern: "POST /api/me/sessions/end-others", kind: accountSelf, op: "me.edit", self: (*Server).handleProfileEndOthers},
	{pattern: "GET /api/me/devices", kind: accountSelf, op: "me.read", self: (*Server).handleMyDevices},
	{pattern: "DELETE /api/me/devices/{id}", kind: accountSelf, op: "me.edit", self: (*Server).handleRemoveMyDevice},
	{pattern: "GET /api/mesh/client", kind: accountSelf, op: "me.read", self: (*Server).handleMeshClient},
	{pattern: "GET /ws/me", kind: accountSelf, op: "me.read", self: (*Server).handleMeWS},
	{pattern: "GET " + auth.AccountPath, kind: accountPage},
	{pattern: "GET /_next/{file...}", kind: accountPage},
	{pattern: "GET /{$}", kind: accountRoot},
}

// errNoAccountSignIn is AccountHandler's refusal while no account sign-in
// is installed: there is then no origin to allow.
var errNoAccountSignIn = errors.New("api: the account mux needs the account sign-in installed")

// AccountHandler is the app door's account mux: accountRoutes, behind the
// security headers, CORS and cross-origin protection over the app door's
// origin alone. It refuses while no account sign-in is installed, and when
// a route of the list has no handler or the account sign-in registers one
// the list does not hold.
func (s *Server) AccountHandler() (http.Handler, error) {
	origins := s.auth.AccountOrigins()
	if origins == nil {
		return nil, errNoAccountSignIn
	}
	mux, err := s.accountMux()
	if err != nil {
		return nil, err
	}
	return securityHeaders(withCORS(origins, crossOriginProtection(origins, mux))), nil
}

// accountMux registers accountRoutes on a recording mux.
func (s *Server) accountMux() (*routeMux, error) {
	signin := accountSigninRoutes{}
	s.auth.RegisterAccountRoutes(signin)
	mux := newRouteMux()
	var page http.Handler = http.NotFoundHandler()
	if s.uiDir != "" {
		page = uiHandler{fsys: os.DirFS(s.uiDir)}
	}
	for _, rt := range accountRoutes {
		switch rt.kind {
		case accountSignin:
			h, ok := signin[rt.pattern]
			if !ok {
				return nil, errors.New("api: the account sign-in serves no " + rt.pattern)
			}
			delete(signin, rt.pattern)
			mux.HandleFunc(rt.pattern, h)
		case accountSelf:
			h, rule := rt.self, needs(rt.op)
			inner := s.authorize(rule, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h(s, w, r) }))
			mux.HandleRule(rt.pattern, rule, s.auth.RequireAccountSession(inner))
		case accountPage:
			mux.Handle(rt.pattern, page)
		case accountRoot:
			mux.HandleFunc(rt.pattern, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, auth.AccountPath, http.StatusSeeOther)
			})
		}
	}
	if len(signin) > 0 {
		return nil, errors.New("api: the account sign-in registers a route accountRoutes does not hold")
	}
	return mux, nil
}

// accountSigninRoutes records the account sign-in's routes by pattern.
type accountSigninRoutes map[string]func(http.ResponseWriter, *http.Request)

// HandleFunc records handler for pattern.
func (a accountSigninRoutes) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	a[pattern] = handler
}
