package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// RouteRegistrar is the one method RegisterRoutes needs from a mux. An
// *http.ServeMux satisfies it; so does the api's recording mux, which is how
// the route-enumeration auth test sees these routes without a copied list.
type RouteRegistrar interface {
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// RegisterRoutes installs auth-related routes onto mux. Path-prefixed with
// /api/auth/ so the api.Server can mount them at the right place.
func (s *Service) RegisterRoutes(mux RouteRegistrar) {
	mux.HandleFunc("GET /api/auth/status", s.handleStatus)
	mux.HandleFunc("GET /api/auth/me", s.handleMe)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/signin", s.handleSignin)
	mux.HandleFunc("GET /api/auth/signup", s.handleSignup)
	mux.HandleFunc("GET /api/auth/callback", s.handleCallback)
	mux.HandleFunc("GET "+ResetDonePath, s.handleResetDone)
	mux.HandleFunc("POST /api/identity/backchannel/{client}", s.handleBackchannel)
	mux.HandleFunc("POST /api/auth/login/begin", s.handleLoginGone)
	mux.HandleFunc("POST /api/auth/login/finish", s.handleLoginGone)
	// The move's bridge (geekdojo/geekdojo-brain#1005), 404 until installed.
	mux.HandleFunc("POST /api/auth/bridge/begin", s.bridged((*Bridge).begin))
	mux.HandleFunc("POST /api/auth/bridge/finish", s.bridged((*Bridge).finish))
	mux.HandleFunc("GET /api/auth/bridge", s.bridged((*Bridge).state))
	mux.HandleFunc("POST /api/auth/bridge/password", s.bridged((*Bridge).password))
}

// RegisterAccountRoutes installs the app door's account sign-in routes
// (geekdojo/geekdojo-brain#319) onto mux: the same paths as the console's,
// over the account sign-in, the account cookies and the account session
// store. The app door's account mux mounts them; nothing here reads a
// console cookie.
func (s *Service) RegisterAccountRoutes(mux RouteRegistrar) {
	a := s.accountSide()
	mux.HandleFunc("GET /api/auth/status", func(w http.ResponseWriter, r *http.Request) { s.status(w, r, a) })
	mux.HandleFunc("GET /api/auth/me", func(w http.ResponseWriter, r *http.Request) { s.me(w, r, a) })
	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) { s.logout(w, r, a) })
	mux.HandleFunc("GET /api/auth/signin", func(w http.ResponseWriter, r *http.Request) { s.signinRoute(w, r, a) })
	mux.HandleFunc("GET /api/auth/callback", func(w http.ResponseWriter, r *http.Request) { s.callback(w, r, a) })
}

// side is one door's session surface: the kind of session it resolves, its
// cookies, the store a sign-out ends a session in, its sign-in and where
// its answers land. The console's and the account's routes are the same
// handlers over their own side.
type side struct {
	kind    SessionKind
	cookies Cookies
	landing Landing
	resolve func(*http.Request) (Principal, secret.Value, sessionOutcome, error)
	// end ends the session cookie names, returning its sid; nil while the
	// store is not configured.
	end func(ctx context.Context, cookie secret.Value) (string, error)
	// signin is the side's installed sign-in, or nil.
	signin func() *SignIn
	// require is the side's session gate.
	require func(http.Handler) http.Handler
}

// consoleSide is the console's.
func (s *Service) consoleSide() side {
	d := side{kind: SessionConsole, cookies: ConsoleCookies(), landing: ConsoleLanding(), resolve: s.resolve,
		signin: s.signin, require: s.RequireSession}
	if s.sessions != nil {
		d.end = s.sessions.Delete
	}
	return d
}

// accountSide is the app door's account session's.
func (s *Service) accountSide() side {
	d := side{kind: SessionAccount, cookies: AccountCookies(), landing: AccountLanding(), resolve: s.resolveAccount,
		signin: s.accountSignin, require: s.RequireAccountSession}
	if s.accounts != nil {
		d.end = s.accounts.Delete
	}
	return d
}

// ----- status / me / logout -----------------------------------------------

// meView is the signed-in person as the console and "Your account" read
// it. Operations is what the session may do (authz.Set.Operations: by
// number, never null); it reports and decides nothing.
type meView struct {
	Sub   string   `json:"sub"`
	Name  string   `json:"name"`
	Roles []string `json:"roles"`
	// Operations is every operation the session holds, by number
	// (authz.For; capabilities.md §3.1): the console's only rendering
	// input. It is never null.
	Operations []authz.OperationRef `json:"operations"`
	// Session is the session's kind: console, or account at the app door
	// (geekdojo/geekdojo-brain#319).
	Session SessionKind `json:"session"`
	// RoleNames is each role the session holds, by ID and name
	// (authz.RoleTable.Named over the table the request was resolved
	// under; a role the table lacks is left out), never null: the
	// console's role badge and Profile's role line, display only
	// (geekdojo/geekdojo-brain#1290). For an account session, which holds
	// no role, it is the account's roles read now, for display only
	// (F-319-03).
	RoleNames []authz.RoleName `json:"roleNames"`
	// PreUpdate is set only for a pre-update session
	// (geekdojo/geekdojo-brain#1005): the console then prompts for the
	// first password while NeedsPassword holds.
	PreUpdate *preUpdateView `json:"preUpdate,omitempty"`
	// AppAccess is the account's app access as read now: none, user or
	// admin (geekdojo/geekdojo-brain#319, F-1022-01). It is absent while
	// the identity service is not ready or the read fails, never a guess.
	AppAccess *string `json:"appAccess,omitempty"`
}

// preUpdateView is a pre-update session as the console reads it.
type preUpdateView struct {
	NeedsPassword bool `json:"needsPassword"`
}

func viewOf(p Principal) meView {
	kind := SessionConsole
	if p.Session.Kind.Account() {
		kind = SessionAccount
	}
	v := meView{Sub: p.Sub, Name: p.Name, Roles: nonNil(p.Roles), Operations: p.Capabilities().Operations(), Session: kind, RoleNames: p.table.Named(p.Roles)}
	if p.Session.PreUpdate {
		v.PreUpdate = &preUpdateView{NeedsPassword: p.Session.NeedsPassword}
	}
	return v
}

// meOf is p's me view with what is read now: its app access, and for an
// account session its display roles.
func (s *Service) meOf(ctx context.Context, p Principal) meView {
	v := viewOf(p)
	v.AppAccess = s.appAccess(ctx, p)
	if p.Session.Kind.Account() {
		v.RoleNames = s.displayRoles(ctx, p)
	}
	return v
}

// GET /api/auth/status — open. firstRun drives the launcher's CREATE THE
// FIRST ACCOUNT and the restore page (no first-run claim and no pre-update
// operator exist, C03); ready says whether a sign-in can start now;
// user is the signed-in person, only with a live console session. With the
// sign-in installed it also says wrongHost (this Host can't sign in),
// signInAt (the console's address) and signInNameUp (the sign-in name is
// published). It never reports how many accounts exist. An error reading
// firstRun is a 500.
func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.status(w, r, s.consoleSide())
}

// status answers GET /api/auth/status for d. The console's carries
// firstRun and signInNameUp, which are the console's launcher's; the app
// door's carries neither.
func (s *Service) status(w http.ResponseWriter, r *http.Request, d side) {
	resp := map[string]any{}
	console := d.kind == SessionConsole
	if console {
		firstRun, err := s.FirstRun(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		resp["firstRun"] = firstRun
	}
	si := d.signin()
	resp["ready"] = si != nil && si.Ready(r.Context())
	if si != nil {
		// Present only with the sign-in installed
		// (geekdojo/geekdojo-brain#1023): the host predicate Begin uses,
		// where to sign in instead, and whether the sign-in name answers.
		resp["wrongHost"] = !si.ownHost(r)
		resp["signInAt"] = "https://" + si.d.Host
		if console {
			resp["signInNameUp"] = s.signInNameUp()
		}
	}
	p, cookie, outcome, err := d.resolve(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if outcome == sessionFound {
		cookie.Destroy()
		resp["user"] = s.meOf(r.Context(), p)
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/auth/me — open, but 401 without a console session.
func (s *Service) handleMe(w http.ResponseWriter, r *http.Request) { s.me(w, r, s.consoleSide()) }

// me answers GET /api/auth/me for d: 401 without d's session.
func (s *Service) me(w http.ResponseWriter, r *http.Request, d side) {
	p, cookie, outcome, err := d.resolve(r)
	switch {
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	case outcome == sessionDuplicate, outcome == sessionDuplicateOld:
		name := outcome.duplicateName()
		if d.kind == SessionAccount {
			name = AccountCookieName
		}
		writeDuplicateCookie(w, name)
		return
	case outcome != sessionFound:
		writeErr(w, http.StatusUnauthorized, "auth required")
		return
	}
	cookie.Destroy()
	writeJSON(w, http.StatusOK, s.meOf(r.Context(), p))
}

// POST /api/auth/logout — ends the console session, clears its cookie, then
// ends the identity session it was signed in under. A pre-update session
// cookie the request carries is ended and cleared too, both when both are
// present (geekdojo/geekdojo-brain#1005). It answers 200 even when the
// identity session's end fails (SignIn.EndSession logs it).
func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	if old := r.CookiesNamed(legacySessionCookieName); len(old) > 0 {
		for _, c := range old {
			if err := s.store.DeleteSession(r.Context(), c.Value); err != nil {
				writeErr(w, http.StatusInternalServerError, "The session could not be ended.")
				return
			}
		}
		clearCookie(w, legacySessionCookieName)
	}
	s.logout(w, r, s.consoleSide())
}

// logout ends d's session, clears its cookie, records the sign-out, then
// ends the identity session it was signed in under. The signout record is
// written only for a session the end found, and of the account that held it.
func (s *Service) logout(w http.ResponseWriter, r *http.Request, d side) {
	sid, sub := "", ""
	if c, err := oneCookie(r, d.cookies.Session); err == nil && d.end != nil {
		if p, held, outcome, err := d.resolve(r); err == nil && outcome == sessionFound {
			sub = p.Sub
			held.Destroy()
		}
		cookie := secret.New([]byte(c.Value))
		sid, err = d.end(r.Context(), cookie)
		cookie.Destroy()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "The session could not be ended.")
			return
		}
	}
	clearCookie(w, d.cookies.Session)
	si := d.signin()
	if sid != "" && sub != "" {
		s.recordSignOut(r, si, sid, sub)
	}
	if si != nil && sid != "" {
		si.EndSession(r.Context(), sid)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// recordSignOut writes the signout record of sub's sign-out from the
// session signed in under the identity session sid (geekdojo/geekdojo-brain#323),
// in the drain's signout shape: the account as actor and subject, the
// sign-in's client and the request's address. The identity service stores
// no sign-out event of the account for the session end that follows, only
// an admin event naming no account, so this is the sign-out's one record.
// It is best effort (AR §4.4): the sign-out has happened whatever the
// record does, and the Recorder logs a failure at ERROR with its ref.
func (s *Service) recordSignOut(r *http.Request, si *SignIn, sid, sub string) {
	rec := audit.Record{ID: "auth:signout:" + sid, Class: audit.ClassSignOut, Outcome: audit.OutcomeSucceeded,
		Actor: sub, Subject: sub, Ref: sid}
	if si != nil {
		rec.Via = si.d.ClientID
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		rec.Source = ap.Addr()
	}
	_ = s.rec.Record(context.WithoutCancel(r.Context()), rec) // best effort; the Recorder logged a failure
}

// GET /api/auth/signin — open. Starts a sign-in at the home door, or sends
// the browser back to the launcher when sign-in is not installed. With
// ?action= it starts a prepared action's fresh sign-in instead, for the
// caller's own console session only: without one it answers 401.
func (s *Service) handleSignin(w http.ResponseWriter, r *http.Request) {
	s.signinRoute(w, r, s.consoleSide())
}

// signinRoute answers GET /api/auth/signin for d: d's sign-in's Begin, or
// with ?action= its StartAction behind d's session gate.
func (s *Service) signinRoute(w http.ResponseWriter, r *http.Request, d side) {
	si := d.signin()
	if si == nil {
		http.Redirect(w, r, d.landing.key(keyUnavailable), http.StatusSeeOther)
		return
	}
	if q := r.URL.Query(); q.Has("action") {
		kind := q.Get("action")
		d.require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { si.StartAction(w, r, kind) })).ServeHTTP(w, r)
		return
	}
	si.Begin(w, r)
}

// GET /api/auth/signup — open. Starts account creation at the home door
// (prompt=create), whose return is an ordinary sign-in at the callback, or
// sends the browser back to the launcher when sign-in is not installed
// (geekdojo/geekdojo-brain#990). It only redirects and stores a pending
// record; the door decides who may create an account.
func (s *Service) handleSignup(w http.ResponseWriter, r *http.Request) {
	si := s.signin()
	if si == nil {
		http.Redirect(w, r, signinUnavailable, http.StatusSeeOther)
		return
	}
	si.BeginCreate(w, r)
}

// GET /api/auth/reset-done — open. The home door's reset client returns
// here: ResetDone ends the person's sessions and mints none.
func (s *Service) handleResetDone(w http.ResponseWriter, r *http.Request) {
	rd := s.reset()
	if rd == nil {
		http.Redirect(w, r, resetFailedLocation, http.StatusSeeOther)
		return
	}
	rd.ServeHTTP(w, r)
}

// GET /api/auth/callback — open. The home door's return: SignIn.Complete
// decides, and this writes its answer. The pending cookie is cleared
// whatever the outcome.
func (s *Service) handleCallback(w http.ResponseWriter, r *http.Request) {
	s.callback(w, r, s.consoleSide())
}

// callback answers GET /api/auth/callback for d. A console session runs the
// sign-in hooks and replaces a pre-update session; an account session runs
// neither, since it neither provisions a person nor holds a role.
func (s *Service) callback(w http.ResponseWriter, r *http.Request, d side) {
	si := d.signin()
	if si == nil {
		http.Redirect(w, r, d.landing.key(keyUnavailable), http.StatusSeeOther)
		return
	}
	key := ""
	switch c, err := oneCookie(r, d.cookies.Pending); {
	case errors.Is(err, errDuplicateCookie):
		writeDuplicateCookie(w, d.cookies.Pending)
		return
	case err == nil:
		key = c.Value
	}
	clearCookie(w, d.cookies.Pending)
	res := si.Complete(r.Context(), CallbackInput{PendingKey: key, Query: r.URL.Query()})
	if res.Status == http.StatusInternalServerError {
		writeErr(w, http.StatusInternalServerError, "The sign-in could not be completed.")
		return
	}
	if res.Cookie.Len() > 0 {
		if d.kind == SessionConsole {
			if res.Admin {
				s.runAdminSignInHook(r.Context())
			}
		}
		setSessionCookie(w, d.cookies.Session, res.Cookie)
		res.Cookie.Destroy()
		if d.kind == SessionConsole {
			// A new console session replaces a pre-update one in this
			// browser (register row E3).
			clearCookie(w, legacySessionCookieName)
		}
	}
	http.Redirect(w, r, res.Location, http.StatusSeeOther)
}

// ----- login (pre-update passkeys) -----------------------------------------

// loginGoneSentence is the 410 the pre-update passkey sign-in answers.
const loginGoneSentence = "Passkey sign-in on this page has been replaced. Sign in from the sign-in page instead."

// POST /api/auth/login/begin and /api/auth/login/finish — gone: the console
// signs in only through the home door (geekdojo/geekdojo-brain#989). They do
// no ceremony work and set no cookie.
func (s *Service) handleLoginGone(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusGone, loginGoneSentence)
}

// ----- helpers ------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// errNilDep is a constructor's refusal of a missing collaborator.
func errNilDep(fn string) error { return errors.New("auth: " + fn + ": a collaborator is nil") }
