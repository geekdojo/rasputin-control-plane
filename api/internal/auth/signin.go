package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The api's sign-in (geekdojo/geekdojo-brain#989, Identity 4.7; register
// row C70): the console is an OIDC client, rasputin-console, of the home
// door, and "Your account" an OIDC client, rasputin-account, of the app door
// (geekdojo/geekdojo-brain#319). One SignIn is either, by its data: its
// door, host, client, cookies, landings and session store. GET /api/auth/signin starts an authorization-code flow with PKCE
// S256, a state, a nonce and prompt=login at the door's issuer (GET
// /api/auth/signup the same with prompt=create, Identity 4.8); the door
// sends the browser back to GET /api/auth/callback, where the code is
// exchanged on loopback over the api's own leaf, the ID token verified, and
// an opaque console session minted (ConsoleSessions). No token the identity
// service issued is kept: the session names the account, its identity
// session and its console roles.

// The console's answers outside a sign-in instance: the launcher, and the
// launcher with the unavailable sentence's key, for a request that arrives
// while no sign-in is installed.
const (
	launcherPath      = "/login"
	signinUnavailable = launcherPath + "?signin=" + keyUnavailable
)

// The ?signin= keys a sign-in's outcome sends the browser with: the page
// the sign-in's Landing names shows each one's sentence.
const (
	keyFailed      = "failed"
	keyExpired     = "expired"
	keyUnavailable = "unavailable"
	keyWrongHost   = "wrong-host"
	// keyActionFailed is a fresh-sign-in action that ran and failed, or
	// could not start (ERR-MESSAGE: not the sign-in's own failure).
	keyActionFailed    = "action-failed"
	keyMethodCancelled = "method-cancelled"
)

// Landing is where a sign-in's outcomes send the browser
// (geekdojo/geekdojo-brain#319, F-319-01, F-319-31): the page a minted
// session lands on, the page a sign-in's ?signin= key is shown on, and the
// three returns of a sign-in method. Each sign-in is given its own by the
// composition root.
type Landing struct {
	// SignedIn is where a minted session lands.
	SignedIn string
	// SignInFailed is the page a sign-in's outcome key is shown on, as
	// SignInFailed?signin=<key>.
	SignInFailed string
	// MethodDone, Cancelled and Failed are a sign-in method's success,
	// cancel and failure.
	MethodDone, Cancelled, Failed string
}

// complete reports whether every landing is set.
func (l Landing) complete() bool {
	return l.SignedIn != "" && l.SignInFailed != "" && l.MethodDone != "" && l.Cancelled != "" && l.Failed != ""
}

// key is the sign-in page with key's sentence.
func (l Landing) key(key string) string { return l.SignInFailed + "?signin=" + key }

// ConsoleLanding is the console's: the launcher, which routes a signed-in
// person on, for a sign-in and its sentences, and Profile for a sign-in
// method's return.
func ConsoleLanding() Landing {
	return Landing{SignedIn: launcherPath, SignInFailed: launcherPath, MethodDone: ConsoleProfilePath,
		Cancelled: ConsoleProfilePath + "?signin=" + keyMethodCancelled, Failed: ConsoleProfilePath + "?signin=" + keyActionFailed}
}

// AccountLanding is the app door's account session's: "Your account" for
// every outcome, since the app door serves no launcher and no Profile.
func AccountLanding() Landing {
	return Landing{SignedIn: AccountPath, SignInFailed: AccountPath, MethodDone: AccountPath,
		Cancelled: AccountPath + "?signin=" + keyMethodCancelled, Failed: AccountPath + "?signin=" + keyActionFailed}
}

const (
	// signinStartPath starts a sign-in (Begin). A method's return whose
	// code was refused because its identity session had already ended goes
	// here, to sign in again (signinRestart, F-994-33).
	signinStartPath = "/api/auth/signin"
	// actionStartPath is where a prepared action's fresh sign-in starts.
	actionStartPath = signinStartPath + "?action="
	callbackPath    = "/api/auth/callback"
)

// Exchanger is the code exchange: *idclient.Client.
type Exchanger interface {
	ExchangeCode(ctx context.Context, x idclient.CodeExchange) (secret.Value, error)
}

// TokenVerifier verifies a door's ID and logout tokens for its client:
// *idtoken.Verifier.
type TokenVerifier interface {
	IDToken(ctx context.Context, raw secret.Value) (idtoken.Claims, error)
	LogoutToken(ctx context.Context, raw secret.Value) (string, error)
}

// SessionEnder ends an identity session by its id through the Admin API.
type SessionEnder interface {
	EndSession(ctx context.Context, sid string) error
}

// Readiness answers whether the identity service can take a sign-in: nil
// when it can (*identitystate.Monitor).
type Readiness interface {
	Ready(ctx context.Context) error
}

// Action is a fresh-sign-in action (Identity 9.3, 9.7, #319, 4.10, 4.12):
// it runs once the person it was started for has signed in again, and
// returns where the browser goes next. payload is what PrepareAction held
// for it, or nil; the action may read it during Run and must copy whatever
// it keeps, since the sign-in destroys it once Run returns.
type Action interface {
	Run(ctx context.Context, p Principal, payload ActionPayload) (redirect string, err error)
}

// ActionPayload is a value an action runs with that must not travel through
// the browser, such as a password (geekdojo/geekdojo-brain#992). The sign-in
// destroys it exactly once, whatever becomes of the record holding it.
type ActionPayload interface{ Destroy() }

// FirstRunner is the first-run predicate (*Store, register row C03).
type FirstRunner interface {
	FirstRun(ctx context.Context) (bool, error)
}

// Claimer names the account a first-run claim designates: the realm's
// earliest-created person (*accounts.FirstAccount,
// geekdojo/geekdojo-brain#990).
type Claimer interface {
	Earliest(ctx context.Context) (string, error)
}

// Observer is told of every verified console sign-in, so a designated
// account whose setup is complete gets its role (*accounts.Observer; row
// B101: the callback is the fact that submits, and resubmits, the grant).
// It decides and logs on its own and returns nothing.
type Observer interface {
	SignedIn(ctx context.Context, sub string)
}

// ErrNoAction is PrepareAction's refusal of a kind no action is registered
// under, a request with no signed-in person, or a browser carrying the
// pending cookie twice.
var ErrNoAction = errors.New("auth: the action cannot be prepared")

// SessionMinter stores a signed-in person's session and returns its cookie
// value (*ConsoleSessions, *AccountSessions).
type SessionMinter interface {
	Create(ctx context.Context, p Principal) (secret.Value, error)
}

// ClaimStore commits the first-run claim (*ConsoleSessions).
type ClaimStore interface {
	Claim(ctx context.Context, sub string) (bool, error)
}

// ConsoleCallback are the console's callback's own collaborators, which no
// other sign-in has: the first-run claim, the designation's fact and the
// first account's give. NewSignIn requires them exactly for
// rasputin-console, so an app-door callback never claims first run or gives
// administrator (geekdojo/geekdojo-brain#319).
type ConsoleCallback struct {
	// FirstRun, Claimer, Claims and Observer are the first-run claim and
	// the designation's fact (geekdojo/geekdojo-brain#990).
	FirstRun FirstRunner
	Claimer  Claimer
	Claims   ClaimStore
	Observer Observer
	// FirstAdmins and FirstAdmin are the first account's row and its give
	// (geekdojo/geekdojo-brain#1167).
	FirstAdmins FirstAdminReader
	FirstAdmin  FirstAdminGiver
}

// complete reports whether every collaborator is set.
func (c *ConsoleCallback) complete() bool {
	return c.FirstRun != nil && c.Claimer != nil && c.Claims != nil && c.Observer != nil && c.FirstAdmins != nil && c.FirstAdmin != nil
}

// SignInDeps are SignIn's collaborators. NewSignIn refuses a missing one;
// the console's Actions may be empty.
type SignInDeps struct {
	// Door is the sign-in's door: its issuer is the one the person signs in
	// at and tokens are accepted from, and its forwarded headers go on the
	// exchange.
	Door doors.Door
	// Host is the name the sign-in is served at: the console's <cid>.local,
	// or the app door's own name. A sign-in begun at any other name is
	// refused, because the redirect URI names this one.
	Host string
	// ClientID is rasputin-console or rasputin-account.
	ClientID  string
	Realm     string
	Exchanger Exchanger
	Verifier  TokenVerifier
	Ender     SessionEnder
	Ready     Readiness
	// Sessions stores the sessions this sign-in mints, under Cookies.Session.
	Sessions SessionMinter
	Cookies  Cookies
	// Landing is where the sign-in's outcomes send the browser.
	Landing Landing
	// Console is the console's callback's own collaborators: required for
	// rasputin-console and refused for any other client.
	Console *ConsoleCallback
	// Setup, CodesSetup and RequireMFA turn on the "require a second step"
	// setting at the end of the setup that meets it
	// (geekdojo/geekdojo-brain#1167).
	Setup      SetupChecker
	CodesSetup CodesSetup
	RequireMFA RequireMFA
	Actions    map[string]Action
	// Clock is the api's clock-sync fact: an authenticator app is added, and
	// its kc_action forwarded, only while it holds
	// (geekdojo/geekdojo-brain#1150).
	Clock ClockFact
	// Roles is the role table the callback's principal is read under
	// (geekdojo/geekdojo-brain#1286). Nil is the built-in roles only.
	Roles RoleTables
	Now   func() time.Time
	Rand  io.Reader
	Log   *slog.Logger
}

// SignIn is one OIDC client of one door: the console's at the home door, or
// the account's at the app door.
type SignIn struct {
	d       SignInDeps
	pending *pendingSignins
	// origins is the sign-in's own origin, https://<Host>: the app door's
	// account mux reads it as its whole allowlist.
	origins *OriginAllowlist
	log     *slog.Logger
}

// NewSignIn checks d and returns a SignIn. It does no I/O.
func NewSignIn(d SignInDeps) (*SignIn, error) {
	console := d.ClientID == flows.ConsoleClient
	switch {
	case d.Door.Issuer == "" || d.Door.Host == "":
		return nil, errors.New("auth: SignInDeps.Door is empty")
	case d.Host == "":
		return nil, errors.New("auth: SignInDeps.Host is empty")
	case d.ClientID == "" || d.Realm == "":
		return nil, errors.New("auth: SignInDeps.ClientID or Realm is empty")
	case d.Exchanger == nil:
		return nil, errors.New("auth: SignInDeps.Exchanger is nil")
	case d.Verifier == nil:
		return nil, errors.New("auth: SignInDeps.Verifier is nil")
	case d.Ender == nil:
		return nil, errors.New("auth: SignInDeps.Ender is nil")
	case d.Ready == nil:
		return nil, errors.New("auth: SignInDeps.Ready is nil")
	case d.Sessions == nil:
		return nil, errors.New("auth: SignInDeps.Sessions is nil")
	case d.Cookies.Session == "" || d.Cookies.Pending == "" || d.Cookies.Session == d.Cookies.Pending:
		return nil, errors.New("auth: SignInDeps.Cookies are incomplete")
	case !d.Landing.complete():
		return nil, errors.New("auth: SignInDeps.Landing is incomplete")
	case console && (d.Console == nil || !d.Console.complete()):
		return nil, errors.New("auth: SignInDeps.Console is incomplete for " + flows.ConsoleClient)
	case !console && d.Console != nil:
		return nil, errors.New("auth: SignInDeps.Console is the console's alone, not " + d.ClientID + "'s")
	case !console && len(d.Actions) == 0:
		return nil, errors.New("auth: SignInDeps.Actions is empty for " + d.ClientID)
	case d.Setup == nil || d.CodesSetup == nil || d.RequireMFA == nil:
		return nil, errors.New("auth: SignInDeps.Setup, CodesSetup or RequireMFA is nil")
	case d.Clock == nil:
		return nil, errors.New("auth: SignInDeps.Clock is nil")
	case d.Now == nil:
		return nil, errors.New("auth: SignInDeps.Now is nil")
	case d.Rand == nil:
		return nil, errors.New("auth: SignInDeps.Rand is nil")
	case d.Log == nil:
		return nil, errors.New("auth: SignInDeps.Log is nil")
	}
	origins, err := NewOriginAllowlist([]string{"https://" + d.Host})
	if err != nil {
		return nil, fmt.Errorf("auth: SignInDeps.Host: %w", err)
	}
	return &SignIn{d: d, pending: newPendingSignins(d.Now), origins: origins,
		log: d.Log.With("component", "auth", "client", d.ClientID)}, nil
}

// kind is the kind of session this sign-in mints: a console session, or an
// account session for any client but the console's.
func (s *SignIn) kind() SessionKind {
	if s.d.Console != nil {
		return SessionConsole
	}
	return SessionAccount
}

// redirectURI is the one redirect URI the sign-in's client has.
func (s *SignIn) redirectURI() string { return "https://" + s.d.Host + callbackPath }

// ownHost reports whether r arrived at the sign-in's own name (port 443 is
// its only port, and a browser leaves it out).
func (s *SignIn) ownHost(r *http.Request) bool {
	host := r.Host
	if h, port, err := net.SplitHostPort(host); err == nil {
		if port != "443" {
			return false
		}
		host = h
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), s.d.Host)
}

// Begin serves GET /api/auth/signin: it stores the sign-in's record (or
// replaces the browser's live one) and sends the browser to its door.
func (s *SignIn) Begin(w http.ResponseWriter, r *http.Request) {
	s.begin(w, r, nil, "", promptLogin)
}

// BeginCreate serves GET /api/auth/signup: Begin with prompt=create, which
// opens the home door's registration form (geekdojo/geekdojo-brain#990).
// The new account's return is an ordinary sign-in at the callback, so the
// api sees every account created.
func (s *SignIn) BeginCreate(w http.ResponseWriter, r *http.Request) {
	s.begin(w, r, nil, "", promptCreate)
}

// The prompts a sign-in starts with: a fresh sign-in, or account creation.
const (
	promptLogin  = "login"
	promptCreate = "create"
)

// PrepareAction holds payload for the action named kind, for the person r
// is signed in as, under the browser's pending cookie (replacing any record
// there), and returns where the browser goes to start the action's fresh
// sign-in: GET /api/auth/signin?action=<kind>. It takes payload whatever
// happens: on a refusal (ErrNoAction, or no random values) it destroys it.
func (s *SignIn) PrepareAction(w http.ResponseWriter, r *http.Request, kind string, payload ActionPayload) (string, error) {
	destroy := func() {
		if payload != nil {
			payload.Destroy()
		}
	}
	if _, known := s.d.Actions[kind]; !known {
		destroy()
		return "", ErrNoAction
	}
	next, err := s.prepare(w, r, kind, &pendingAction{kind: kind, payload: payload})
	if err != nil {
		destroy()
	}
	return next, err
}

// prepare stores action, for the person r is signed in as, as a prepared
// record under the browser's pending cookie (replacing any record there),
// sets the cookie and returns the fresh sign-in's start. It refuses with
// ErrNoAction without a signed-in person or with the pending cookie twice;
// on any refusal it stores nothing and the caller still owns the payload.
func (s *SignIn) prepare(w http.ResponseWriter, r *http.Request, kind string, action *pendingAction) (string, error) {
	p, ok := PrincipalFrom(r.Context())
	if !ok || p.Sub == "" {
		return "", ErrNoAction
	}
	key := ""
	switch c, err := oneCookie(r, s.d.Cookies.Pending); {
	case errors.Is(err, errDuplicateCookie):
		return "", ErrNoAction
	case err == nil && s.pending.live(c.Value):
		key = c.Value
	}
	if key == "" {
		var err error
		if key, err = s.random(32); err != nil {
			return "", err
		}
	}
	action.sub = p.Sub
	s.pending.put(key, &pendingSignin{begin: s.d.Now(), prepared: true, action: action})
	setCookie(w, s.d.Cookies.Pending, key, signinPendingLifetime)
	return actionStartPath + url.QueryEscape(kind), nil
}

// known reports whether kind names a registered action or a sign-in
// method.
func (s *SignIn) known(kind string) bool {
	_, ok := s.d.Actions[kind]
	return ok || methodKind(kind)
}

// StartAction begins the fresh sign-in a prepared action needs, for the
// person r is signed in as: the same round trip with prompt=login, whose
// return runs the action named kind instead of minting a session. It
// answers 404 for a kind no action is registered under and 401 without a
// signed-in person. It begins only from the browser's live prepared record
// of that kind for that person; anything else is destroyed and sends the
// browser to the launcher's action-failed sentence.
func (s *SignIn) StartAction(w http.ResponseWriter, r *http.Request, kind string) {
	if !s.known(kind) {
		writeErr(w, http.StatusNotFound, "There is no such action.")
		return
	}
	p, ok := PrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "auth required")
		return
	}
	if !s.ownHost(r) {
		http.Redirect(w, r, s.d.Landing.key(keyWrongHost), http.StatusSeeOther)
		return
	}
	c, err := oneCookie(r, s.d.Cookies.Pending)
	if errors.Is(err, errDuplicateCookie) {
		writeDuplicateCookie(w, s.d.Cookies.Pending)
		return
	}
	var rec *pendingSignin
	if err == nil {
		rec = s.pending.take(c.Value)
	}
	if rec == nil || !rec.prepared || rec.action.kind != kind || rec.action.sub != p.Sub {
		if rec != nil {
			rec.destroy()
		}
		s.refused(r.Context(), "action_record", p.Sub)
		http.Redirect(w, r, s.d.Landing.key(keyActionFailed), http.StatusSeeOther)
		return
	}
	if rec.action.method != "" {
		s.log.LogAttrs(r.Context(), slog.LevelInfo, "A person started adding a sign-in method.",
			slog.String("event", "signin.method_started"), slog.String("method", string(rec.action.method)),
			slog.String("kind", rec.action.kind), slog.String("sub", p.Sub))
	}
	s.begin(w, r, rec.action, c.Value, promptLogin)
}

// begin starts a sign-in. An action's (StartAction) comes with its
// prepared record's key and has already left the map; begin owns the
// action's payload, and destroys it on every answer but the redirect.
func (s *SignIn) begin(w http.ResponseWriter, r *http.Request, action *pendingAction, key, prompt string) {
	drop := func() {
		if action != nil && action.payload != nil {
			action.payload.Destroy()
		}
	}
	if action == nil {
		if !s.ownHost(r) {
			http.Redirect(w, r, s.d.Landing.key(keyWrongHost), http.StatusSeeOther)
			return
		}
		switch c, err := oneCookie(r, s.d.Cookies.Pending); {
		case errors.Is(err, errDuplicateCookie):
			writeDuplicateCookie(w, s.d.Cookies.Pending)
			return
		case err == nil && s.pending.live(c.Value):
			key = c.Value
		}
	}
	if err := s.d.Ready.Ready(r.Context()); err != nil {
		drop()
		s.log.LogAttrs(r.Context(), slog.LevelWarn, "A sign-in could not start: the sign-in service is not ready.",
			slog.String("event", "signin.unavailable"))
		http.Redirect(w, r, s.d.Landing.key(keyUnavailable), http.StatusSeeOther)
		return
	}
	rec, challenge, err := s.newRecord(action)
	if err == nil && key == "" {
		key, err = s.random(32)
	}
	if err != nil {
		drop()
		s.log.LogAttrs(r.Context(), slog.LevelError, "A sign-in could not start: no random values.",
			slog.String("event", "signin.begin_failed"), slog.String("err", err.Error()))
		writeErr(w, http.StatusInternalServerError, "The sign-in could not start.")
		return
	}
	s.pending.put(key, rec)
	setCookie(w, s.d.Cookies.Pending, key, signinPendingLifetime)
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {s.d.ClientID},
		"redirect_uri":          {s.redirectURI()},
		"scope":                 {"openid"},
		"state":                 {rec.state},
		"nonce":                 {rec.nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"prompt":                {prompt},
	}
	if action != nil && action.kcAction != "" {
		q.Set("kc_action", action.kcAction)
	}
	http.Redirect(w, r, s.d.Door.Issuer+"/protocol/openid-connect/auth?"+q.Encode(), http.StatusSeeOther)
}

// newRecord makes a sign-in's state, nonce and PKCE verifier, and returns
// the verifier's S256 challenge.
func (s *SignIn) newRecord(action *pendingAction) (*pendingSignin, string, error) {
	state, err := s.random(32)
	if err != nil {
		return nil, "", err
	}
	nonce, err := s.random(32)
	if err != nil {
		return nil, "", err
	}
	v, err := s.random(32)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256([]byte(v))
	rec := &pendingSignin{state: state, nonce: nonce, verifier: secret.New([]byte(v)), begin: s.d.Now(), action: action}
	return rec, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// random is n bytes from the injected randomness, base64url without
// padding.
func (s *SignIn) random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(s.d.Rand, b); err != nil {
		return "", fmt.Errorf("auth: random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CallbackInput is what the callback read off its request.
type CallbackInput struct {
	// PendingKey is the pending cookie's value, "" when there is none.
	PendingKey string
	Query      url.Values
}

// CallbackResult is what the callback answers.
type CallbackResult struct {
	// Status is 303, or 500 when the session could not be stored.
	Status   int
	Location string
	// Cookie is the new session's cookie value, set only when a session was
	// minted; the caller owns it and destroys it.
	Cookie secret.Value
	// Name is the signed-in account's preferred_username, for the login
	// hook; set only with Cookie.
	Name string
	// Admin reports that the minted session holds the built-in
	// Administrator, read from the token's roles, which carry the roles held
	// through a group too (authz.HoldsAdministrator, register T324), for the
	// admin sign-in hook; set only with Cookie.
	Admin bool
}

// refusal is one callback refusal: the class logged and where the browser
// goes. restart marks a method's return that lost its identity session
// (sessionEnded), which is logged as a restart, not a refusal.
type refusal struct {
	reason   string
	location string
	restart  bool
}

// Complete serves GET /api/auth/callback. The record is taken first, so it
// is consumed whatever the outcome; every refusal sends the browser to the
// landing's sign-in page with one sentence's key and mints nothing. Only
// the console's callback claims first run, gives the first account
// administrator and tells the observer; an account session carries no
// roles, whatever its token holds.
func (s *SignIn) Complete(ctx context.Context, in CallbackInput) CallbackResult {
	rec := s.pending.take(in.PendingKey)
	if rec == nil {
		return CallbackResult{Status: http.StatusSeeOther, Location: s.d.Landing.key(keyExpired)}
	}
	defer rec.destroy()
	if rec.prepared {
		s.refused(ctx, "state", "")
		return CallbackResult{Status: http.StatusSeeOther, Location: s.d.Landing.key(keyFailed)}
	}
	claims, ref := s.verify(ctx, rec, in.Query)
	if ref != nil {
		if ref.restart {
			s.restarted(ctx, rec)
		} else {
			s.refused(ctx, ref.reason, claims.Subject)
		}
		return CallbackResult{Status: http.StatusSeeOther, Location: ref.location}
	}
	p := Principal{Sub: claims.Subject, Name: claims.PreferredUsername, Roles: claims.Roles,
		Session: SessionRef{Kind: s.kind(), SID: claims.SessionID, CreatedAt: s.d.Now()}}
	console := s.d.Console
	if console == nil {
		p.Roles = nil
	}
	p.table = roleTable(s.d.Roles)
	if rec.action != nil {
		res := s.runAction(ctx, rec, claims, p, in.Query)
		if console != nil {
			console.Observer.SignedIn(ctx, p.Sub)
		}
		return res
	}
	if console != nil {
		if res, ok := s.consoleClaims(ctx, &p); !ok {
			return res
		}
	}
	cookie, err := s.d.Sessions.Create(ctx, p)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "A sign-in could not store its session.",
			slog.String("event", "signin.store_failed"), slog.String("sub", p.Sub), slog.String("err", err.Error()))
		return CallbackResult{Status: http.StatusInternalServerError}
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "A person signed in.",
		slog.String("event", "signin.succeeded"), slog.String("sub", p.Sub))
	if console != nil {
		console.Observer.SignedIn(ctx, p.Sub)
	}
	return CallbackResult{Status: http.StatusSeeOther, Location: s.d.Landing.SignedIn, Cookie: cookie, Name: p.Name,
		Admin: authz.HoldsAdministrator(p.Roles)}
}

// consoleClaims is the console callback's own step before its session is
// minted: the first-run claim, and the first account's give, which adds
// administrator to p. It reports false, with the answer, when the claim
// could not be stored.
func (s *SignIn) consoleClaims(ctx context.Context, p *Principal) (CallbackResult, bool) {
	if sub := s.claim(ctx); sub != "" {
		claimed, err := s.d.Console.Claims.Claim(ctx, sub)
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "A sign-in could not store its session.",
				slog.String("event", "signin.store_failed"), slog.String("sub", p.Sub), slog.String("err", err.Error()))
			return CallbackResult{Status: http.StatusInternalServerError}, false
		}
		if claimed {
			s.log.LogAttrs(ctx, slog.LevelInfo, "First run is over: the account created first is the cluster's first account.",
				slog.String("event", "firstrun.claimed"), slog.String("sub", sub))
		}
	}
	if s.give(ctx, p.Sub) && !p.HasRole(string(authz.Admin)) {
		p.Roles = append(p.Roles, string(authz.Admin))
	}
	return CallbackResult{}, true
}

// give gives sub administrator when it is the first account and has not
// been given it yet (geekdojo/geekdojo-brain#1167), whatever its token
// holds, and reports whether this callback gave it. The given fact, not the
// token, decides, so a give that stopped part way is finished at the next
// callback and an administrator's later demotion is never undone. A read or
// give error gives nothing here: the session carries the token's roles, and
// the next callback tries again while the fact is unset.
func (s *SignIn) give(ctx context.Context, sub string) bool {
	row, ok, err := s.d.Console.FirstAdmins.FirstAdmin(ctx)
	switch {
	case err != nil:
		s.log.LogAttrs(ctx, slog.LevelWarn, "The first account could not be read, so this sign-in gives no role.",
			slog.String("event", "firstadmin.unreadable"), slog.String("err", err.Error()))
		return false
	case !ok || row.Sub != sub || row.Given:
		return false
	}
	if err := s.d.Console.FirstAdmin.Give(ctx, sub); err != nil {
		// The Admin API's error names the account in its path, so only its
		// status and kind are logged.
		attrs := []slog.Attr{slog.String("event", "firstadmin.give_failed"), slog.String("sub", sub), slog.String("kind", kindOf(err))}
		var ie *idclient.Error
		if errors.As(err, &ie) {
			attrs = append(attrs, slog.Int("status", ie.Status))
		}
		s.log.LogAttrs(ctx, slog.LevelWarn, "The first account could not be given administrator; its next sign-in tries again.", attrs...)
		return false
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "The first account was given administrator.",
		slog.String("event", "firstadmin.granted"), slog.String("sub", sub))
	return true
}

// claim is the account a first-run claim names, or "": while first run
// holds, the realm's earliest-created person, whoever is signing in (D13:
// the first account created, not the first to finish). A first-run read
// error is not first run, and an Earliest error claims nothing; either way
// a later callback tries again.
func (s *SignIn) claim(ctx context.Context) string {
	first, err := s.d.Console.FirstRun.FirstRun(ctx)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "First run could not be read, so this sign-in claims nothing.",
			slog.String("event", "firstrun.unreadable"), slog.String("err", err.Error()))
		return ""
	}
	if !first {
		return ""
	}
	sub, err := s.d.Console.Claimer.Earliest(ctx)
	if err != nil {
		// The Admin API's error names the account in its path, so only its
		// status and kind are logged, never person data.
		attrs := []slog.Attr{slog.String("event", "firstrun.claim_aborted"), slog.String("kind", kindOf(err))}
		var ie *idclient.Error
		if errors.As(err, &ie) {
			attrs = append(attrs, slog.Int("status", ie.Status))
		}
		s.log.LogAttrs(ctx, slog.LevelWarn, "The first account could not be read, so this sign-in claims nothing.", attrs...)
		return ""
	}
	return sub
}

// verify runs every check of the callback in order, and returns the
// verified claims or the refusal.
func (s *SignIn) verify(ctx context.Context, rec *pendingSignin, q url.Values) (idtoken.Claims, *refusal) {
	failed := func(reason string) *refusal { return &refusal{reason: reason, location: s.d.Landing.key(keyFailed)} }
	if q.Has("error") {
		return idtoken.Claims{}, failed("door_error")
	}
	if len(q["state"]) != 1 || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(rec.state)) != 1 {
		return idtoken.Claims{}, failed("state")
	}
	x := idclient.CodeExchange{Realm: s.d.Realm, ClientID: s.d.ClientID, Verifier: rec.verifier,
		RedirectURI: s.redirectURI(), Forward: s.d.Door.SetForwarded}
	// refusedBy keeps the exchange's own error, which exchangeReturn drops
	// for a refusal, so a method's invalid_grant can be told apart.
	var refusedBy error
	exchange := func(ctx context.Context, x idclient.CodeExchange) (secret.Value, error) {
		raw, err := s.d.Exchanger.ExchangeCode(ctx, x)
		refusedBy = err
		return raw, err
	}
	raw, reason, err := exchangeReturn(ctx, q, s.d.Door.Issuer, x, exchange)
	switch {
	case reason == "code":
		return idtoken.Claims{}, failed("state")
	case reason == "exchange" && err != nil:
		s.unavailable(ctx, kindOf(err))
		return idtoken.Claims{}, &refusal{location: s.d.Landing.key(keyUnavailable)}
	case reason == "exchange" && sessionEnded(rec, refusedBy):
		return idtoken.Claims{}, &refusal{reason: "session_ended", location: signinRestart, restart: true}
	case reason != "":
		return idtoken.Claims{}, failed(reason)
	}
	defer raw.Destroy()
	c, err := s.d.Verifier.IDToken(ctx, raw)
	if err != nil {
		if errors.Is(err, idtoken.ErrUnavailable) {
			s.unavailable(ctx, "keys")
			return idtoken.Claims{}, &refusal{location: s.d.Landing.key(keyUnavailable)}
		}
		return idtoken.Claims{}, failed("token")
	}
	switch {
	case c.Issuer != s.d.Door.Issuer:
		return c, failed("iss")
	case c.AuthorizedParty != s.d.ClientID:
		return c, failed("azp")
	case subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(rec.nonce)) != 1:
		return c, failed("nonce")
	case c.AuthTime.IsZero() || c.AuthTime.Before(rec.begin.Truncate(time.Second)):
		return c, failed("auth_time")
	case c.SessionID == "":
		return c, failed("sid")
	case c.Subject == "":
		return c, failed("sub")
	}
	return c, nil
}

// exchangeReturn is the checks a door's return shares (SignIn.verify and
// ResetDone): exactly one iss, the door's own (RFC 9207); exactly one
// non-empty code; then the exchange through ex with x, the code added. It
// returns the token, or the refusal's reason: "iss", "code" or "exchange".
// An exchange the identity service did not answer is reason "exchange" with
// its error, for the caller's unavailable record; one it refused is
// "exchange" with none.
func exchangeReturn(ctx context.Context, q url.Values, issuer string, x idclient.CodeExchange,
	ex func(context.Context, idclient.CodeExchange) (secret.Value, error)) (secret.Value, string, error) {
	if len(q["iss"]) != 1 || q.Get("iss") != issuer {
		return secret.Value{}, "iss", nil
	}
	if len(q["code"]) != 1 || q.Get("code") == "" {
		return secret.Value{}, "code", nil
	}
	x.Code = secret.New([]byte(q.Get("code")))
	defer x.Code.Destroy()
	raw, err := ex(ctx, x)
	switch {
	case err == nil:
		return raw, "", nil
	case errors.Is(err, idclient.ErrUnreachable) || errors.Is(err, idclient.ErrDenied):
		return secret.Value{}, "exchange", err
	}
	return secret.Value{}, "exchange", nil
}

// signinRestart is where a method's return that lost its identity session
// goes: a fresh, ordinary sign-in.
const signinRestart = signinStartPath

// sessionEnded reports whether a refused exchange is a method's return
// whose identity session ended before the console exchanged its code
// (F-994-33): the token endpoint answered invalid_grant, and the sign-in
// added a sign-in method. Something else may have ended the account's
// identity sessions meanwhile, such as an administrator's sign-out or a
// lowering of its app access, and that session is the one the code
// belongs to. Only a method's return qualifies; the fresh sign-in it is
// sent to is an ordinary one, so a second invalid_grant is a failure and
// the restart never repeats.
func sessionEnded(rec *pendingSignin, err error) bool {
	if rec.action == nil || rec.action.method == "" {
		return false
	}
	var ie *idclient.Error
	return errors.As(err, &ie) && ie.OAuthError == "invalid_grant"
}

// restarted writes the INFO record of a method's return sent to sign in
// again (sessionEnded): the method and the person it was started for.
func (s *SignIn) restarted(ctx context.Context, rec *pendingSignin) {
	s.log.LogAttrs(ctx, slog.LevelInfo,
		"A sign-in that added a sign-in method ended before the console finished it, so the person is sent to sign in again.",
		slog.String("event", "signin.restarted"), slog.String("reason", "session_ended"),
		slog.String("method", string(rec.action.method)), slog.String("sub", rec.action.sub))
}

// runAction runs a fresh sign-in's action when the same person signed in
// again after it began, and mints no session. The record's payload goes to
// the action; Complete destroys it afterwards. Another person's return is
// the action-failed sentence; a sign-in method's return is methodReturn,
// which reads q.
func (s *SignIn) runAction(ctx context.Context, rec *pendingSignin, c idtoken.Claims, p Principal, q url.Values) CallbackResult {
	if c.Subject != rec.action.sub {
		s.refused(ctx, "action", c.Subject)
		return CallbackResult{Status: http.StatusSeeOther, Location: s.d.Landing.key(keyActionFailed)}
	}
	if c.AuthTime.Before(rec.begin.Truncate(time.Second)) {
		s.refused(ctx, "action", c.Subject)
		return CallbackResult{Status: http.StatusSeeOther, Location: s.d.Landing.key(keyFailed)}
	}
	if rec.action.method != "" {
		return s.methodReturn(ctx, rec, p, q)
	}
	act, ok := s.d.Actions[rec.action.kind]
	if !ok {
		s.refused(ctx, "action", c.Subject)
		return CallbackResult{Status: http.StatusSeeOther, Location: s.d.Landing.key(keyFailed)}
	}
	next, err := act.Run(ctx, p, rec.action.payload)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "A fresh-sign-in action failed.",
			slog.String("event", "signin.action_failed"), slog.String("kind", rec.action.kind),
			slog.String("sub", p.Sub), slog.String("err", err.Error()))
		return CallbackResult{Status: http.StatusSeeOther, Location: s.d.Landing.key(keyActionFailed)}
	}
	return CallbackResult{Status: http.StatusSeeOther, Location: next}
}

// refused writes the one WARN record of a refused callback: its class, and
// the subject once the token has verified. Never a code, state, nonce,
// token or query.
func (s *SignIn) refused(ctx context.Context, reason, sub string) {
	attrs := []slog.Attr{slog.String("event", "signin.refused"), slog.String("reason", reason)}
	if sub != "" {
		attrs = append(attrs, slog.String("sub", sub))
	}
	s.log.LogAttrs(ctx, slog.LevelWarn, "A sign-in was refused.", attrs...)
}

// unavailable writes the ERROR record of an exchange or key fetch the
// identity service did not answer.
func (s *SignIn) unavailable(ctx context.Context, kind string) {
	s.log.LogAttrs(ctx, slog.LevelError, "A sign-in could not reach the sign-in service.",
		slog.String("event", "signin.exchange_failed"), slog.String("kind", kind))
}

// kindOf is an identity client error's kind name.
func kindOf(err error) string {
	switch {
	case errors.Is(err, idclient.ErrUnreachable):
		return "unreachable"
	case errors.Is(err, idclient.ErrDenied):
		return "denied"
	}
	return "other"
}

// EndSession ends the identity session sid after a sign-out. A failure is
// logged and not returned: the console's own session is already gone, and
// the identity service's idle bound ends the other (prompt=login means it
// can never be resumed).
func (s *SignIn) EndSession(ctx context.Context, sid string) {
	if err := s.d.Ender.EndSession(ctx, sid); err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "A sign-out could not end the person's sign-in service session; it ends at its idle limit.",
			slog.String("event", "signout.sid_not_ended"), slog.String("err", err.Error()))
	}
}

// Ready reports whether a sign-in can start now.
func (s *SignIn) Ready(ctx context.Context) bool { return s.d.Ready.Ready(ctx) == nil }

// prune drops expired pending sign-ins.
func (s *SignIn) prune() { s.pending.prune() }
