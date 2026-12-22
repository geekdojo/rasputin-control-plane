package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/secret"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Config drives the WebAuthn relying-party setup of the pre-update passkey
// ceremony and names the console's session store. Every console cookie is a
// __Host- cookie (cookies.go), so no setting governs its Secure flag or
// domain (geekdojo/geekdojo-brain#989 retired RASPUTIN_SECURE_COOKIES).
type Config struct {
	RPDisplayName string   // "Rasputin"
	RPID          string   // effective domain — "localhost" in dev
	RPOrigins     []string // allowed browser origins
	// Sessions is the console session store. Without one no request
	// resolves to a person: every gated route answers 401.
	Sessions *ConsoleSessions
	// Accounts is the app door's account session store
	// (geekdojo/geekdojo-brain#319). Without one no account request
	// resolves: every route of the account mux that needs a session
	// answers 401.
	Accounts *AccountSessions
	// MeEvents is the hub /ws/me watches (geekdojo/geekdojo-brain#1022):
	// the composition root's one, which its WatchedSessions signals.
	// Without one WatchMe refuses.
	MeEvents *MeEvents
}

// Recorder writes one audit record (*audit.Recorder): the sign-out's
// signout record (geekdojo/geekdojo-brain#323).
type Recorder interface {
	Record(ctx context.Context, r audit.Record) error
}

// Service is the auth layer: WebAuthn server + session manager + middleware.
type Service struct {
	store *Store
	web   *webauthn.WebAuthn
	cfg   Config
	// origins is cfg.RPOrigins normalized: the one browser-origin allowlist
	// (see OriginAllowlist).
	origins *OriginAllowlist
	// rec takes the signout record of each sign-out that ended a session.
	rec Recorder

	hookMu    sync.RWMutex
	loginHook LoginHook
	// adminHook runs after a sign-in that minted a session holding admin
	// (SetAdminSignInHook).
	adminHook func(ctx context.Context)

	// control is the control lock's gate (controllock.go).
	control controlGate

	// sessions is the console session store (Config.Sessions), and
	// accounts the app door's account session store (Config.Accounts).
	sessions *ConsoleSessions
	accounts *AccountSessions
	// signIn is the console's sign-in, installed by SetSignIn only when the
	// identity service and the doors are on; nil means sign-in is
	// unavailable. accountSignIn is the app door's (SetAccountSignIn,
	// geekdojo/geekdojo-brain#319), installed under the same conditions.
	signInMu      sync.RWMutex
	signIn        *SignIn
	accountSignIn *SignIn
	// resetDone is the home door's reset return, installed by SetResetDone
	// beside the sign-in (geekdojo/geekdojo-brain#992); nil answers
	// unavailable.
	resetDone *ResetDone
	// name is the sign-in name's published fact, installed by
	// SetSignInName beside the sign-in (geekdojo/geekdojo-brain#1023); nil
	// reads not published.
	name SignInName
	// bridge and preUpdate are the move's bridge and the pre-update
	// session, installed by InstallBridge under keycloak
	// (geekdojo/geekdojo-brain#1005); nil until then.
	bridge    *Bridge
	preUpdate *preUpdate
	// access is me's appAccess reader, installed by SetAccess under
	// keycloak (geekdojo/geekdojo-brain#319); nil until then.
	access atomic.Pointer[meAccess]

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// LoginHook runs after a successful console sign-in, before the session
// cookie is written, with the account's preferred_username. It is invoked
// synchronously so callers that depend on its side effects (mesh.EnsureUser
// provisioning a Headscale user) can rely on them having happened when
// /api/auth/me returns. Its error is logged and never blocks the sign-in:
// auth stays usable when downstream subsystems are unhealthy.
//
// auth does not import mesh; the wiring lives in cmd/main, which is where
// both subsystems already meet.
type LoginHook func(ctx context.Context, name string) error

const (
	// sessionLifetime bounds a console session (register rows E3 and C72)
	// and a legacy one.
	sessionLifetime = 7 * 24 * time.Hour
)

// SessionLifetime is sessionLifetime for the sessions other packages bound
// the same way: the break-glass repair session takes the console session's
// seven days (register row C72, D22; geekdojo/geekdojo-brain#321). The
// unexported name stays the one register row E3 and timer-audit L01 cite.
const SessionLifetime = sessionLifetime

// NewService constructs an auth Service. The store must be opened separately
// (see OpenStore). It refuses a nil recorder.
func NewService(store *Store, cfg Config, rec Recorder) (*Service, error) {
	if rec == nil {
		return nil, errors.New("auth: NewService: the recorder is nil")
	}
	if cfg.RPDisplayName == "" {
		cfg.RPDisplayName = "Rasputin"
	}
	if cfg.RPID == "" {
		cfg.RPID = "localhost"
	}
	if len(cfg.RPOrigins) == 0 {
		cfg.RPOrigins = []string{"http://localhost:3000"}
	}
	origins, err := NewOriginAllowlist(cfg.RPOrigins)
	if err != nil {
		return nil, fmt.Errorf("auth: RP origins: %w", err)
	}
	cfg.RPOrigins = origins.Origins()
	w, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.RPDisplayName,
		RPID:          cfg.RPID,
		RPOrigins:     cfg.RPOrigins,
		// Passkeys require user verification (Face ID, Touch ID, Windows
		// Hello, PIN) at registration, sign-in and step-up alike
		// (geekdojo-brain decision #561). One setting drives all three: the
		// library asks for UV and refuses a response without the UV flag.
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
	})
	if err != nil {
		return nil, fmt.Errorf("auth: webauthn config: %w", err)
	}
	return &Service{
		store:    store,
		rec:      rec,
		web:      w,
		cfg:      cfg,
		origins:  origins,
		sessions: cfg.Sessions,
		accounts: cfg.Accounts,
	}, nil
}

// ErrMeEventsUnwired is WatchMe with no hub in Config: a wiring defect.
var ErrMeEventsUnwired = errors.New("auth: no me events hub is wired")

// WatchMe watches sub's access for /ws/me: a channel that receives a
// signal after each change, and the cancel that stops it. With no hub
// wired it refuses with ErrMeEventsUnwired.
func (s *Service) WatchMe(sub string) (<-chan struct{}, func(), error) {
	if s.cfg.MeEvents == nil {
		return nil, nil, ErrMeEventsUnwired
	}
	ch, cancel := s.cfg.MeEvents.Watch(sub)
	return ch, cancel, nil
}

// SetSignIn installs the console's sign-in. The composition root builds it
// only when the identity service is keycloak and the doors are on; until it
// is installed, /api/auth/signin answers unavailable and status says
// ready:false. Safe to call before or after Start.
func (s *Service) SetSignIn(si *SignIn) {
	s.signInMu.Lock()
	defer s.signInMu.Unlock()
	s.signIn = si
}

// ErrNotAccountSignIn is SetAccountSignIn's refusal of the console's own
// sign-in: the app door's mints account sessions only.
var ErrNotAccountSignIn = errors.New("auth: the app door's sign-in must be an account sign-in")

// SetAccountSignIn installs the app door's account sign-in
// (geekdojo/geekdojo-brain#319), under the same lock as the console's. Until
// it is installed the account mux's sign-in answers unavailable and no
// account request resolves. It refuses a sign-in that mints console
// sessions.
func (s *Service) SetAccountSignIn(si *SignIn) error {
	if si == nil || si.kind() != SessionAccount {
		return ErrNotAccountSignIn
	}
	s.signInMu.Lock()
	defer s.signInMu.Unlock()
	s.accountSignIn = si
	return nil
}

// AccountOrigins is the app door's account mux's whole origin allowlist:
// the account sign-in's own origin, https://signin.<cid>.internal. It is
// nil while no account sign-in is installed.
func (s *Service) AccountOrigins() *OriginAllowlist {
	if si := s.accountSignin(); si != nil {
		return si.origins
	}
	return nil
}

// accountOriginAllowed reports whether every Origin r carries is the
// account sign-in's own; with none installed, only a request carrying no
// Origin is.
func (s *Service) accountOriginAllowed(r *http.Request) bool {
	if origins := s.AccountOrigins(); origins != nil {
		return origins.requestOriginAllowed(r)
	}
	return len(r.Header.Values("Origin")) == 0
}

// accountSignin is the installed account sign-in, or nil.
func (s *Service) accountSignin() *SignIn {
	s.signInMu.RLock()
	defer s.signInMu.RUnlock()
	return s.accountSignIn
}

// instanceFor is the sign-in a fresh sign-in for r's principal starts at
// (F-319-01): the account sign-in for an account session, so its passkey
// registers at the app door's RP ID and its return lands on "Your
// account", and the console's for any other. It is nil when that one is
// not installed.
func (s *Service) instanceFor(r *http.Request) *SignIn {
	if p, ok := PrincipalFrom(r.Context()); ok && p.Session.Kind.Account() {
		return s.accountSignin()
	}
	return s.signin()
}

// SetResetDone installs the home door's reset return, under the same lock
// as the sign-in.
func (s *Service) SetResetDone(rd *ResetDone) {
	s.signInMu.Lock()
	defer s.signInMu.Unlock()
	s.resetDone = rd
}

// SignInName is the sign-in name's published fact: whether
// sso-<cid>.local answers on the LAN now (geekdojo/geekdojo-brain#1023).
// /api/auth/status reports it as signInNameUp.
type SignInName interface {
	Published() bool
}

// SetSignInName installs the sign-in name's fact, under the same lock as
// the sign-in. Until it is installed, status reads signInNameUp:false.
func (s *Service) SetSignInName(n SignInName) {
	s.signInMu.Lock()
	defer s.signInMu.Unlock()
	s.name = n
}

// signInNameUp is the installed name's fact; false with none installed.
func (s *Service) signInNameUp() bool {
	s.signInMu.RLock()
	n := s.name
	s.signInMu.RUnlock()
	return n != nil && n.Published()
}

func (s *Service) reset() *ResetDone {
	s.signInMu.RLock()
	defer s.signInMu.RUnlock()
	return s.resetDone
}

// PrepareAction is SignIn.PrepareAction on the sign-in of the session's
// kind (instanceFor). It takes payload whatever happens; with no such
// sign-in installed it destroys it and refuses with ErrNoAction.
func (s *Service) PrepareAction(w http.ResponseWriter, r *http.Request, kind string, payload ActionPayload) (string, error) {
	si := s.instanceFor(r)
	if si == nil {
		if payload != nil {
			payload.Destroy()
		}
		return "", ErrNoAction
	}
	return si.PrepareAction(w, r, kind, payload)
}

// PrepareMethod is SignIn.PrepareMethod on the sign-in of the session's
// kind (instanceFor); with no such sign-in installed it refuses with
// ErrNoAction (geekdojo/geekdojo-brain#1150).
func (s *Service) PrepareMethod(w http.ResponseWriter, r *http.Request, m Method, requireMFA bool) (string, error) {
	si := s.instanceFor(r)
	if si == nil {
		return "", ErrNoAction
	}
	return si.PrepareMethod(w, r, m, requireMFA)
}

// signin is the installed sign-in, or nil.
func (s *Service) signin() *SignIn {
	s.signInMu.RLock()
	defer s.signInMu.RUnlock()
	return s.signIn
}

// Origins returns the browser-origin allowlist every origin decision in the
// api reads: CORS, cross-origin protection, the WebSocket upgrade and
// RequireSession.
func (s *Service) Origins() *OriginAllowlist { return s.origins }

// SetLoginHook installs (or replaces) the post-login hook. Safe to call
// before or after Start; concurrent with Service operation. Pass nil to
// uninstall.
func (s *Service) SetLoginHook(h LoginHook) {
	s.hookMu.Lock()
	s.loginHook = h
	s.hookMu.Unlock()
}

// SetAdminSignInHook installs (or replaces) the hook that runs after a
// console sign-in mints a session holding the admin role: an administrator's
// normal sign-in, the fact that ends a break-glass repair session and
// retires its outstanding code (geekdojo/geekdojo-brain#321). It is called
// synchronously before the session cookie is written and returns nothing:
// the hook's own owner logs what it did. Pass nil to uninstall.
func (s *Service) SetAdminSignInHook(h func(ctx context.Context)) {
	s.hookMu.Lock()
	s.adminHook = h
	s.hookMu.Unlock()
}

// runAdminSignInHook invokes the installed admin sign-in hook, if any.
func (s *Service) runAdminSignInHook(ctx context.Context) {
	s.hookMu.RLock()
	hook := s.adminHook
	s.hookMu.RUnlock()
	if hook != nil {
		hook(ctx)
	}
}

// runLoginHook invokes the installed hook with a request-scoped context.
// Its error is logged at the auth boundary so handlers don't have to think
// about it. No-op when no hook is installed.
func (s *Service) runLoginHook(ctx context.Context, name string) {
	s.hookMu.RLock()
	hook := s.loginHook
	s.hookMu.RUnlock()
	if hook == nil {
		return
	}
	if err := hook(ctx, name); err != nil {
		if si := s.signin(); si != nil {
			si.log.LogAttrs(ctx, slog.LevelWarn, "The sign-in's follow-up step failed; the sign-in proceeds.",
				slog.String("event", "signin.hook_failed"), slog.String("err", err.Error()))
		}
	}
}

// Start launches the janitor that prunes expired pending-auth entries and
// expired sessions.
func (s *Service) Start(ctx context.Context) {
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.wg.Add(1)
	go s.janitor()
}

// Stop terminates the janitor.
func (s *Service) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}

func (s *Service) janitor() {
	defer s.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-t.C:
			s.sweep(s.ctx, now)
		}
	}
}

// sweep is one janitor pass: legacy session rows (so #745's plaintext rows are gone within sessionLifetime,
// and nothing writes new ones), expired console sessions, expired pending
// sign-ins and the bridge's expired ceremonies and grants. Each is a tidy-up of state its own reader already
// refuses once expired, so a failed delete changes no decision.
func (s *Service) sweep(ctx context.Context, now time.Time) {
	_ = s.store.DeleteExpiredSessions(ctx, now.UTC())
	if s.sessions != nil {
		_ = s.sessions.DeleteExpired(ctx)
	}
	if s.accounts != nil {
		_ = s.accounts.DeleteExpired(ctx)
	}
	for _, si := range []*SignIn{s.signin(), s.accountSignin()} {
		if si != nil {
			si.prune()
		}
	}
	if b := s.bridgeOf(); b != nil {
		b.prune()
	}
}

// ----- first run ------------------------------------------------------------

// FirstRun reports whether the installation is at first run: no first-run
// claim and no pre-update operator exist (C03). It is the one predicate
// every first-run surface reads (auth/status and the launcher, the restore
// routes, the setup probe, converge's recovery-codes default action and the
// claim), and it fails closed: an error returns (false, err), never "first
// run".
func (s *Service) FirstRun(ctx context.Context) (bool, error) {
	return s.store.FirstRun(ctx)
}

// ----- cookies ------------------------------------------------------------

// setSessionCookie writes a session's cookie under name: the console's or
// the account session's.
func setSessionCookie(w http.ResponseWriter, name string, cookie secret.Value) {
	setCookie(w, name, string(cookie.Reveal()), sessionLifetime)
}

// ----- session resolve / context ------------------------------------------

// sessionOutcome is what resolve found on a request.
type sessionOutcome int

const (
	sessionNone sessionOutcome = iota
	sessionFound
	sessionDuplicate
	// sessionDuplicateOld is the pre-update cookie sent twice.
	sessionDuplicateOld
)

// duplicateName is the cookie a duplicate outcome names.
func (o sessionOutcome) duplicateName() string {
	if o == sessionDuplicateOld {
		return legacySessionCookieName
	}
	return SessionCookieName
}

// resolve reads the request's console session cookie and resolves it. Only
// when the request carries none is the pre-update rasputin-session cookie
// read (preupdate.go), and only once InstallBridge has installed its
// resolver (geekdojo/geekdojo-brain#1005); a console cookie that resolves to
// nothing never falls back to it.
func (s *Service) resolve(r *http.Request) (Principal, secret.Value, sessionOutcome, error) {
	c, err := oneCookie(r, SessionCookieName)
	switch {
	case errors.Is(err, errDuplicateCookie):
		return Principal{}, secret.Value{}, sessionDuplicate, nil
	case err != nil:
		return s.resolvePreUpdate(r)
	case s.sessions == nil:
		return Principal{}, secret.Value{}, sessionNone, nil
	}
	cookie := secret.New([]byte(c.Value))
	p, ok, err := s.sessions.Resolve(r.Context(), cookie)
	if err != nil || !ok {
		cookie.Destroy()
		return Principal{}, secret.Value{}, sessionNone, err
	}
	return p, cookie, sessionFound, nil
}

// resolvePreUpdate resolves the request's pre-update session cookie, when
// the resolver is installed. Its outcome carries no cookie value: a
// pre-update session is never touched.
func (s *Service) resolvePreUpdate(r *http.Request) (Principal, secret.Value, sessionOutcome, error) {
	s.signInMu.RLock()
	pu := s.preUpdate
	s.signInMu.RUnlock()
	if pu == nil {
		return Principal{}, secret.Value{}, sessionNone, nil
	}
	c, err := oneCookie(r, legacySessionCookieName)
	switch {
	case errors.Is(err, errDuplicateCookie):
		return Principal{}, secret.Value{}, sessionDuplicateOld, nil
	case err != nil:
		return Principal{}, secret.Value{}, sessionNone, nil
	}
	p, ok, err := pu.resolve(r.Context(), c.Value)
	if err != nil || !ok {
		return Principal{}, secret.Value{}, sessionNone, err
	}
	return p, secret.Value{}, sessionFound, nil
}

// RequireSession wraps an http.Handler so it answers 403 when the request
// carries an Origin that is not on the allowlist, 400 when it carries the
// session cookie twice, and 401 unless it carries a live console session.
// Otherwise the handler runs with the Principal in its context, and the
// session is touched. The control lock is not here: the api's router wraps
// each control route in ControlLock (controllock.go).
//
// The Origin check covers what the other layers do not: WebSocket upgrades
// are GETs, which http.CrossOriginProtection lets through, and the WebSocket
// library matches an Origin by host alone when it equals the request's Host.
// This check compares the whole origin, scheme included, on every gated
// request, before the session is looked up.
func (s *Service) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.origins.requestOriginAllowed(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"origin not allowed"}`))
			return
		}
		p, cookie, outcome, err := s.resolve(r)
		switch {
		case err != nil:
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		case outcome == sessionDuplicate, outcome == sessionDuplicateOld:
			writeDuplicateCookie(w, outcome.duplicateName())
			return
		case outcome != sessionFound:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"auth required"}`))
			return
		}
		defer cookie.Destroy()
		if !p.Session.PreUpdate {
			_ = s.sessions.Touch(r.Context(), cookie) // last-active is display only; a failed write changes no decision
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

// RequireSessionFunc is the http.HandlerFunc-flavored variant.
func (s *Service) RequireSessionFunc(next http.HandlerFunc) http.HandlerFunc {
	wrapped := s.RequireSession(next)
	return wrapped.ServeHTTP
}

// resolveAccount reads the request's account session cookie and resolves
// it in the account store. Nothing else is read: no console cookie, and no
// pre-update one.
func (s *Service) resolveAccount(r *http.Request) (Principal, secret.Value, sessionOutcome, error) {
	c, err := oneCookie(r, AccountCookieName)
	switch {
	case errors.Is(err, errDuplicateCookie):
		return Principal{}, secret.Value{}, sessionDuplicate, nil
	case err != nil, s.accounts == nil:
		return Principal{}, secret.Value{}, sessionNone, nil
	}
	cookie := secret.New([]byte(c.Value))
	p, ok, err := s.accounts.Resolve(r.Context(), cookie)
	if err != nil || !ok {
		cookie.Destroy()
		return Principal{}, secret.Value{}, sessionNone, err
	}
	return p, cookie, sessionFound, nil
}

// RequireAccountSession is RequireSession for the app door's account mux
// (geekdojo/geekdojo-brain#319): 403 for an Origin other than the account
// sign-in's own (none is allowed while it is not installed), 400 for the
// account cookie sent twice, and 401 unless the request carries a live
// account session. A console cookie is never read here. The handler runs
// with the account Principal (Kind account, no roles) in its context.
func (s *Service) RequireAccountSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.accountOriginAllowed(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		p, cookie, outcome, err := s.resolveAccount(r)
		switch {
		case err != nil:
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		case outcome == sessionDuplicate:
			writeDuplicateCookie(w, AccountCookieName)
			return
		case outcome != sessionFound:
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "auth required"})
			return
		}
		defer cookie.Destroy()
		_ = s.accounts.Touch(r.Context(), cookie) // last-active is display only; a failed write changes no decision
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

// ----- helpers ------------------------------------------------------------

// ownCookiePrefix starts the name of every cookie the api sets, once an
// optional __Host- or __Secure- prefix is removed (signin-origin.md §5.3).
const ownCookiePrefix = "rasputin-"

// IsOwnCookie reports whether name is one of the api's own cookies: with an
// optional __Host- or __Secure- prefix removed, it starts with rasputin-
// (the session, the pending sign-in, the repair session and any later
// one). The sign-in doors strip these both ways, and StripCookies drops
// them before a request is forwarded (geekdojo/geekdojo-brain#985).
func IsOwnCookie(name string) bool {
	if rest, ok := strings.CutPrefix(name, "__Host-"); ok {
		name = rest
	} else if rest, ok := strings.CutPrefix(name, "__Secure-"); ok {
		name = rest
	}
	return strings.HasPrefix(name, ownCookiePrefix)
}

// StripCookies removes the api's own cookies (IsOwnCookie) from the Cookie
// header of a request about to be forwarded to another service (the Grafana
// proxy). The other service has no use for them, and a credential it never
// sees is one it cannot log, store or leak. Every other cookie is kept, so
// the upstream's own cookies still work.
func StripCookies(h http.Header) {
	if len(h.Values("Cookie")) == 0 {
		return
	}
	kept := make([]string, 0)
	for _, c := range (&http.Request{Header: h}).Cookies() {
		if IsOwnCookie(c.Name) {
			continue
		}
		kept = append(kept, c.String())
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}
