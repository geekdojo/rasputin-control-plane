package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
)

// "Your account" at the app door (geekdojo/geekdojo-brain#319): its sign-in
// is the rasputin-account client of the app door, built here under the same
// conditions as the console's (keycloak, the doors on), from the same
// identity client, Admin API session, readiness, require-a-second-step setup
// and fresh-sign-in actions, with its own door, host, verifier, cookies,
// landings and session store. It has no console callback: it never claims
// first run or gives administrator, and its sessions are self only.

const (
	// accountClient is the app door's own client.
	accountClient = "rasputin-account"
	// accountBackchannelURL is where the identity service posts an account
	// session's logout token: the api's https listener on loopback, as the
	// console's.
	accountBackchannelURL = "https://127.0.0.1/api/identity/backchannel/" + accountClient
)

// accountRedirectURI is the account client's one redirect URI:
// https://signin.<cid>.internal/api/auth/callback.
func accountRedirectURI(table doors.Table) string {
	return "https://" + table.App.Host + consoleCallbackPath
}

// accountSignInDeps is what the wiring takes from main.
type accountSignInDeps struct {
	mode     string
	doorsOn  bool
	table    doors.Table
	client   codeClient
	session  adminSession
	ready    auth.Readiness
	sessions *auth.AccountSessions
	actions  map[string]auth.Action
	accounts signInAccounts
	clock    auth.ClockFact
	now      func() time.Time
	log      *slog.Logger
}

// accountSignInWiring builds the account sign-in under keycloak with the
// doors on, and nil otherwise. It does no I/O. An error is a programming
// error, which main treats as fatal.
func accountSignInWiring(ctx context.Context, d accountSignInDeps) (*auth.SignIn, error) {
	if d.mode != identityModeKeycloak || !d.doorsOn {
		return nil, nil
	}
	if d.client == nil || d.session == nil || d.ready == nil || d.sessions == nil || len(d.actions) == 0 || d.clock == nil ||
		d.now == nil || d.log == nil || !d.accounts.complete() {
		return nil, errors.New("account sign-in: a collaborator is nil under keycloak with the doors on")
	}
	app := d.table.App
	verifier, err := idtoken.New(ctx, app.Issuer, accountClient, d.client.Forwarding(app.SetForwarded), d.now)
	if err != nil {
		return nil, fmt.Errorf("account sign-in: %w", err)
	}
	si, err := auth.NewSignIn(auth.SignInDeps{
		Door: app, Host: app.Host, ClientID: accountClient, Realm: identityRealm,
		Exchanger: d.client, Verifier: verifier, Ender: sidEnder{session: d.session}, Ready: d.ready,
		Sessions: d.sessions, Cookies: auth.AccountCookies(), Landing: auth.AccountLanding(),
		Setup: d.accounts.setup, CodesSetup: d.accounts.codesSetup, RequireMFA: d.accounts.requireMFA,
		Actions: d.actions, Clock: d.clock, Now: d.now, Rand: rand.Reader, Log: d.log,
	})
	if err != nil {
		return nil, fmt.Errorf("account sign-in: %w", err)
	}
	d.log.InfoContext(ctx, "account sign-in wired", "component", "auth", "issuer", app.Issuer, "host", app.Host)
	return si, nil
}

// installAccountSignIn installs si on svc when it was built.
func installAccountSignIn(svc interface{ SetAccountSignIn(*auth.SignIn) error }, si *auth.SignIn) error {
	if si == nil {
		return nil
	}
	if err := svc.SetAccountSignIn(si); err != nil {
		return fmt.Errorf("account sign-in: %w", err)
	}
	return nil
}

// accountMux is the api server's account mux (*api.Server).
type accountMux interface {
	AccountHandler() (http.Handler, error)
}

// accountHandler is srv's account mux when the account sign-in was built,
// and nil otherwise, which keeps the doors closed. A mux that does not
// build is one configfault ERROR.
func accountHandler(ctx context.Context, srv accountMux, si *auth.SignIn, log *slog.Logger) http.Handler {
	if si == nil {
		return nil
	}
	h, err := srv.AccountHandler()
	if err != nil {
		log.ErrorContext(ctx, "Your account not served", "configfault", true, "component", "auth", "err", err.Error())
		return nil
	}
	return h
}
