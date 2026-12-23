package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/logoutrelay"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// Signing someone out reaches the apps that can be told
// (geekdojo/geekdojo-brain#1029, Identity 7.5): the identity service posts an
// app's logout token to the api on loopback, the relay checks it against the
// app door's keys for that app's client and hands it to the agent on the
// app's node, and the revoker's apps step reports which apps were told.
// Under keycloak with the doors on only; otherwise the apps step stays
// NoHook and nothing answers an app client's back-channel path.

// backchannelBase is where the identity service posts every client's logout
// token: the api's https listener on loopback, which keycloak.service reaches
// and trusts (the api leaf names 127.0.0.1). The console's, the account's and
// each app's URL is this plus the client id.
const backchannelBase = "https://127.0.0.1/api/identity/backchannel/"

// logoutRegister is the one register the revoker's session ender and its apps
// step share with the relay, or nil outside keycloak with the doors on.
type logoutRegister struct{ reg *logoutrelay.Register }

// newLogoutRegister builds the register under keycloak with the doors on.
func newLogoutRegister(mode string, doorsOn bool) logoutRegister {
	if mode != identityModeKeycloak || !doorsOn {
		return logoutRegister{}
	}
	return logoutRegister{reg: logoutrelay.NewRegister()}
}

// appsHook is the revoker's apps step: nil (NoHook) without a register.
func (l logoutRegister) appsHook() accounts.Hook {
	if l.reg == nil {
		return nil
	}
	return logoutrelay.AppsHook{Reg: l.reg}
}

// wrapSessions is the revoker's session ender, recording which revocation
// job each sign-out belongs to; nil without a register.
func (l logoutRegister) wrapSessions() func(accounts.RevokeSessions) accounts.RevokeSessions {
	if l.reg == nil {
		return nil
	}
	return func(inner accounts.RevokeSessions) accounts.RevokeSessions {
		return logoutrelay.Recording{Inner: inner, Reg: l.reg}
	}
}

// signInAppsFor builds the apps a person signs in to over the accounts'
// Users: access is whether the account holds an app role at all.
func signInAppsFor(store *apps.Store) func(*accounts.Users) (*apps.SignInApps, error) {
	return func(users *accounts.Users) (*apps.SignInApps, error) {
		return apps.NewSignInApps(apps.SignInAppsDeps{Store: store, Access: func(ctx context.Context, sub string) (bool, error) {
			p, err := users.Read(ctx, sub)
			if err != nil {
				return false, err
			}
			return p.AppRole != "", nil
		}})
	}
}

// logoutRelayRunner is the job runner as the relay uses it (*jobs.Runner).
type logoutRelayRunner interface {
	logoutrelay.Runner
	Register(jobs.Workflow)
}

// logoutRelayDeps is what the relay's wiring takes from main.
type logoutRelayDeps struct {
	reg     logoutRegister
	table   doors.Table
	client  codeClient
	targets logoutrelay.Targets
	runner  logoutRelayRunner
	bus     logoutrelay.Bus
	silence logoutrelay.Silence
	now     func() time.Time
	log     *slog.Logger
}

// logoutRelayWiring builds the relay when the register was, registers its
// workflow and returns its handler; nil otherwise. It does no I/O: each
// app's verifier is built on its first token, under main's ctx as the
// sign-ins' are. An error is a programming
// error, which main treats as fatal.
func logoutRelayWiring(ctx context.Context, d logoutRelayDeps) (http.Handler, error) {
	if d.reg.reg == nil {
		return nil, nil
	}
	if d.client == nil || d.targets == nil || d.runner == nil || d.bus == nil || d.silence == nil || d.now == nil || d.log == nil {
		return nil, errors.New("logout relay: a collaborator is nil under keycloak with the doors on")
	}
	app := d.table.App
	relay, err := logoutrelay.NewRelay(logoutrelay.RelayDeps{
		Targets: d.targets,
		Verifiers: func(clientID string) (*idtoken.Verifier, error) {
			return idtoken.New(ctx, app.Issuer, clientID, d.client.Forwarding(app.SetForwarded), d.now)
		},
		Runner: d.runner, Held: accounts.NewHeld(), Reg: d.reg.reg, Bus: d.bus, Silence: d.silence, Log: d.log,
	})
	if err != nil {
		return nil, fmt.Errorf("logout relay: %w", err)
	}
	h, err := logoutrelay.NewHandler(relay, d.log)
	if err != nil {
		return nil, fmt.Errorf("logout relay: %w", err)
	}
	d.runner.Register(relay.Workflow())
	return h, nil
}
