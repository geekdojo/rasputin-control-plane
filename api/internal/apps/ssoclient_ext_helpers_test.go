package apps_test

import (
	"context"
	"errors"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storestate"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

type extVault struct{}

func (extVault) Put(string, secret.Value) error { return nil }
func (extVault) Remove(string) error            { return nil }
func (extVault) Materialized(string) bool       { return false }

// extNoStore is a cluster with no secret store.
type extNoStore struct{}

func (extNoStore) Configured() bool { return false }
func (extNoStore) State(context.Context) (storestate.State, error) {
	return "", errors.New("test: no secret store")
}

type extNoSecrets struct{}

func (extNoSecrets) ResolveCompose(context.Context, string, string) (secret.Value, map[string]secret.Value, error) {
	return secret.Value{}, nil, errors.New("test: no secret source")
}

// ssoFor is the sign-in client service for sagas whose tests do not
// exercise sign-in: store's apps, no identity service, a vault that holds
// nothing.
func ssoFor(store *apps.Store) *apps.SSOClients {
	s, err := apps.NewSSOClients(apps.SSODeps{Store: store, Vault: extVault{}, Secrets: extNoSecrets{}, StoreState: extNoStore{},
		RouteHosts: func(string, bool) []string { return nil }, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		panic(err)
	}
	return s
}
