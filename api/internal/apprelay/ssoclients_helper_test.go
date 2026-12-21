package apprelay_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// noSSOVault is a vault that holds nothing: these tests deploy no sign-in
// app (geekdojo/geekdojo-brain#1027).
type noSSOVault struct{}

func (noSSOVault) Put(string, secret.Value) error { return nil }
func (noSSOVault) Remove(string) error            { return nil }
func (noSSOVault) Materialized(string) bool       { return false }

type noSSOSecrets struct{}

func (noSSOSecrets) ResolveCompose(context.Context, string, string) (secret.Value, map[string]secret.Value, error) {
	return secret.Value{}, nil, errors.New("test: no secret source")
}

// testSSOClients is the sign-in client service the app sagas take, for
// tests that do not exercise sign-in: store's apps, no identity service.
func testSSOClients(t *testing.T, store *apps.Store) *apps.SSOClients {
	t.Helper()
	s, err := apps.NewSSOClients(apps.SSODeps{Store: store, Vault: noSSOVault{}, Secrets: noSSOSecrets{}, StoreState: readyStore{},
		RouteHosts: func(string, bool) []string { return nil }, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatalf("NewSSOClients: %v", err)
	}
	return s
}
