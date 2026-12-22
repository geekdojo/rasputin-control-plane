package apps

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// fakeVault is the identity service's vault entries in memory.
type fakeVault struct {
	mu      sync.Mutex
	put     map[string]string
	removed []string
	putErr  error
	rmErr   error
}

func newFakeVault() *fakeVault { return &fakeVault{put: map[string]string{}} }

func (v *fakeVault) Put(appID string, value secret.Value) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.putErr != nil {
		return v.putErr
	}
	v.put[appID] = string(value.Reveal())
	return nil
}

func (v *fakeVault) Remove(appID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.rmErr != nil {
		return v.rmErr
	}
	delete(v.put, appID)
	v.removed = append(v.removed, appID)
	return nil
}

func (v *fakeVault) Materialized(appID string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.put[appID]
	return ok
}

// emptyStore is an apps ledger with no app.
type emptyStore struct{}

func (emptyStore) Get(context.Context, string) (*App, error)          { return nil, nil }
func (emptyStore) List(context.Context) ([]*App, error)               { return nil, nil }
func (emptyStore) SetSSOClient(context.Context, string, string) error { return errors.New("no app") }
func (emptyStore) SetSSOFirstExchange(context.Context, string, bool) (bool, error) {
	return false, nil
}

// refusingSecrets refuses every resolve.
type refusingSecrets struct{}

func (refusingSecrets) ResolveCompose(context.Context, string, string) (secret.Value, map[string]secret.Value, error) {
	return secret.Value{}, nil, errors.New("test: no secret source")
}

// ssoFor is the sign-in client service the sagas' tests that do not
// exercise sign-in pass: store's apps (none for a nil store), no identity
// service, an in-memory vault.
func ssoFor(store *Store) *SSOClients {
	var st ssoStore = emptyStore{}
	if store != nil {
		st = store
	}
	s, err := NewSSOClients(SSODeps{Store: st, Vault: newFakeVault(), Secrets: refusingSecrets{}, StoreState: &fakeStoreState{},
		RouteHosts: func(string, bool) []string { return nil }, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		panic(err)
	}
	return s
}
