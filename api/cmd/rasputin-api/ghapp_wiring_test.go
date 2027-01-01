package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1223-18 (4), as geekdojo/geekdojo-brain#1228 changes it (TC-1228-03
// (c)): the shipped wiring grants GitHub tokens only through the runner-pool
// grant, so an app whose compose is no recorded runner-pool version is
// refused ErrNotGranted by Bind and Issue, with no store or GitHub call (the
// store here refuses every call, and api.github.com is never reached).
func TestNewPoolCredentials_ShippedWiringGrantsNothing_TC1223_18(t *testing.T) {
	log, rec := logkittest.New()
	store := openAppsStore(t)
	grant := wiredGrant(t)
	now := time.Now().UTC()
	const id = "01J9ZK3Q0M8X7Y6W5V4T3S2R9Z"
	if err := store.Create(t.Context(), &apps.App{ID: id, Name: "pool", ComposeYAML: "services: {}\n", TargetNode: "n",
		SourceTile: "runner-pool", LastStatus: proto.AppStatusRunning, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	svc, err := newPoolCredentials(untouchedStore{t}, store, grant, log)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Bind(t.Context(), "alice", id, ghapp.BindRequest{ClientID: "Iv23li1", InstallationID: 1, Scope: ghapp.ScopeRepository,
		RepositoryIDs: []int64{1}, ScaleSetName: "rp", PrivateKey: secret.New([]byte("k")), AcknowledgeResidualPrivilege: true})
	if !errors.Is(err, ghapp.ErrNotGranted) {
		t.Errorf("Bind = %v, want ErrNotGranted", err)
	}
	a, _ := store.Get(t.Context(), id)
	if _, err := svc.Issue(t.Context(), a); !errors.Is(err, ghapp.ErrNotGranted) {
		t.Errorf("Issue = %v, want ErrNotGranted", err)
	}
	if n := len(rec.Records()); n != 0 {
		t.Errorf("%d records, want none from a refusal before any call", n)
	}
}

// TC-1224-52: the release switch for public groups ships false, and the
// composed Deps carries it.
func TestPublicRepositoriesSwitchShipsOff_TC1224_52(t *testing.T) {
	if publicRepositoriesEnabled {
		t.Fatal("publicRepositoriesEnabled ships true; public runner groups must stay off in this release")
	}
	d := poolCredentialsDeps(untouchedStore{t}, openAppsStore(t), wiredGrant(t), &ghapp.GitHub{}, slog.New(slog.DiscardHandler))
	if d.PublicRepositories != publicRepositoriesEnabled || d.PublicRepositories {
		t.Errorf("Deps.PublicRepositories = %t, want the switch (false)", d.PublicRepositories)
	}
	if _, err := ghapp.NewService(d); err != nil {
		t.Errorf("the composed Deps is refused: %v", err)
	}
}

// untouchedStore fails the test on any call.
type untouchedStore struct{ t *testing.T }

func (u untouchedStore) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	u.t.Error("the store was read")
	return secrets.Secret{}, errors.New("untouched")
}
func (u untouchedStore) Create(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	u.t.Error("the store was written")
	return 0, errors.New("untouched")
}
func (u untouchedStore) Replace(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	u.t.Error("the store was written")
	return 0, errors.New("untouched")
}
func (u untouchedStore) Delete(context.Context, secrets.Actor, secrets.Ref) error {
	u.t.Error("the store was deleted from")
	return errors.New("untouched")
}
