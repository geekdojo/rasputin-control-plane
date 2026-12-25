package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storestate"
)

// The outside apps and devices (geekdojo/geekdojo-brain#1032, Identity 7.8),
// under keycloak only.

// outsideStepTimeout marks an outside app's job step dead only far outside
// normal: a step writes one client and, for a confidential one, a secret.
const outsideStepTimeout = identityRealmStepTimeout

// errStoreNotReady is a confidential add while the secret store isn't
// ready, or with none configured.
var errStoreNotReady = errors.New("the secret store is not ready")

// outsideDeps is what buildOutside takes from main.
type outsideDeps struct {
	mode   string
	dbPath string
	// store is the one outside apps' store, which main opens once and the
	// secret store's roll-forward shares; nil opens it here.
	store *outside.Store
	// late is the identity side of the clients and the groups (appSSO's
	// late); vault the file vault appSSO built.
	late    *ssoIdentityLate
	vault   outside.Vault
	secrets outside.Secrets
	// storeState is the secret store's state (appStoreState).
	storeState interface {
		Configured() bool
		State(ctx context.Context) (storestate.State, error)
	}
	runner interface {
		outside.Runner
		Register(jobs.Workflow)
	}
	now func() time.Time
	log *slog.Logger
}

// outsideBindings is the outside clients' bindings as mergeBindings takes
// them: the read, nil with a zero wiring, and the log a collision goes to.
type outsideBindings struct {
	read func(ctx context.Context) (map[string]flows.Variant, error)
	log  *slog.Logger
}

// outsideWiring is what buildOutside built; the zero value outside
// keycloak.
type outsideWiring struct {
	svc      *outside.Service
	bindings outsideBindings
}

// buildOutside opens the outside apps' store unless main passed it, builds
// their service and registers their three workflows, under keycloak only.
// main calls it before wireAccounts and so before runner.Recover, so a client job cut
// off by a restart is recovered with its workflow. In any other mode it
// returns the zero wiring and registers nothing.
func buildOutside(ctx context.Context, d outsideDeps) (outsideWiring, error) {
	if d.mode != identityModeKeycloak {
		return outsideWiring{}, nil
	}
	if d.late == nil || d.vault == nil || d.secrets == nil || d.storeState == nil || d.runner == nil || d.now == nil || d.log == nil {
		return outsideWiring{}, errors.New("outside apps: a collaborator is nil under keycloak")
	}
	store := d.store
	if store == nil {
		var err error
		if store, err = outside.OpenStore(ctx, d.dbPath); err != nil {
			return outsideWiring{}, fmt.Errorf("outside apps: %w", err)
		}
	}
	svc, err := outside.New(outside.Deps{Store: store, Clients: d.late, Secrets: d.secrets, Vault: d.vault, GroupApps: d.late,
		Held: accounts.NewHeld(), Runner: d.runner, StoreReady: storeReadyFor(d.storeState), Now: d.now, Log: d.log})
	if err != nil {
		_ = store.Close()
		return outsideWiring{}, fmt.Errorf("outside apps: %w", err)
	}
	for _, wf := range svc.Workflows(outsideStepTimeout) {
		d.runner.Register(wf)
	}
	return outsideWiring{svc: svc, bindings: outsideBindings{read: svc.Bindings, log: d.log}}, nil
}

// storeReadyFor answers nil only while a configured store reads ready.
func storeReadyFor(st interface {
	Configured() bool
	State(ctx context.Context) (storestate.State, error)
}) func(context.Context) error {
	return func(ctx context.Context) error {
		if !st.Configured() {
			return errStoreNotReady
		}
		s, err := st.State(ctx)
		if err != nil {
			return err
		}
		if s != storestate.Ready {
			return fmt.Errorf("%w: %s", errStoreNotReady, s)
		}
		return nil
	}
}

// outsideServer is the api's side of the outside apps.
type outsideServer interface {
	SetOutsideApps(apipkg.OutsideApps)
	SetReimport(apipkg.Reimports)
	SetSigningCert(apipkg.SigningCert)
	SetModeReader(apipkg.ModeReader)
}

// install gives the api the outside apps' routes, and writes every ready
// confidential client's vault entry on the store's first ready reading (or
// once now with no store). It registers nothing: its signature holds no
// runner. With a zero wiring or a nil keeper it does nothing, so the routes
// answer 503 unwired, as installSigningKey leaves the rotate route.
func (w outsideWiring) install(ctx context.Context, srv outsideServer, keeper *signingkey.Keeper, modes apipkg.ModeReader, storeFirst firstReader) {
	if w.svc == nil || keeper == nil {
		return
	}
	srv.SetOutsideApps(w.svc)
	srv.SetReimport(keeper)
	srv.SetSigningCert(keeper)
	srv.SetModeReader(modes)
	onStoreFirstReady(ctx, storeFirst, w.svc.MaterializeAll)
}

// appClients is the outside clients as the app door looks them up:
// policy.NoAppClients with a zero wiring.
func (w outsideWiring) appClients() policy.AppClients {
	if w.svc == nil {
		return policy.NoAppClients{}
	}
	return w.svc
}

// groupApps is the outside apps a group can list: none with a zero wiring.
func (w outsideWiring) groupApps() accounts.GroupAppSource {
	if w.svc == nil {
		return accounts.StaticGroupApps{}
	}
	return outsideGroupApps{svc: w.svc}
}

// mergeBindings is the converger's app bindings: the catalog's first, then
// the outside clients'. An outside entry whose client id the catalog
// already holds is dropped and logged at ERROR, never allowed to replace
// the installed app's. Either read's error fails the merge (R88, R117).
func mergeBindings(catalog func(ctx context.Context) (map[string]flows.Variant, error), out outsideBindings) func(ctx context.Context) (map[string]flows.Variant, error) {
	return func(ctx context.Context) (map[string]flows.Variant, error) {
		m, err := catalog(ctx)
		if err != nil {
			return nil, err
		}
		if out.read == nil {
			return m, nil
		}
		o, err := out.read(ctx)
		if err != nil {
			return nil, err
		}
		merged := maps.Clone(m)
		if merged == nil {
			merged = map[string]flows.Variant{}
		}
		for id, v := range o {
			if _, taken := merged[id]; taken {
				out.log.LogAttrs(ctx, slog.LevelError, "An outside app shares an installed app's client id, so it doesn't sign anyone in.",
					slog.String("event", "identity.outside.client_id_taken"), slog.String("client_id", id))
				continue
			}
			merged[id] = v
		}
		return merged, nil
	}
}
