package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

// A person's network credentials (geekdojo/geekdojo-brain#1044, Identity
// 9.3): the network password and the device certificates, under keycloak
// only.

// networkDenyPolicy is the network password's deny-list check alone: the
// shipped list, without the sign-in password's other rules.
const networkDenyPolicy = "passwordBlacklist(" + flows.DenylistFile + ")"

// networkHookFor is the revoker's network step over the identity service:
// a change of a person's network grants removes the device records and the
// network password they no longer allow, under the one accounts lock, and
// lost access signs the person off the network devices through signOff,
// the one Disconnector (geekdojo/geekdojo-brain#1046). wireAccounts calls it
// under keycloak only, where signOff is always built.
func networkHookFor(admin radius.Admin, rand io.Reader, lock sync.Locker, signOff *radius.Disconnector) func(*accounts.Users) (accounts.Hook, error) {
	return func(users *accounts.Users) (accounts.Hook, error) {
		if signOff == nil {
			return nil, errors.New("radius: the network step has no Disconnector")
		}
		reader, err := radius.NewKeycloakAccounts(admin, identityRealm, rand)
		if err != nil {
			return nil, err
		}
		return radius.NewNetworkHook(reader, users, lock, signOff)
	}
}

// networkCredentialRunner is the job runner as the credentials use it
// (*jobs.Runner).
type networkCredentialRunner interface {
	SubmitFor(ctx context.Context, by authz.Submitter, kind string, spec any, prepare func(jobID string) error) (*jobs.Job, error)
	Register(w jobs.Workflow)
}

// networkCredentialDeps are wireNetworkCredentials' collaborators. users
// and fresh are the accounts' (wireAccounts), lock the one accounts lock,
// store the one RADIUS store.
type networkCredentialDeps struct {
	mode  string
	admin radius.Admin
	users *accounts.Users
	fresh *accounts.Fresh
	lock  sync.Locker
	store *radius.Store
	// signOff is the one Disconnector, which a certificate's revocation and
	// a network password's clear sign the person off through (#1046).
	signOff   *radius.Disconnector
	listDir   string
	trustDir  string
	clusterID string
	caDeps    tlsca.Deps
	cpCA      *tlsca.CA
	runner    networkCredentialRunner
	rand      io.Reader
	now       func() time.Time
	log       *slog.Logger
}

// networkCredentialsWiring is what wireNetworkCredentials built: nothing
// outside keycloak, or with no cluster id.
type networkCredentialsWiring struct {
	creds *radius.Credentials
}

// wireNetworkCredentials builds the credentials and registers their four
// workflows. It does no I/O but the dummy id's draw. With no cluster id (a
// dev run) there is no RADIUS server name for a device to trust, so the
// credentials are off, at INFO, and the routes answer 503. An error is a
// programming error, which main treats as fatal.
func wireNetworkCredentials(ctx context.Context, d networkCredentialDeps) (networkCredentialsWiring, error) {
	if d.mode != identityModeKeycloak {
		return networkCredentialsWiring{}, nil
	}
	if d.clusterID == "" {
		d.log.InfoContext(ctx, "network credentials off: no cluster id", "component", "radius", "setting", "RASPUTIN_CLUSTER_ID")
		return networkCredentialsWiring{}, nil
	}
	if d.signOff == nil {
		return networkCredentialsWiring{}, errors.New("radius: the network credentials have no Disconnector")
	}
	reader, err := radius.NewKeycloakAccounts(d.admin, identityRealm, d.rand)
	if err != nil {
		return networkCredentialsWiring{}, err
	}
	deny, err := pwpolicy.New(d.listDir, networkDenyPolicy)
	if err != nil {
		return networkCredentialsWiring{}, err
	}
	creds, err := radius.NewCredentials(radius.CredentialDeps{
		Accounts: reader, Users: d.users, Lock: d.lock, State: d.store, Deny: deny,
		TrustDir: d.trustDir, CADeps: d.caDeps, ControlplaneCA: d.cpCA, ClusterID: d.clusterID,
		Runner: d.runner, Fresh: d.fresh, Downloads: radius.NewDownloads(), SignOff: d.signOff,
		Rand: d.rand, Now: d.now, Log: d.log,
	})
	if err != nil {
		return networkCredentialsWiring{}, err
	}
	for _, wf := range creds.Workflows() {
		d.runner.Register(wf)
	}
	return networkCredentialsWiring{creds: creds}, nil
}

// actions are the set and issue fresh-sign-in actions, by kind; none when
// off.
func (w networkCredentialsWiring) actions() map[string]auth.Action {
	if w.creds == nil {
		return nil
	}
	return w.creds.Actions()
}

// install gives the api the credential routes' collaborator and the network
// views (geekdojo/geekdojo-brain#1047), the same one; when off the routes
// answer 503 identity_not_ready.
func (w networkCredentialsWiring) install(srv interface {
	SetNetworkCredentials(apipkg.NetworkCredentials)
	SetNetworkReads(apipkg.NetworkReads)
}) {
	if w.creds != nil {
		srv.SetNetworkCredentials(w.creds)
		srv.SetNetworkReads(w.creds)
	}
}
