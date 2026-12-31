// Package ghapp is the runner pool's GitHub App credential
// (geekdojo/geekdojo-brain#1223): one App private key per coordinator app,
// imported once by an owner and kept write-only in the secret store at
// apps/<ID>/_github-app, with the binding it was verified against.
//
// The service alone builds and signs the App JWT. Before every token it
// checks, as the App, that GitHub lists exactly the bound installation for
// the bound account and App, granted exactly the scope's permissions; then it
// mints an installation token narrowed to the binding (repository_ids for
// repository scope) and hands it to the coordinator over its relay socket.
// No caller supplies claims, a lifetime or bytes to sign, and nothing reads
// the key back.
//
// Layers (ARCH-BL): Service is the business service. The secrets service is
// its model service, authorizing an operator to write and delete and the
// GitHub signer only to read. GitHub is the REST client. The endpoints are
// the console routes (api/internal/api) and the relay (api/internal/apprelay).
package ghapp

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// CredentialStore is what the service needs of the secrets service.
// *secrets.Service satisfies it.
type CredentialStore interface {
	Read(ctx context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error)
	Create(ctx context.Context, a secrets.Actor, r secrets.Ref, value secret.Value) (int, error)
	Replace(ctx context.Context, a secrets.Actor, r secrets.Ref, value secret.Value) (int, error)
	Delete(ctx context.Context, a secrets.Actor, r secrets.Ref) error
}

// AppLookup reads an app's row; a missing app is (nil, nil). *apps.Store
// satisfies it.
type AppLookup interface {
	Get(ctx context.Context, id string) (*apps.App, error)
}

// Grants answers whether an app is granted GitHub tokens. TileGrants
// satisfies it.
type Grants interface {
	Granted(app *apps.App) bool
}

// GitHubAPI is the GitHub calls the service makes. *GitHub satisfies it.
type GitHubAPI interface {
	ListInstallations(ctx context.Context, jwt secret.Value) ([]Installation, error)
	CreateToken(ctx context.Context, jwt secret.Value, installationID int64, body MintBody) (Minted, error)
}

// Deps is everything a Service needs. NewService refuses a nil field.
type Deps struct {
	Secrets CredentialStore
	Apps    AppLookup
	Grants  Grants
	GitHub  GitHubAPI
	Now     func() time.Time
	Log     *slog.Logger
}

// issueBound bounds one issuance, its store read and its two GitHub calls,
// below the agent's 15 s bound on the whole relay call, so the api answers
// before the agent gives up. An issuance that takes this long is far outside
// normal bounds.
const issueBound = 10 * time.Second

// installationTokenLifetime is how long GitHub says an installation token
// lasts. A token whose expires_at is further out than this (plus a minute
// for clock difference) is not one GitHub minted as documented, and is
// refused. Nothing in Rasputin revokes a token sooner: it is valid until
// GitHub expires it.
const installationTokenLifetime = time.Hour

// Service is the GitHub App credential's business service.
type Service struct {
	d Deps
	// mu serializes Bind and Revoke, so a rotation's suspend, verify and
	// replace are not interleaved with another change.
	mu sync.Mutex
}

// NewService checks d. It does no I/O.
func NewService(d Deps) (*Service, error) {
	switch {
	case d.Secrets == nil:
		return nil, errors.New("ghapp: NewService: Deps.Secrets is nil")
	case d.Apps == nil:
		return nil, errors.New("ghapp: NewService: Deps.Apps is nil")
	case d.Grants == nil:
		return nil, errors.New("ghapp: NewService: Deps.Grants is nil")
	case d.GitHub == nil:
		return nil, errors.New("ghapp: NewService: Deps.GitHub is nil")
	case d.Now == nil:
		return nil, errors.New("ghapp: NewService: Deps.Now is nil")
	case d.Log == nil:
		return nil, errors.New("ghapp: NewService: Deps.Log is nil")
	}
	return &Service{d: d}, nil
}

// Bind imports, rotates or updates the scope of appID's binding, as user.
//
//   - Import (no binding yet): the key is required. The account, its type
//     and the App ID come from GitHub, never from the request. The entry is
//     created at generation 1.
//   - Rotation (a binding and a key): the client and installation must be
//     the bound ones. The binding is suspended first, then the new key is
//     verified, then the entry is replaced at the next generation and
//     resumed. A failure after the suspend leaves it suspended.
//   - Scope update (a binding and no key): the stored key is verified for
//     the new scope, and the entry is replaced at the next generation. A
//     suspension stays; a failure leaves the old scope.
//
// Every one needs AcknowledgeResidualPrivilege, checked before anything is
// parsed, called or written (ErrConsentRequired).
func (s *Service) Bind(ctx context.Context, user, appID string, req BindRequest) (Binding, error) {
	if !req.AcknowledgeResidualPrivilege {
		return Binding{}, ErrConsentRequired
	}
	ref, err := s.grantedRef(ctx, appID)
	if err != nil {
		return Binding{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, found, err := s.load(ctx, ref)
	if err != nil {
		return Binding{}, err
	}
	if !found {
		return s.importBinding(ctx, user, appID, ref, req)
	}
	defer stored.destroy()
	if req.ClientID != stored.ClientID || req.InstallationID != stored.InstallationID {
		return Binding{}, fmt.Errorf("%w: the client ID or the installation ID is not the bound one", ErrBindingMismatch)
	}
	if err := checkScope(req.Scope, req.RepositoryIDs); err != nil {
		return Binding{}, err
	}
	if err := checkAccountScope(stored.Account.Type, req.Scope); err != nil {
		return Binding{}, err
	}
	if req.PrivateKey.Len() == 0 {
		return s.updateScope(ctx, user, appID, ref, stored, req)
	}
	return s.rotate(ctx, user, appID, ref, stored, req)
}

// importBinding is Bind with no binding yet.
func (s *Service) importBinding(ctx context.Context, user, appID string, ref secrets.Ref, req BindRequest) (Binding, error) {
	if err := checkRequest(req); err != nil {
		return Binding{}, err
	}
	if req.PrivateKey.Len() == 0 {
		return Binding{}, fmt.Errorf("%w: there is no binding yet, so the private key is required", ErrKeyInvalid)
	}
	key, err := parseKey(req.PrivateKey.Reveal())
	if err != nil {
		return Binding{}, err
	}
	inst, err := s.verify(ctx, req.ClientID, key, req.InstallationID, nil, req.Scope)
	if err != nil {
		return Binding{}, err
	}
	if err := checkAccountScope(inst.Account.Type, req.Scope); err != nil {
		return Binding{}, err
	}
	d := document{Version: documentVersion, ClientID: req.ClientID, GitHubAppID: inst.AppID, InstallationID: inst.ID,
		Account: inst.Account, Scope: req.Scope, RepositoryIDs: req.RepositoryIDs, Generation: 1,
		PrivateKey: append([]byte(nil), req.PrivateKey.Reveal()...)}
	defer d.destroy()
	if err := s.write(ctx, user, ref, d, true); err != nil {
		return Binding{}, err
	}
	s.done(ctx, "ghapp.imported", "GitHub App credential imported", appID, user, d)
	return d.binding(), nil
}

// rotate is Bind with a binding and a new key.
func (s *Service) rotate(ctx context.Context, user, appID string, ref secrets.Ref, stored document, req BindRequest) (Binding, error) {
	key, err := parseKey(req.PrivateKey.Reveal())
	if err != nil {
		return Binding{}, err
	}
	suspended := stored
	suspended.Suspended = true
	if err := s.write(ctx, user, ref, suspended, false); err != nil {
		return Binding{}, err
	}
	if _, err := s.verify(ctx, stored.ClientID, key, stored.InstallationID, &stored, req.Scope); err != nil {
		return Binding{}, err
	}
	next := stored
	next.Generation, next.Suspended = stored.Generation+1, false
	next.Scope, next.RepositoryIDs = req.Scope, req.RepositoryIDs
	next.PrivateKey = append([]byte(nil), req.PrivateKey.Reveal()...)
	defer next.destroy()
	if err := s.write(ctx, user, ref, next, false); err != nil {
		return Binding{}, err
	}
	s.done(ctx, "ghapp.rotated", "GitHub App credential rotated", appID, user, next)
	return next.binding(), nil
}

// updateScope is Bind with a binding and no key.
func (s *Service) updateScope(ctx context.Context, user, appID string, ref secrets.Ref, stored document, req BindRequest) (Binding, error) {
	key, err := parseKey(stored.PrivateKey)
	if err != nil {
		return Binding{}, fmt.Errorf("%w: %w", ErrStoredInvalid, err)
	}
	if _, err := s.verify(ctx, stored.ClientID, key, stored.InstallationID, &stored, req.Scope); err != nil {
		return Binding{}, err
	}
	next := stored
	next.Generation = stored.Generation + 1
	next.Scope, next.RepositoryIDs = req.Scope, req.RepositoryIDs
	if err := s.write(ctx, user, ref, next, false); err != nil {
		return Binding{}, err
	}
	s.done(ctx, "ghapp.scope_updated", "GitHub App binding scope updated", appID, user, next)
	return next.binding(), nil
}

// Revoke deletes appID's credential with every version. It looks up neither
// the app nor its grant, so a key is never stranded by a removed row or a
// withdrawn grant, and an absent credential is success.
func (s *Service) Revoke(ctx context.Context, user, appID string) error {
	ref, err := secrets.AppGitHubCredential(appID)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoApp, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.d.Secrets.Delete(ctx, secrets.OperatorActor(user), ref); err != nil {
		return err
	}
	s.d.Log.LogAttrs(ctx, slog.LevelInfo, "GitHub App credential revoked",
		slog.String("component", "ghapp"), slog.String("event", "ghapp.revoked"),
		slog.String("app_id", appID), slog.String("user", user))
	return nil
}

// Issue mints one installation token for app, granted and bound, within
// issueBound. It refuses a suspended binding, and anything verify refuses,
// before the mint. The answer is a proto.GitHubToken as JSON; the caller
// destroys it.
func (s *Service) Issue(ctx context.Context, app *apps.App) (secret.Value, error) {
	ctx, cancel := context.WithTimeout(ctx, issueBound)
	defer cancel()
	if !s.d.Grants.Granted(app) {
		return secret.Value{}, ErrNotGranted
	}
	ref, err := secrets.AppGitHubCredential(app.ID)
	if err != nil {
		return secret.Value{}, fmt.Errorf("%w: %w", ErrNoApp, err)
	}
	d, found, err := s.load(ctx, ref)
	if err != nil {
		return secret.Value{}, err
	}
	if !found {
		return secret.Value{}, ErrNotBound
	}
	defer d.destroy()
	if d.Suspended {
		return secret.Value{}, ErrSuspended
	}
	key, err := parseKey(d.PrivateKey)
	if err != nil {
		return secret.Value{}, fmt.Errorf("%w: %w", ErrStoredInvalid, err)
	}
	jwt, err := sign(d.ClientID, key, s.d.Now())
	if err != nil {
		return secret.Value{}, err
	}
	defer jwt.Destroy()
	if _, err := s.check(ctx, jwt, d.InstallationID, &d, d.Scope); err != nil {
		return secret.Value{}, err
	}
	body := MintBody{Permissions: requiredPermissions(d.Scope)}
	if d.Scope == ScopeRepository {
		body.RepositoryIDs = d.RepositoryIDs
	}
	m, err := s.d.GitHub.CreateToken(ctx, jwt, d.InstallationID, body)
	if err != nil {
		return secret.Value{}, err
	}
	defer m.Token.Destroy()
	now := s.d.Now()
	switch {
	case m.Token.Len() == 0:
		return secret.Value{}, &GitHubError{Op: "create_token", Status: 201, Kind: ErrUnavailable, Err: errors.New("the answer holds no token")}
	case !m.ExpiresAt.After(now) || m.ExpiresAt.After(now.Add(installationTokenLifetime+time.Minute)):
		return secret.Value{}, &GitHubError{Op: "create_token", Status: 201, Kind: ErrUnavailable,
			Err: errors.New("the token's expires_at is not within the hour GitHub documents")}
	}
	out, err := json.Marshal(proto.GitHubToken{Token: string(m.Token.Reveal()), ExpiresAt: m.ExpiresAt,
		InstallationID: d.InstallationID, Generation: d.Generation})
	if err != nil {
		return secret.Value{}, fmt.Errorf("ghapp: encode the token reply: %w", err)
	}
	v := secret.New(out)
	clear(out)
	s.d.Log.LogAttrs(ctx, slog.LevelInfo, "GitHub installation token issued",
		slog.String("component", "ghapp"), slog.String("event", "ghapp.token_issued"),
		slog.String("app_id", app.ID), slog.Int64("installation_id", d.InstallationID), slog.Int("generation", d.Generation),
		slog.Time("expires_at", m.ExpiresAt), slog.Int("repositories", len(body.RepositoryIDs)))
	return v, nil
}

// grantedRef is appID's credential reference, for an app that exists and is
// granted GitHub tokens.
func (s *Service) grantedRef(ctx context.Context, appID string) (secrets.Ref, error) {
	ref, err := secrets.AppGitHubCredential(appID)
	if err != nil {
		return secrets.Ref{}, fmt.Errorf("%w: %w", ErrNoApp, err)
	}
	app, err := s.d.Apps.Get(ctx, appID)
	if err != nil {
		return secrets.Ref{}, fmt.Errorf("ghapp: look up app %s: %w", appID, err)
	}
	if app == nil {
		return secrets.Ref{}, fmt.Errorf("%w: %s", ErrNoApp, appID)
	}
	if !s.d.Grants.Granted(app) {
		return secrets.Ref{}, fmt.Errorf("%w: %s", ErrNotGranted, appID)
	}
	return ref, nil
}

// load reads and strictly decodes the credential as the signer. found is
// false when there is none.
func (s *Service) load(ctx context.Context, ref secrets.Ref) (document, bool, error) {
	got, err := s.d.Secrets.Read(ctx, secrets.GitHubSignerActor(), ref)
	if errors.Is(err, secretstore.ErrNotFound) {
		return document{}, false, nil
	}
	if err != nil {
		return document{}, false, err
	}
	defer got.Value.Destroy()
	d, err := decodeDocument(got.Value)
	if err != nil {
		return document{}, false, err
	}
	return d, true, nil
}

// write stores d as the operator user: a create when create is set, otherwise a
// replace under check-and-set.
func (s *Service) write(ctx context.Context, user string, ref secrets.Ref, d document, create bool) error {
	v, err := d.encode()
	if err != nil {
		return err
	}
	defer v.Destroy()
	op := secrets.OperatorActor(user)
	if create {
		_, err = s.d.Secrets.Create(ctx, op, ref, v)
	} else {
		_, err = s.d.Secrets.Replace(ctx, op, ref, v)
	}
	return err
}

// verify signs a JWT for clientID with key and checks the installation with
// it (check).
func (s *Service) verify(ctx context.Context, clientID string, key *rsa.PrivateKey, installationID int64, bound *document, sc Scope) (Installation, error) {
	jwt, err := sign(clientID, key, s.d.Now())
	if err != nil {
		return Installation{}, err
	}
	defer jwt.Destroy()
	return s.check(ctx, jwt, installationID, bound, sc)
}

// check lists the App's installations with jwt and requires exactly one,
// installationID; for a binding, its account ID and App ID; an account of
// type Organization or User; and granted permissions exactly scope sc's set
// (*PermissionsError otherwise).
func (s *Service) check(ctx context.Context, jwt secret.Value, installationID int64, bound *document, sc Scope) (Installation, error) {
	list, err := s.d.GitHub.ListInstallations(ctx, jwt)
	if err != nil {
		return Installation{}, err
	}
	if len(list) != 1 {
		return Installation{}, fmt.Errorf("%w: the App has %d installations, not exactly one", ErrRefused, len(list))
	}
	inst := list[0]
	switch {
	case inst.ID != installationID && bound == nil:
		return Installation{}, fmt.Errorf("%w: the App's one installation is not the named one", ErrRefused)
	case inst.ID != installationID:
		return Installation{}, fmt.Errorf("%w: the App's one installation is not the bound one", ErrBindingMismatch)
	case bound != nil && (inst.Account.ID != bound.Account.ID || inst.AppID != bound.GitHubAppID):
		return Installation{}, fmt.Errorf("%w: the installation's account or App is not the bound one", ErrBindingMismatch)
	case inst.Account.ID <= 0 || inst.AppID <= 0:
		return Installation{}, fmt.Errorf("%w: the installation carries no account or App ID", ErrUnavailable)
	case inst.Account.Type != accountOrganization && inst.Account.Type != accountUser:
		return Installation{}, fmt.Errorf("%w: the installation's account is neither an organization nor a personal account", ErrRefused)
	}
	if pe := diffPermissions(sc, inst.Permissions); pe != nil {
		return Installation{}, pe
	}
	return inst, nil
}

// done writes the one INFO record of a binding change.
func (s *Service) done(ctx context.Context, event, msg, appID, user string, d document) {
	s.d.Log.LogAttrs(ctx, slog.LevelInfo, msg,
		slog.String("component", "ghapp"), slog.String("event", event),
		slog.String("app_id", appID), slog.String("user", user), slog.String("client_id", d.ClientID),
		slog.Int64("installation_id", d.InstallationID), slog.Int64("account_id", d.Account.ID),
		slog.String("account_type", d.Account.Type), slog.String("scope", string(d.Scope)), slog.Int("generation", d.Generation))
}
