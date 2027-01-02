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

// Grants answers whether an app is granted GitHub tokens, and whether a
// catalog tile is, for the discovery its setup makes before any app of it
// exists (geekdojo/geekdojo-brain#1233). Each fails closed: Granted answers
// false for a grant it cannot check, and GrantsTile answers false with the
// error, so the tile's setup can say the check failed rather than that the
// tile is not recorded. TileGrants and *runnerpools.Grant satisfy it.
type Grants interface {
	Granted(app *apps.App) bool
	GrantsTile(tileID string) (bool, error)
}

// GitHubAPI is the GitHub calls the service makes. *GitHub satisfies it.
type GitHubAPI interface {
	ListInstallations(ctx context.Context, jwt secret.Value) ([]Installation, error)
	CreateToken(ctx context.Context, jwt secret.Value, installationID int64, body MintBody) (Minted, error)
	RunnerGroup(ctx context.Context, tok secret.Value, org string, id int64) (RunnerGroup, error)
	RunnerGroupRepositories(ctx context.Context, tok secret.Value, org string, id int64) (RepositoryList, error)
	InstallationRepositories(ctx context.Context, tok secret.Value) (RepositoryList, error)
	App(ctx context.Context, jwt secret.Value) (AppInfo, error)
	RunnerGroups(ctx context.Context, tok secret.Value, org string) ([]RunnerGroup, error)
}

// Deps is everything a Service needs. NewService refuses a nil field.
//
// PublicRepositories is the release switch for public groups
// (geekdojo/geekdojo-brain#1224): while it is false, a public group that
// passes every other check is still refused as repository_public. The
// composition root sets it, and it ships false.
type Deps struct {
	Secrets            CredentialStore
	Apps               AppLookup
	Grants             Grants
	GitHub             GitHubAPI
	Now                func() time.Time
	Log                *slog.Logger
	PublicRepositories bool
}

// issueBound bounds one issuance, its store read and its GitHub calls,
// below the agent's 15 s bound on the whole relay call, so the api answers
// before the agent gives up. An organization issuance makes at most 19 calls
// (the installation list, the mint, two groups, five pages of members each,
// and five pages of the installation's repositories), and typical groups 7;
// a repository issuance at most 7 (F-1224-08). A GitHub slow enough to pass
// the bound fails the issuance closed, as unavailable, and nothing latches:
// the next one tries again.
const issueBound = 10 * time.Second

// Issued is one issuance: Reply, the proto.GitHubToken as JSON with its
// scope, which the caller destroys; and Scope, the same scope as a typed
// value for an in-process caller (geekdojo/geekdojo-brain#1224, F-1224-02).
type Issued struct {
	Reply secret.Value
	Scope proto.GitHubScope
}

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
	// F-1224-16: the name is checked before any store read, key parse,
	// GitHub call or write, so a mistyped one never suspends a binding.
	if err := checkName(req.ScaleSetName, req.PublicRunnerGroupID); err != nil {
		return Binding{}, err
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
	if req.ScaleSetName != stored.ScaleSetName {
		return Binding{}, fmt.Errorf("%w: revoke the binding and bind again to rename it", ErrNameChanged)
	}
	if err := checkScope(req.Scope, req.RepositoryIDs, req.PrivateRunnerGroupID, req.PublicRunnerGroupID); err != nil {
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
	candidate := document{Version: documentVersion, ClientID: req.ClientID, InstallationID: req.InstallationID,
		ScaleSetName: req.ScaleSetName, Generation: 1}.withScope(req, proto.GitHubScope{})
	inst, sc, err := s.verifyScope(ctx, key, nil, candidate)
	if err != nil {
		return Binding{}, err
	}
	d := candidate.withScope(req, sc)
	d.GitHubAppID, d.InstallationID, d.Account = inst.AppID, inst.ID, inst.Account
	d.PrivateKey = append([]byte(nil), req.PrivateKey.Reveal()...)
	defer d.destroy()
	if err := s.write(ctx, user, ref, d, true); err != nil {
		return Binding{}, err
	}
	s.done(ctx, "ghapp.imported", "GitHub App credential imported", appID, user, d, sc)
	return d.binding(sc), nil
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
	_, sc, err := s.verifyScope(ctx, key, &stored, stored.withScope(req, proto.GitHubScope{}))
	if err != nil {
		return Binding{}, err
	}
	next := stored.withScope(req, sc)
	next.Generation, next.Suspended = stored.Generation+1, false
	next.PrivateKey = append([]byte(nil), req.PrivateKey.Reveal()...)
	defer next.destroy()
	if err := s.write(ctx, user, ref, next, false); err != nil {
		return Binding{}, err
	}
	s.done(ctx, "ghapp.rotated", "GitHub App credential rotated", appID, user, next, sc)
	return next.binding(sc), nil
}

// updateScope is Bind with a binding and no key.
func (s *Service) updateScope(ctx context.Context, user, appID string, ref secrets.Ref, stored document, req BindRequest) (Binding, error) {
	key, err := parseKey(stored.PrivateKey)
	if err != nil {
		return Binding{}, fmt.Errorf("%w: %w", ErrStoredInvalid, err)
	}
	_, sc, err := s.verifyScope(ctx, key, &stored, stored.withScope(req, proto.GitHubScope{}))
	if err != nil {
		return Binding{}, err
	}
	next := stored.withScope(req, sc)
	next.Generation = stored.Generation + 1
	if err := s.write(ctx, user, ref, next, false); err != nil {
		return Binding{}, err
	}
	s.done(ctx, "ghapp.scope_updated", "GitHub App binding scope updated", appID, user, next, sc)
	return next.binding(sc), nil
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
// issueBound. It refuses a suspended binding, and anything check refuses,
// before the mint; then it checks the runner scope with the minted token
// (resolveScope) and refuses, destroying the token, if the policy does. The
// reply is a proto.GitHubToken as JSON carrying the checked scope, and
// Issued.Scope is the same scope typed; the caller destroys the reply. A
// refusal returns an empty Issued.
func (s *Service) Issue(ctx context.Context, app *apps.App) (Issued, error) {
	ctx, cancel := context.WithTimeout(ctx, issueBound)
	defer cancel()
	if !s.d.Grants.Granted(app) {
		return Issued{}, ErrNotGranted
	}
	ref, err := secrets.AppGitHubCredential(app.ID)
	if err != nil {
		return Issued{}, fmt.Errorf("%w: %w", ErrNoApp, err)
	}
	d, found, err := s.load(ctx, ref)
	if err != nil {
		return Issued{}, err
	}
	if !found {
		return Issued{}, ErrNotBound
	}
	defer d.destroy()
	m, sc, err := s.mintChecked(ctx, d)
	if err != nil {
		return Issued{}, err
	}
	defer m.Token.Destroy()
	out, err := json.Marshal(proto.GitHubToken{Token: string(m.Token.Reveal()), ExpiresAt: m.ExpiresAt,
		InstallationID: d.InstallationID, Generation: d.Generation, Scope: sc})
	if err != nil {
		return Issued{}, fmt.Errorf("ghapp: encode the token reply: %w", err)
	}
	v := secret.New(out)
	clear(out)
	s.d.Log.LogAttrs(ctx, slog.LevelInfo, "GitHub installation token issued",
		append([]slog.Attr{slog.String("component", "ghapp"), slog.String("event", "ghapp.token_issued"),
			slog.String("app_id", app.ID), slog.Int64("installation_id", d.InstallationID), slog.Int("generation", d.Generation),
			slog.Time("expires_at", m.ExpiresAt)}, scopeAttrs(d, sc)...)...)
	return Issued{Reply: v, Scope: sc}, nil
}

// mintChecked is every check an issuance makes of stored binding d, in its
// order: not suspended, the stored key, the App JWT, the installation
// (check), the mint and its expiry, and the runner scope against the
// recorded members (resolveScope, confirm false). Issue and Status both run
// it, so Status reports exactly what Issue would refuse. The caller destroys
// the token.
func (s *Service) mintChecked(ctx context.Context, d document) (Minted, proto.GitHubScope, error) {
	if d.Suspended {
		return Minted{}, proto.GitHubScope{}, ErrSuspended
	}
	key, err := parseKey(d.PrivateKey)
	if err != nil {
		return Minted{}, proto.GitHubScope{}, fmt.Errorf("%w: %w", ErrStoredInvalid, err)
	}
	jwt, err := sign(d.ClientID, key, s.d.Now())
	if err != nil {
		return Minted{}, proto.GitHubScope{}, err
	}
	defer jwt.Destroy()
	inst, err := s.check(ctx, jwt, d.InstallationID, &d, d.Scope)
	if err != nil {
		return Minted{}, proto.GitHubScope{}, err
	}
	m, err := s.d.GitHub.CreateToken(ctx, jwt, d.InstallationID, mintBody(d))
	if err != nil {
		return Minted{}, proto.GitHubScope{}, err
	}
	now := s.d.Now()
	switch {
	case m.Token.Len() == 0:
		m.Token.Destroy()
		return Minted{}, proto.GitHubScope{}, errNoToken
	case !m.ExpiresAt.After(now) || m.ExpiresAt.After(now.Add(installationTokenLifetime+time.Minute)):
		m.Token.Destroy()
		return Minted{}, proto.GitHubScope{}, &GitHubError{Op: "create_token", Status: 201, Kind: ErrUnavailable,
			Err: errors.New("the token's expires_at is not within the hour GitHub documents")}
	}
	sc, err := s.resolveScope(ctx, m.Token, inst, d, false)
	if err != nil {
		m.Token.Destroy()
		return Minted{}, proto.GitHubScope{}, err
	}
	return m, sc, nil
}

// errNoToken is a mint answer that holds no token.
var errNoToken = &GitHubError{Op: "create_token", Status: 201, Kind: ErrUnavailable, Err: errors.New("the answer holds no token")}

// mintBody is the token request for d: the scope's permissions, and for
// repository scope its repositories.
func mintBody(d document) MintBody {
	body := MintBody{Permissions: requiredPermissions(d.Scope)}
	if d.Scope == ScopeRepository {
		body.RepositoryIDs = d.RepositoryIDs
	}
	return body
}

// verifyScope is a Bind's GitHub check of d: it signs a JWT with key, checks
// the installation (check; bound is nil on an import), refuses organization
// scope on a personal account, refuses a public App (refusePublic), mints a token for d and checks d's runner
// scope with it, confirming each group's current members. The token is
// destroyed before it returns.
func (s *Service) verifyScope(ctx context.Context, key *rsa.PrivateKey, bound *document, d document) (Installation, proto.GitHubScope, error) {
	jwt, err := sign(d.ClientID, key, s.d.Now())
	if err != nil {
		return Installation{}, proto.GitHubScope{}, err
	}
	defer jwt.Destroy()
	inst, err := s.check(ctx, jwt, d.InstallationID, bound, d.Scope)
	if err != nil {
		return Installation{}, proto.GitHubScope{}, err
	}
	if err := checkAccountScope(inst.Account.Type, d.Scope); err != nil {
		return Installation{}, proto.GitHubScope{}, err
	}
	if err := s.refusePublic(ctx, jwt); err != nil {
		return Installation{}, proto.GitHubScope{}, err
	}
	m, err := s.d.GitHub.CreateToken(ctx, jwt, inst.ID, mintBody(d))
	if err != nil {
		return Installation{}, proto.GitHubScope{}, err
	}
	defer m.Token.Destroy()
	if m.Token.Len() == 0 {
		return Installation{}, proto.GitHubScope{}, errNoToken
	}
	sc, err := s.resolveScope(ctx, m.Token, inst, d, true)
	if err != nil {
		return Installation{}, proto.GitHubScope{}, err
	}
	return inst, sc, nil
}

// refusePublic reads the App with jwt and refuses a public one
// (*AppPublicError): anyone could install it, and a second installation
// stops the pool. A lookup that cannot finish fails closed.
func (s *Service) refusePublic(ctx context.Context, jwt secret.Value) error {
	app, err := s.d.GitHub.App(ctx, jwt)
	if err != nil {
		return err
	}
	if app.Public {
		return newAppPublicError(app)
	}
	return nil
}

// scopeAttrs are the scope fields of the ghapp INFO records.
func scopeAttrs(d document, sc proto.GitHubScope) []slog.Attr {
	public, restricted := 0, false
	for _, r := range sc.Repositories {
		if !r.Private {
			public++
		}
	}
	for _, g := range sc.RunnerGroups {
		restricted = restricted || g.WorkflowsRestricted
	}
	return []slog.Attr{slog.Int64("private_group_id", d.PrivateGroupID), slog.Int64("public_group_id", d.PublicGroupID),
		slog.String("scale_set_name", d.ScaleSetName), slog.Int("repositories", len(sc.Repositories)),
		slog.Int("public_repositories", public), slog.Bool("workflows_restricted", restricted)}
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

// check lists the App's installations with jwt and requires exactly one,
// installationID; for a binding, its account ID and App ID; an account of
// type Organization or User; and granted permissions exactly scope sc's set
// (*PermissionsError otherwise).
func (s *Service) check(ctx context.Context, jwt secret.Value, installationID int64, bound *document, sc Scope) (Installation, error) {
	inst, err := s.installation(ctx, jwt, installationID, bound)
	if err != nil {
		return Installation{}, err
	}
	if pe := diffPermissions(sc, inst.Permissions); pe != nil {
		return Installation{}, pe
	}
	return inst, nil
}

// installation is check with no permission diff: exactly one installation,
// installationID, matching the binding when there is one, of an
// organization or a personal account. With no binding, installationID 0 is
// whichever one installation the App has: only discovery passes 0
// (geekdojo/geekdojo-brain#1233), as a bind refuses it first (checkRequest). Discovery reads the granted
// permissions itself, to find the scope they fit.
func (s *Service) installation(ctx context.Context, jwt secret.Value, installationID int64, bound *document) (Installation, error) {
	list, err := s.d.GitHub.ListInstallations(ctx, jwt)
	if err != nil {
		return Installation{}, err
	}
	if len(list) != 1 {
		return Installation{}, fmt.Errorf("%w: the App has %d installations, not exactly one", ErrRefused, len(list))
	}
	inst := list[0]
	switch {
	case bound == nil && installationID != 0 && inst.ID != installationID:
		return Installation{}, fmt.Errorf("%w: the App's one installation is not the named one", ErrRefused)
	case bound != nil && inst.ID != installationID:
		return Installation{}, fmt.Errorf("%w: the App's one installation is not the bound one", ErrBindingMismatch)
	case bound != nil && (inst.Account.ID != bound.Account.ID || inst.AppID != bound.GitHubAppID):
		return Installation{}, fmt.Errorf("%w: the installation's account or App is not the bound one", ErrBindingMismatch)
	case inst.Account.ID <= 0 || inst.AppID <= 0:
		return Installation{}, fmt.Errorf("%w: the installation carries no account or App ID", ErrUnavailable)
	case inst.Account.Type != accountOrganization && inst.Account.Type != accountUser:
		return Installation{}, fmt.Errorf("%w: the installation's account is neither an organization nor a personal account", ErrRefused)
	}
	return inst, nil
}

// done writes the one INFO record of a binding change.
func (s *Service) done(ctx context.Context, event, msg, appID, user string, d document, sc proto.GitHubScope) {
	s.d.Log.LogAttrs(ctx, slog.LevelInfo, msg,
		append([]slog.Attr{slog.String("component", "ghapp"), slog.String("event", event),
			slog.String("app_id", appID), slog.String("user", user), slog.String("client_id", d.ClientID),
			slog.Int64("installation_id", d.InstallationID), slog.Int64("account_id", d.Account.ID),
			slog.String("account_type", d.Account.Type), slog.String("scope", string(d.Scope)), slog.Int("generation", d.Generation)},
			scopeAttrs(d, sc)...)...)
}
