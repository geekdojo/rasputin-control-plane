package ghapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// discoverBound bounds one discovery: its store read and its GitHub calls
// (the installation list, the App and its anonymous lookup, up to two mints,
// five pages of groups or repositories, and a preview's scope check).
const discoverBound = 30 * time.Second

// DiscoverRequest is what the owner has entered so far, as the endpoint
// parsed it. PrivateKey is empty to use the bound key; the caller destroys
// it. A Scope with a ScaleSetName is a selection to preview.
type DiscoverRequest struct {
	ClientID             string
	InstallationID       int64
	PrivateKey           secret.Value
	Scope                Scope
	RepositoryIDs        []int64
	PrivateRunnerGroupID int64
	PublicRunnerGroupID  int64
	ScaleSetName         string
}

// What discovery found: the account kind and the scope its App fits. Never a
// GitHub plan name.
const (
	FoundPersonalAccount                 = "personal_account"
	FoundOrganizationRepositoryScope     = "organization_repository_scope"
	FoundOrganizationWithRunnerGroups    = "organization_with_runner_groups"
	FoundOrganizationWithoutRunnerGroups = "organization_without_runner_groups"
)

// DiscoveredApp is the App as the owner sees it.
type DiscoveredApp struct {
	Slug        string            `json:"slug"`
	Name        string            `json:"name"`
	HTMLURL     string            `json:"htmlUrl"`
	Permissions map[string]string `json:"permissions"`
}

// GroupCandidate is one of the organization's runner groups, with why it
// cannot be the private or the public group ("" when it can).
type GroupCandidate struct {
	ID                       int64    `json:"id"`
	Name                     string   `json:"name"`
	Visibility               string   `json:"visibility"`
	Default                  bool     `json:"default"`
	Inherited                bool     `json:"inherited"`
	AllowsPublicRepositories bool     `json:"allowsPublicRepositories"`
	RestrictedToWorkflows    bool     `json:"restrictedToWorkflows"`
	SelectedWorkflows        []string `json:"selectedWorkflows"`
	PrivateFit               string   `json:"privateFit"`
	PublicFit                string   `json:"publicFit"`
}

// RepositoryCandidate is one repository the installation reaches, with why
// repository scope cannot take it ("" when it can).
type RepositoryCandidate struct {
	ID       int64  `json:"id"`
	FullName string `json:"fullName"`
	Private  bool   `json:"private"`
	Excluded string `json:"excluded,omitempty"`
}

// msgRepositoryPublic is a public repository's exclusion in repository scope.
const msgRepositoryPublic = "public repositories run only in organization scope, through a public group"

// PreviewMember is one repository the selection would bind, and whether the
// owner already confirmed it in the stored binding.
type PreviewMember struct {
	ID        int64  `json:"id"`
	FullName  string `json:"fullName"`
	Private   bool   `json:"private"`
	GroupKind string `json:"groupKind,omitempty"`
	Confirmed bool   `json:"confirmed"`
}

// Preview is the effective scope of the selection, checked against GitHub
// as a bind checks it, with its members by full name.
type Preview struct {
	Scope              proto.GitHubScope `json:"scope"`
	Members            []PreviewMember   `json:"members"`
	PublicRepositories int               `json:"publicRepositories"`
}

// PreviewRefusal is a selection the scope policy refuses: its reason and the
// owner's sentence.
type PreviewRefusal struct {
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// Discovery is what Discover answers. It holds no key, JWT or token.
// InstallationID is the installation discovery used, which a bind then names
// (geekdojo/geekdojo-brain#1233).
type Discovery struct {
	InstallationID            int64                 `json:"installationId"`
	Account                   Account               `json:"account"`
	Scope                     Scope                 `json:"scope"`
	Found                     string                `json:"found"`
	FoundSentence             string                `json:"foundSentence"`
	App                       DiscoveredApp         `json:"app"`
	RequiredPermissions       map[string]string     `json:"requiredPermissions"`
	GrantedPermissions        map[string]string     `json:"grantedPermissions"`
	RunnerGroups              []GroupCandidate      `json:"runnerGroups"`
	Repositories              []RepositoryCandidate `json:"repositories"`
	Preview                   *Preview              `json:"preview,omitempty"`
	PreviewRefusal            *PreviewRefusal       `json:"previewRefusal,omitempty"`
	ResidualPrivilege         ResidualPrivilege     `json:"residualPrivilege"`
	PublicRepositoriesEnabled bool                  `json:"publicRepositoriesEnabled"`
	Statements                SetupStatements       `json:"statements"`
}

// Discover reads, as appID's owner user, what the App in req can bind: the
// account and its type, the scope the installation's permissions fit, its
// runner groups or repositories with each one's exclusion, and, for a
// selection, the effective scope it would bind (Preview or PreviewRefusal).
// It refuses a public App. It writes nothing, so an unconfirmed setup admits
// no work; every token it mints is destroyed before it returns. With no key
// it uses the stored one of the same App and installation, and with no
// installation ID the bound one (F-1233-38), or with no binding the App's
// one installation.
func (s *Service) Discover(ctx context.Context, user, appID string, req DiscoverRequest) (Discovery, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverBound)
	defer cancel()
	ref, err := s.grantedRef(ctx, appID)
	if err != nil {
		return Discovery{}, err
	}
	if err := checkDiscover(req); err != nil {
		return Discovery{}, err
	}
	stored, found, err := s.load(ctx, ref)
	if err != nil {
		return Discovery{}, err
	}
	defer stored.destroy()
	var binding *document
	if found {
		binding = &stored
	}
	return s.discover(ctx, slog.String("app_id", appID), user, binding, req)
}

// DiscoverForTile is Discover for a catalog tile's setup, before any app of
// it exists (geekdojo/geekdojo-brain#1233): the tile must be granted
// (ErrTileNotGranted otherwise, or ErrTileGrantUnchecked when the grant
// cannot be checked, each with no GitHub call), there is no binding, so req
// must carry the key, and it writes nothing.
func (s *Service) DiscoverForTile(ctx context.Context, user, tileID string, req DiscoverRequest) (Discovery, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverBound)
	defer cancel()
	granted, err := s.d.Grants.GrantsTile(tileID)
	if err != nil {
		return Discovery{}, fmt.Errorf("%w: tile %s: %w", ErrTileGrantUnchecked, tileID, err)
	}
	if !granted {
		return Discovery{}, fmt.Errorf("%w: tile %s", ErrTileNotGranted, tileID)
	}
	if err := checkDiscover(req); err != nil {
		return Discovery{}, err
	}
	return s.discover(ctx, slog.String("tile_id", tileID), user, nil, req)
}

// checkDiscover refuses a malformed client ID or installation ID (0 is none)
// and, for a selection, a malformed name or scope, before any store read or
// GitHub call.
func checkDiscover(req DiscoverRequest) error {
	if !clientIDRE.MatchString(req.ClientID) || req.InstallationID < 0 {
		return fmt.Errorf("%w: the client ID or the installation ID is malformed", ErrRequestInvalid)
	}
	if req.Scope == "" {
		return nil
	}
	if err := checkName(req.ScaleSetName, req.PublicRunnerGroupID); err != nil {
		return err
	}
	return checkScope(req.Scope, req.RepositoryIDs, req.PrivateRunnerGroupID, req.PublicRunnerGroupID)
}

// discover is both entries' discovery, for subject (the app_id or tile_id
// log field). stored is the app's stored binding, nil when there is none and
// always for a tile; the caller destroys it.
func (s *Service) discover(ctx context.Context, subject slog.Attr, user string, stored *document, req DiscoverRequest) (Discovery, error) {
	if stored != nil && req.InstallationID == 0 {
		req.InstallationID = stored.InstallationID
	}
	preview := req.Scope != ""
	sameBinding := stored != nil && stored.ClientID == req.ClientID && stored.InstallationID == req.InstallationID
	var keyBytes []byte
	switch {
	case req.PrivateKey.Len() > 0:
		keyBytes = req.PrivateKey.Reveal()
	case stored == nil:
		return Discovery{}, fmt.Errorf("%w: there is no binding yet, so the private key is required", ErrKeyInvalid)
	case !sameBinding:
		return Discovery{}, fmt.Errorf("%w: the client ID or the installation ID is not the bound one", ErrBindingMismatch)
	default:
		keyBytes = stored.PrivateKey
	}
	var bound *document
	if sameBinding {
		bound = stored
	}
	key, err := parseKey(keyBytes)
	if err != nil {
		return Discovery{}, err
	}
	jwt, err := sign(req.ClientID, key, s.d.Now())
	if err != nil {
		return Discovery{}, err
	}
	defer jwt.Destroy()
	inst, err := s.installation(ctx, jwt, req.InstallationID, bound)
	if err != nil {
		return Discovery{}, err
	}
	app, err := s.d.GitHub.App(ctx, jwt)
	if err != nil {
		return Discovery{}, err
	}
	if app.Public {
		return Discovery{}, newAppPublicError(app)
	}
	scope, err := fitScope(inst)
	if err != nil {
		return Discovery{}, err
	}
	if preview && req.Scope != scope {
		return Discovery{}, fmt.Errorf("%w: the installation's permissions fit %s scope, not %s", ErrScopeInvalid, scope, req.Scope)
	}
	m, err := s.d.GitHub.CreateToken(ctx, jwt, inst.ID, MintBody{Permissions: requiredPermissions(scope)})
	if err != nil {
		return Discovery{}, err
	}
	defer m.Token.Destroy()
	if m.Token.Len() == 0 {
		return Discovery{}, errNoToken
	}
	out := Discovery{InstallationID: inst.ID, Account: inst.Account, Scope: scope, RequiredPermissions: requiredPermissions(scope),
		GrantedPermissions: maps.Clone(inst.Permissions), App: DiscoveredApp{Slug: app.Slug, Name: app.Name, HTMLURL: appLink(app),
			Permissions: maps.Clone(app.Permissions)}, RunnerGroups: []GroupCandidate{}, Repositories: []RepositoryCandidate{},
		ResidualPrivilege: NewResidualPrivilege(scope), PublicRepositoriesEnabled: s.d.PublicRepositories, Statements: Statements()}
	if err := s.candidates(ctx, m.Token, inst, &out); err != nil {
		return Discovery{}, err
	}
	out.FoundSentence = foundSentence(out.Found)
	if preview {
		if err := s.preview(ctx, jwt, m.Token, inst, req, bound, &out); err != nil {
			return Discovery{}, err
		}
	}
	s.discovered(ctx, subject, user, out)
	return out, nil
}

// appLink is the App's GitHub page, kept only when it is one.
func appLink(a AppInfo) string {
	if strings.HasPrefix(a.HTMLURL, "https://github.com/") {
		return a.HTMLURL
	}
	return ""
}

// fitScope is the scope inst's granted permissions are exactly the set of,
// or a *PermissionsError against the nearer set. A personal account holding
// the organization set is ErrScopeInvalid, since it has no runner groups.
func fitScope(inst Installation) (Scope, error) {
	org := diffPermissions(ScopeOrganization, inst.Permissions)
	repo := diffPermissions(ScopeRepository, inst.Permissions)
	switch {
	case org == nil:
		if err := checkAccountScope(inst.Account.Type, ScopeOrganization); err != nil {
			return "", err
		}
		return ScopeOrganization, nil
	case repo == nil:
		return ScopeRepository, nil
	case len(org.Differing) < len(repo.Differing),
		len(org.Differing) == len(repo.Differing) && inst.Account.Type == accountOrganization:
		return "", org
	}
	return "", repo
}

// candidates fills d's runner groups (organization scope) or repositories
// (repository scope) and Found, read with the installation token tok.
func (s *Service) candidates(ctx context.Context, tok secret.Value, inst Installation, d *Discovery) error {
	if d.Scope == ScopeRepository {
		list, err := s.d.GitHub.InstallationRepositories(ctx, tok)
		if err != nil {
			return err
		}
		for _, r := range list.Repositories {
			c := RepositoryCandidate{ID: r.ID, FullName: r.FullName, Private: r.Private}
			if !r.Private {
				c.Excluded = msgRepositoryPublic
			}
			d.Repositories = append(d.Repositories, c)
		}
		d.Found = FoundOrganizationRepositoryScope
		if inst.Account.Type == accountUser {
			d.Found = FoundPersonalAccount
		}
		return nil
	}
	groups, err := s.d.GitHub.RunnerGroups(ctx, tok, inst.Account.Login)
	if err != nil {
		return err
	}
	d.Found = FoundOrganizationWithoutRunnerGroups
	for _, g := range groups {
		if !g.Default {
			d.Found = FoundOrganizationWithRunnerGroups
		}
		d.RunnerGroups = append(d.RunnerGroups, GroupCandidate{ID: g.ID, Name: g.Name, Visibility: g.Visibility, Default: g.Default,
			Inherited: g.Inherited, AllowsPublicRepositories: g.AllowsPublicRepositories, RestrictedToWorkflows: g.RestrictedToWorkflows,
			SelectedWorkflows: append([]string{}, g.SelectedWorkflows...),
			PrivateFit:        groupFit(g, proto.GitHubGroupPrivate, true),
			PublicFit:         groupFit(g, proto.GitHubGroupPublic, s.d.PublicRepositories)})
	}
	return nil
}

// groupFit is the sentence saying why g cannot be the group of kind, "" when
// it can. While public repositories are off, no group can be the public one.
func groupFit(g RunnerGroup, kind string, enabled bool) string {
	if reason := groupRefusal(g, g.ID, kind); reason != "" {
		return (&ScopeError{Reason: reason, RunnerGroupID: g.ID}).Sentence()
	}
	if !enabled {
		return msgPublicNotYet
	}
	return ""
}

// preview checks req's selection as a bind would (resolveScope, confirming
// members) and sets d.Preview, or d.PreviewRefusal for a scope the policy
// refuses. In repository scope it mints a token narrowed to the selected
// repositories, as the binding's tokens are; in organization scope tok is
// already the binding's token.
func (s *Service) preview(ctx context.Context, jwt, tok secret.Value, inst Installation, req DiscoverRequest, bound *document, d *Discovery) error {
	doc := document{ClientID: req.ClientID, InstallationID: inst.ID, ScaleSetName: req.ScaleSetName}.withScope(BindRequest{Scope: req.Scope,
		RepositoryIDs: req.RepositoryIDs, PrivateRunnerGroupID: req.PrivateRunnerGroupID, PublicRunnerGroupID: req.PublicRunnerGroupID},
		proto.GitHubScope{})
	if doc.Scope == ScopeRepository {
		m, err := s.d.GitHub.CreateToken(ctx, jwt, inst.ID, mintBody(doc))
		if err != nil {
			return err
		}
		defer m.Token.Destroy()
		if m.Token.Len() == 0 {
			return errNoToken
		}
		tok = m.Token
	}
	sc, err := s.resolveScope(ctx, tok, inst, doc, true)
	var se *ScopeError
	if errors.As(err, &se) {
		d.PreviewRefusal = &PreviewRefusal{Reason: se.Reason, Message: se.Sentence()}
		return nil
	}
	if err != nil {
		return err
	}
	p := &Preview{Scope: sc, Members: []PreviewMember{}}
	byID := map[int64]proto.GitHubRepository{}
	for _, r := range sc.Repositories {
		byID[r.ID] = r
	}
	add := func(r proto.GitHubRepository, kind string, confirmed []int64) {
		p.Members = append(p.Members, PreviewMember{ID: r.ID, FullName: r.FullName, Private: r.Private, GroupKind: kind,
			Confirmed: slices.Contains(confirmed, r.ID)})
		if !r.Private {
			p.PublicRepositories++
		}
	}
	if doc.Scope == ScopeRepository {
		var confirmed []int64
		if bound != nil && bound.Scope == ScopeRepository {
			confirmed = bound.RepositoryIDs
		}
		for _, r := range sc.Repositories {
			add(r, "", confirmed)
		}
	}
	for _, g := range sc.RunnerGroups {
		for _, id := range g.RepositoryIDs {
			add(byID[id], g.Kind, recordedMembers(bound, g))
		}
	}
	d.Preview = p
	return nil
}

// recordedMembers are the members the owner confirmed for group g in the
// stored binding, none when it is not bound or binds another group.
func recordedMembers(bound *document, g proto.GitHubRunnerGroup) []int64 {
	switch {
	case bound == nil:
		return nil
	case g.Kind == proto.GitHubGroupPrivate && bound.PrivateGroupID == g.ID:
		return bound.PrivateGroupRepositoryIDs
	case g.Kind == proto.GitHubGroupPublic && bound.PublicGroupID == g.ID:
		return bound.PublicGroupRepositoryIDs
	}
	return nil
}

// discovered writes discovery's INFO record for subject (app_id or tile_id):
// IDs and counts only.
func (s *Service) discovered(ctx context.Context, subject slog.Attr, user string, d Discovery) {
	attrs := []slog.Attr{slog.String("component", "ghapp"), slog.String("event", "ghapp.discovered"),
		subject, slog.String("user", user), slog.String("account_type", d.Account.Type),
		slog.String("scope", string(d.Scope)), slog.String("found", d.Found), slog.Int("runner_groups", len(d.RunnerGroups)),
		slog.Int("repositories", len(d.Repositories)), slog.Bool("preview", d.Preview != nil || d.PreviewRefusal != nil)}
	if d.PreviewRefusal != nil {
		attrs = append(attrs, slog.String("scope_reason", d.PreviewRefusal.Reason))
	}
	s.d.Log.LogAttrs(ctx, slog.LevelInfo, "GitHub App discovered", attrs...)
}
