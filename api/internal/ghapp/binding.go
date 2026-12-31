package ghapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Scope is what a binding's tokens reach.
type Scope string

const (
	// ScopeRepository: one scale set per selected private repository, each
	// token narrowed to the selected repositories.
	ScopeRepository Scope = "repository"
	// ScopeOrganization: a private runner group, a public one, or both, each
	// with its own scale set; a token is not narrowed by repository.
	ScopeOrganization Scope = "organization"
)

// maxRepositories is the most repositories one token request may name.
const maxRepositories = 500

// The account types GitHub reports.
const (
	accountOrganization = "Organization"
	accountUser         = "User"
)

// requiredPermissions is the single home of each scope's permission set: the
// installation must be granted exactly this, and each token asks for it.
func requiredPermissions(s Scope) map[string]string {
	switch s {
	case ScopeRepository:
		return map[string]string{"administration": "write", "metadata": "read"}
	case ScopeOrganization:
		return map[string]string{"organization_self_hosted_runners": "write", "metadata": "read"}
	}
	return nil
}

// DocLink is one page of GitHub's own documentation.
type DocLink struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// ResidualPrivilege is what an owner is asked to read before binding a scope
// (Bryce, 2026-12-31: direct them to GitHub's docs to understand the
// requirements and risks). It is GitHub's documentation of the scope's App
// permissions and of self-hosted runner security, and carries no
// Rasputin-written account of the token's powers.
type ResidualPrivilege struct {
	Scope   Scope     `json:"scope"`
	Message string    `json:"message"`
	Docs    []DocLink `json:"docs"`
}

// The GitHub documentation pages a consent links to. Each resolved to a
// docs.github.com page on 2026-12-30, with the anchors present.
const (
	docPermissions      = "https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps"
	docRunnerRisks      = "https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners"
	docInstallationAuth = "https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation"
)

// scopeDocs is the single home of each scope's links.
func scopeDocs(s Scope) []DocLink {
	metadata := DocLink{"Repository permissions for Metadata", docPermissions + "#repository-permissions-for-metadata"}
	common := []DocLink{
		{"Hardening for self-hosted runners", docRunnerRisks},
		{"Authenticating as a GitHub App installation", docInstallationAuth},
	}
	switch s {
	case ScopeRepository:
		return append([]DocLink{{"Repository permissions for Administration", docPermissions + "#repository-permissions-for-administration"}, metadata}, common...)
	case ScopeOrganization:
		return append([]DocLink{{"Organization permissions for Self-hosted runners", docPermissions + "#organization-permissions-for-self-hosted-runners"}, metadata}, common...)
	}
	// An unknown scope: the owner is shown both scopes' pages, since the
	// refusal comes before the scope is checked.
	return append([]DocLink{
		{"Repository permissions for Administration", docPermissions + "#repository-permissions-for-administration"},
		{"Organization permissions for Self-hosted runners", docPermissions + "#organization-permissions-for-self-hosted-runners"},
		metadata,
	}, common...)
}

// NewResidualPrivilege is scope s's consent: GitHub's pages on what its
// permissions allow and on self-hosted runner security, and the sentence
// that points the owner to them.
func NewResidualPrivilege(s Scope) ResidualPrivilege {
	docs := scopeDocs(s)
	msg := "Before you bind this GitHub App, read GitHub's documentation of what its permissions allow and of self-hosted runner security:"
	for i, d := range docs {
		sep := ","
		if i == len(docs)-1 {
			sep = "."
		}
		msg += " " + d.URL + sep
	}
	msg += " Then send the request again with acknowledgeResidualPrivilege set to true."
	return ResidualPrivilege{Scope: s, Message: msg, Docs: docs}
}

// BindRequest is an import, a rotation or a scope update, as the endpoint
// parsed it. PrivateKey is empty for a scope update; the caller destroys it.
//
// PrivateRunnerGroupID and PublicRunnerGroupID are organization scope's
// groups (geekdojo/geekdojo-brain#1224): at least one, each positive when
// set, and different. ScaleSetName is the pool's scale set base name,
// required on every request and fixed once bound.
type BindRequest struct {
	ClientID                     string
	InstallationID               int64
	PrivateKey                   secret.Value
	Scope                        Scope
	RepositoryIDs                []int64
	PrivateRunnerGroupID         int64
	PublicRunnerGroupID          int64
	ScaleSetName                 string
	AcknowledgeResidualPrivilege bool
}

// Binding is a binding as an owner sees it: everything but the key.
type Binding struct {
	ClientID       string  `json:"clientId"`
	GitHubAppID    int64   `json:"githubAppId"`
	InstallationID int64   `json:"installationId"`
	Account        Account `json:"account"`
	Scope          Scope   `json:"scope"`
	RepositoryIDs  []int64 `json:"repositoryIds"`
	// The organization groups (0 when not bound) and the scale set name.
	PrivateRunnerGroupID int64  `json:"privateRunnerGroupId"`
	PublicRunnerGroupID  int64  `json:"publicRunnerGroupId"`
	ScaleSetName         string `json:"scaleSetName"`
	Generation           int    `json:"generation"`
	Suspended            bool   `json:"suspended"`
	// EffectiveScope is the scope Bind just checked against GitHub: each
	// group's kind, members, public access and pins, the scope the owner
	// confirms.
	EffectiveScope    proto.GitHubScope `json:"effectiveScope"`
	ResidualPrivilege ResidualPrivilege `json:"residualPrivilege"`
}

// clientIDRE is a GitHub App client ID (Iv23li…, Iv1.…) or numeric App ID.
var clientIDRE = regexp.MustCompile(`^[A-Za-z0-9.]{1,64}$`)

// checkRequest checks the fields that need no GitHub answer: the client ID,
// the installation ID, and the scope with its repository and group IDs.
func checkRequest(r BindRequest) error {
	if !clientIDRE.MatchString(r.ClientID) {
		return fmt.Errorf("%w: the client ID is not a GitHub App client ID", ErrRequestInvalid)
	}
	if r.InstallationID <= 0 {
		return fmt.Errorf("%w: the installation ID is not a positive number", ErrRequestInvalid)
	}
	return checkScope(r.Scope, r.RepositoryIDs, r.PrivateRunnerGroupID, r.PublicRunnerGroupID)
}

// checkName is ErrNameInvalid for a scale set name proto.ValidScaleSetName
// refuses, or, with a public group, one whose public name it refuses (so
// the base name is at most 57 characters then).
func checkName(name string, publicGroupID int64) error {
	if !proto.ValidScaleSetName(name) {
		return fmt.Errorf("%w: it is not 1 to 64 letters, digits, dots, dashes or underscores", ErrNameInvalid)
	}
	if publicGroupID != 0 && !proto.ValidScaleSetName(proto.PublicScaleSetName(name)) {
		return fmt.Errorf("%w: with a public group it is at most 57 characters", ErrNameInvalid)
	}
	return nil
}

// checkScope: repository scope names 1 to maxRepositories distinct positive
// IDs and no runner group; organization scope names no repository and a
// private group, a public group or both, each positive when set, and
// different.
func checkScope(s Scope, ids []int64, privateGroup, publicGroup int64) error {
	switch s {
	case ScopeRepository:
		if privateGroup != 0 || publicGroup != 0 {
			return fmt.Errorf("%w: repository scope names no runner group", ErrScopeInvalid)
		}
		if len(ids) == 0 || len(ids) > maxRepositories {
			return fmt.Errorf("%w: repository scope names 1 to %d repositories, not %d", ErrScopeInvalid, maxRepositories, len(ids))
		}
		seen := map[int64]bool{}
		for _, id := range ids {
			if id <= 0 || seen[id] {
				return fmt.Errorf("%w: a repository ID is not positive, or is named twice", ErrScopeInvalid)
			}
			seen[id] = true
		}
		return nil
	case ScopeOrganization:
		switch {
		case len(ids) != 0:
			return fmt.Errorf("%w: organization scope names no repositories", ErrScopeInvalid)
		case privateGroup == 0 && publicGroup == 0:
			return fmt.Errorf("%w: organization scope names a private runner group, a public one, or both", ErrScopeInvalid)
		case privateGroup < 0 || publicGroup < 0:
			return fmt.Errorf("%w: a runner group ID is not positive", ErrScopeInvalid)
		case privateGroup == publicGroup:
			return fmt.Errorf("%w: the private and public runner groups are the same", ErrScopeInvalid)
		}
		return nil
	}
	return fmt.Errorf("%w: the scope is neither repository nor organization", ErrScopeInvalid)
}

// checkAccountScope: a personal account has no runner groups, so it binds
// repository scope only.
func checkAccountScope(accountType string, s Scope) error {
	if accountType == accountUser && s != ScopeRepository {
		return fmt.Errorf("%w: a personal account binds repository scope only", ErrScopeInvalid)
	}
	return nil
}

// documentVersion is the stored document's version.
const documentVersion = 1

// document is the stored credential: the binding and its key, written
// together in one check-and-set write. PrivateKey is the PEM, base64 in the
// JSON, held as bytes so it can be cleared.
type document struct {
	Version        int     `json:"version"`
	ClientID       string  `json:"clientId"`
	GitHubAppID    int64   `json:"appId"`
	InstallationID int64   `json:"installationId"`
	Account        Account `json:"account"`
	Scope          Scope   `json:"scope"`
	RepositoryIDs  []int64 `json:"repositoryIds"`
	// The organization groups and the members the owner last confirmed for
	// each (geekdojo/geekdojo-brain#1224); none in repository scope.
	PrivateGroupID            int64   `json:"privateGroupId,omitempty"`
	PublicGroupID             int64   `json:"publicGroupId,omitempty"`
	PrivateGroupRepositoryIDs []int64 `json:"privateGroupRepositoryIds,omitempty"`
	PublicGroupRepositoryIDs  []int64 `json:"publicGroupRepositoryIds,omitempty"`
	ScaleSetName              string  `json:"scaleSetName"`
	Generation                int     `json:"generation"`
	Suspended                 bool    `json:"suspended"`
	PrivateKey                []byte  `json:"privateKey"`
}

// encode is the document as the stored value. The caller destroys it.
func (d document) encode() (secret.Value, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return secret.Value{}, fmt.Errorf("ghapp: encode the credential: %w", err)
	}
	v := secret.New(b)
	clear(b)
	return v, nil
}

// destroy clears the key bytes.
func (d *document) destroy() { clear(d.PrivateKey) }

// decodeDocument decodes the stored value strictly: version 1, no unknown
// field, nothing after it, and every field a binding needs present. A
// refusal is ErrStoredInvalid, naming the field and never a value.
func decodeDocument(v secret.Value) (document, error) {
	var d document
	dec := json.NewDecoder(bytes.NewReader(v.Reveal()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		d.destroy()
		return document{}, fmt.Errorf("%w: it is not one JSON document of the known fields", ErrStoredInvalid)
	}
	if _, err := dec.Token(); err != io.EOF {
		d.destroy()
		return document{}, fmt.Errorf("%w: there is more after the document", ErrStoredInvalid)
	}
	var why string
	switch {
	case d.Version != documentVersion:
		why = fmt.Sprintf("version %d is not %d", d.Version, documentVersion)
	case len(d.PrivateKey) == 0:
		why = "privateKey is missing"
	case !clientIDRE.MatchString(d.ClientID):
		why = "clientId is missing or malformed"
	case d.InstallationID <= 0 || d.GitHubAppID <= 0 || d.Account.ID <= 0:
		why = "an ID is missing"
	case d.Account.Type != accountOrganization && d.Account.Type != accountUser:
		why = "the account type is neither Organization nor User"
	case d.Generation < 1:
		why = "the generation is not positive"
	case checkScope(d.Scope, d.RepositoryIDs, d.PrivateGroupID, d.PublicGroupID) != nil:
		why = "the scope is not valid"
	case checkName(d.ScaleSetName, d.PublicGroupID) != nil:
		why = "scaleSetName is missing or malformed"
	case (d.PrivateGroupID != 0) != (len(d.PrivateGroupRepositoryIDs) != 0),
		(d.PublicGroupID != 0) != (len(d.PublicGroupRepositoryIDs) != 0):
		why = "a runner group and its confirmed repositories do not match"
	}
	if why != "" {
		d.destroy()
		return document{}, fmt.Errorf("%w: %s", ErrStoredInvalid, why)
	}
	return d, nil
}

// binding is the owner's view of d, with the scope Bind just checked.
func (d document) binding(sc proto.GitHubScope) Binding {
	return Binding{ClientID: d.ClientID, GitHubAppID: d.GitHubAppID, InstallationID: d.InstallationID, Account: d.Account,
		Scope: d.Scope, RepositoryIDs: append([]int64(nil), d.RepositoryIDs...), PrivateRunnerGroupID: d.PrivateGroupID,
		PublicRunnerGroupID: d.PublicGroupID, ScaleSetName: d.ScaleSetName, Generation: d.Generation, Suspended: d.Suspended,
		EffectiveScope: sc, ResidualPrivilege: NewResidualPrivilege(d.Scope)}
}

// withScope is d bound to req's scope, with the members sc confirmed for
// each group.
func (d document) withScope(req BindRequest, sc proto.GitHubScope) document {
	d.Scope, d.RepositoryIDs = req.Scope, req.RepositoryIDs
	d.PrivateGroupID, d.PublicGroupID = req.PrivateRunnerGroupID, req.PublicRunnerGroupID
	d.PrivateGroupRepositoryIDs, d.PublicGroupRepositoryIDs = nil, nil
	for _, g := range sc.RunnerGroups {
		ids := append([]int64(nil), g.RepositoryIDs...)
		if g.Kind == proto.GitHubGroupPrivate {
			d.PrivateGroupRepositoryIDs = ids
		} else {
			d.PublicGroupRepositoryIDs = ids
		}
	}
	return d
}

// permRE bounds what a permission name or level from GitHub may be before
// it is named in a message or a log record.
var permRE = regexp.MustCompile(`^[a-z_]{1,64}$`)

// diffPermissions is nil when granted is exactly the scope's set, and
// otherwise the differing keys: each extra one and each at another level
// with its granted level, each missing one as "none". A name or level that
// is not a plain permission word is named "unknown".
func diffPermissions(s Scope, granted map[string]string) *PermissionsError {
	want := requiredPermissions(s)
	diff := map[string]string{}
	for k, v := range granted {
		if want[k] == v {
			continue
		}
		if !permRE.MatchString(k) {
			k = "unknown"
		}
		if !permRE.MatchString(v) {
			v = "unknown"
		}
		diff[k] = v
	}
	for k := range want {
		if _, ok := granted[k]; !ok {
			diff[k] = "none"
		}
	}
	if len(diff) == 0 {
		return nil
	}
	return &PermissionsError{Required: maps.Clone(want), Differing: diff}
}
