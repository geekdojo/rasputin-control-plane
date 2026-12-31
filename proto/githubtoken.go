package proto

import (
	"errors"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The GitHub token operation (geekdojo/geekdojo-brain#1223). A coordinator
// app granted GitHub tokens asks for one installation token on its relay
// socket (POST /v1/github/token, with no body). The agent carries it to the
// api as an AppSecretCall with this op, the socket's app id and nothing else;
// the api's reply carries a GitHubToken, as JSON, in Value. The api builds and
// signs the App JWT itself: a call carries no claims, no lifetime and nothing
// to sign.
const AppGitHubTokenOp = "github.token"

// GitHubToken is one installation token the api minted for the app's bound
// GitHub App installation, narrowed to the binding's repositories and
// permissions. Generation is the binding's credential generation: it counts
// every import, rotation and scope change. The token is valid until ExpiresAt,
// which GitHub sets (one hour); nothing revokes it sooner.
//
// Scope is the runner scope the api checked against GitHub with this same
// token, just before it answered (geekdojo/geekdojo-brain#1224). A reply
// without one comes from an older api, and the coordinator refuses it.
type GitHubToken struct {
	Token          string      `json:"token"`
	ExpiresAt      time.Time   `json:"expiresAt"`
	InstallationID int64       `json:"installationId"`
	Generation     int         `json:"generation"`
	Scope          GitHubScope `json:"scope"`
}

// LogValue renders the token reply without the token.
func (g GitHubToken) LogValue() slog.Value {
	return slog.GroupValue(slog.Time("expiresAt", g.ExpiresAt), slog.Int64("installationId", g.InstallationID),
		slog.Int("generation", g.Generation), slog.Any("scope", g.Scope))
}

// The scope kinds a binding has.
const (
	// GitHubScopeRepository is one scale set per selected private repository.
	GitHubScopeRepository = "repository"
	// GitHubScopeOrganization is one scale set per bound organization runner
	// group: a private group, a public group, or both.
	GitHubScopeOrganization = "organization"
)

// The runner group kinds of an organization binding (Bryce, 2026-12-31:
// private repositories get full use, public repositories default-branch code
// only).
const (
	// GitHubGroupPrivate is a selected-visibility group of private
	// repositories that does not allow public repositories. Its jobs run on
	// any event and any branch.
	GitHubGroupPrivate = "private"
	// GitHubGroupPublic is a selected-visibility group of public repositories,
	// restricted to its own repositories' workflow files pinned at each one's
	// default branch. Its jobs run only on default-branch push,
	// workflow_dispatch and schedule (AdmitsEvent).
	GitHubGroupPublic = "public"
)

// GitHubScope is a binding's runner scope as the api checked it against
// GitHub. It is the single typed value the api's in-process callers and the
// coordinator read; Targets turns it into scale sets.
type GitHubScope struct {
	// Kind is GitHubScopeRepository or GitHubScopeOrganization.
	Kind string `json:"kind"`
	// ScaleSetName is the base name of the pool's scale sets, fixed once
	// bound. A public group's set is PublicScaleSetName of it.
	ScaleSetName string        `json:"scaleSetName"`
	Account      GitHubAccount `json:"account"`
	// RunnerGroups are the bound organization groups, at most one of each
	// kind. Repository scope has none.
	RunnerGroups []GitHubRunnerGroup `json:"runnerGroups"`
	// Repositories are the selected repositories (repository scope), or every
	// member of the bound groups (organization scope).
	Repositories []GitHubRepository `json:"repositories"`
}

// GitHubAccount is the account the installation belongs to, as GitHub
// reports it now: the login follows a rename, the ID never changes.
type GitHubAccount struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	// Type is Organization or User.
	Type string `json:"type"`
}

// GitHubRunnerGroup is one bound organization runner group.
type GitHubRunnerGroup struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// Kind is GitHubGroupPrivate or GitHubGroupPublic.
	Kind string `json:"kind"`
	// PublicAllowed is GitHub's allows_public_repositories.
	PublicAllowed bool `json:"publicAllowed"`
	// WorkflowsRestricted and Workflows are GitHub's restricted_to_workflows
	// and selected_workflows, copied as they are.
	WorkflowsRestricted bool     `json:"workflowsRestricted"`
	Workflows           []string `json:"workflows"`
	// RepositoryIDs are the group's members.
	RepositoryIDs []int64 `json:"repositoryIds"`
}

// GitHubRepository is one repository in scope.
type GitHubRepository struct {
	ID       int64  `json:"id"`
	FullName string `json:"fullName"`
	Private  bool   `json:"private"`
}

// LogValue renders the scope with its IDs and counts, and no login or
// repository name.
func (s GitHubScope) LogValue() slog.Value {
	groups := make([]string, 0, len(s.RunnerGroups))
	for _, g := range s.RunnerGroups {
		groups = append(groups, strconv.FormatInt(g.ID, 10)+":"+g.Kind)
	}
	public := 0
	for _, r := range s.Repositories {
		if !r.Private {
			public++
		}
	}
	return slog.GroupValue(slog.String("kind", s.Kind), slog.String("scaleSetName", s.ScaleSetName),
		slog.Int64("accountId", s.Account.ID), slog.String("runnerGroups", strings.Join(groups, ",")),
		slog.Int("repositories", len(s.Repositories)), slog.Int("publicRepositories", public))
}

// scaleSetNameRE is the single home of a scale set name's rule.
var scaleSetNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidScaleSetName reports whether name may name a scale set: 1 to 64
// letters, digits, dots, dashes or underscores.
func ValidScaleSetName(name string) bool { return scaleSetNameRE.MatchString(name) }

// publicSuffix is what PublicScaleSetName appends.
const publicSuffix = "-public"

// PublicScaleSetName is the public group's scale set name for base name
// base. Distinct names make each set's label, and so each runs-on,
// unambiguous. A base name longer than 57 characters gives a name
// ValidScaleSetName refuses.
func PublicScaleSetName(base string) string { return base + publicSuffix }

// ErrScopeInvalid is a scope that breaks the shape a binding's scope must
// have. Every refusal Check and Targets return is a *ScopeInvalidError that
// matches it.
var ErrScopeInvalid = errors.New("proto: the GitHub scope is not valid")

// ScopeInvalidError is one refusal of a scope's shape. Reason is a stable
// word an operator's log can be searched for.
type ScopeInvalidError struct {
	Reason string
}

func (e *ScopeInvalidError) Error() string { return ErrScopeInvalid.Error() + ": " + e.Reason }

// Unwrap lets errors.Is match ErrScopeInvalid.
func (e *ScopeInvalidError) Unwrap() error { return ErrScopeInvalid }

func invalid(reason string) error { return &ScopeInvalidError{Reason: reason} }

// Check refuses a scope whose kind, name or group kinds are not valid: an
// unknown scope kind, a name ValidScaleSetName refuses, a group of an
// unknown kind, or two groups of one kind. Targets checks the rest.
func (s GitHubScope) Check() error {
	if s.Kind != GitHubScopeRepository && s.Kind != GitHubScopeOrganization {
		return invalid("kind_unknown")
	}
	if !ValidScaleSetName(s.ScaleSetName) {
		return invalid("name_invalid")
	}
	seen := map[string]bool{}
	for _, g := range s.RunnerGroups {
		if g.Kind != GitHubGroupPrivate && g.Kind != GitHubGroupPublic {
			return invalid("group_kind_unknown")
		}
		if seen[g.Kind] {
			return invalid("group_kind_repeated")
		}
		seen[g.Kind] = true
	}
	return nil
}

// ScaleSetTarget is one scale set a scope needs.
type ScaleSetTarget struct {
	// Key is group:<id> or repo:<id>, the coordinator's ledger key.
	Key string
	// ConfigURL is the scale set client's configuration URL: base/<login>
	// for an organization (the same for both groups), base/<owner>/<repo>
	// for a repository.
	ConfigURL string
	// RunnerGroupID is the organization group, or 1, a repository's own
	// group at repository level.
	RunnerGroupID   int64
	RunnerGroupName string
	// Name is the scale set's name: the base name, or PublicScaleSetName of
	// it for a public group.
	Name string
	// Kind is GitHubGroupPrivate or GitHubGroupPublic; repository scope is
	// private.
	Kind string
}

// The F-1224-20 boundaries: GitHub's own rules for a login and a repository
// name.
var (
	loginRE    = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}$`)
	repoNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// validFullName is owner/repo with exactly one slash, a valid login and a
// valid repository name that is not "." or "..".
func validFullName(s string) bool {
	owner, repo, ok := strings.Cut(s, "/")
	return ok && loginRE.MatchString(owner) && repoNameRE.MatchString(repo) && repo != "." && repo != ".." &&
		!strings.Contains(repo, "/")
}

// Targets is the single rule that turns a checked scope into the scale sets
// the pool runs (Epic session decision, 2026-12-31: one copy, for the
// coordinator and the api, so neither can drift). An organization scope has
// one target per bound group, keyed group:<id>, all at base/<login>, named
// the base name (private) or its public name (public). A repository scope has
// one target per repository, keyed repo:<id>, at base/<owner>/<repo>, in
// group 1, named the base name. Any refusal is a *ScopeInvalidError.
func (s GitHubScope) Targets(base *url.URL) ([]ScaleSetTarget, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	if base == nil {
		return nil, invalid("base_missing")
	}
	if s.Kind == GitHubScopeRepository {
		return s.repositoryTargets(base)
	}
	if !loginRE.MatchString(s.Account.Login) {
		return nil, invalid("login_invalid")
	}
	if len(s.RunnerGroups) == 0 {
		return nil, invalid("group_missing")
	}
	out := make([]ScaleSetTarget, 0, len(s.RunnerGroups))
	for _, g := range s.RunnerGroups {
		if g.ID <= 0 {
			return nil, invalid("group_id_invalid")
		}
		if g.Name == "" {
			return nil, invalid("group_name_missing")
		}
		name := s.ScaleSetName
		if g.Kind == GitHubGroupPublic {
			name = PublicScaleSetName(name)
		}
		if !ValidScaleSetName(name) {
			return nil, invalid("name_invalid")
		}
		out = append(out, ScaleSetTarget{Key: "group:" + strconv.FormatInt(g.ID, 10), ConfigURL: base.JoinPath(s.Account.Login).String(),
			RunnerGroupID: g.ID, RunnerGroupName: g.Name, Name: name, Kind: g.Kind})
	}
	// Private first, so the order does not depend on the order the api
	// listed the groups in.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind == GitHubGroupPrivate && out[j].Kind != GitHubGroupPrivate })
	return out, nil
}

// repositoryTargets is Targets for repository scope.
func (s GitHubScope) repositoryTargets(base *url.URL) ([]ScaleSetTarget, error) {
	if len(s.RunnerGroups) != 0 {
		return nil, invalid("group_in_repository_scope")
	}
	if len(s.Repositories) == 0 {
		return nil, invalid("repository_missing")
	}
	seen := map[int64]bool{}
	out := make([]ScaleSetTarget, 0, len(s.Repositories))
	for _, r := range s.Repositories {
		if r.ID <= 0 || seen[r.ID] {
			return nil, invalid("repository_id_invalid")
		}
		seen[r.ID] = true
		if !validFullName(r.FullName) {
			return nil, invalid("full_name_invalid")
		}
		owner, repo, _ := strings.Cut(r.FullName, "/")
		out = append(out, ScaleSetTarget{Key: "repo:" + strconv.FormatInt(r.ID, 10), ConfigURL: base.JoinPath(owner, repo).String(),
			RunnerGroupID: 1, Name: s.ScaleSetName, Kind: GitHubGroupPrivate})
	}
	return out, nil
}
