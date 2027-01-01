package ghapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The reasons a scope check refuses (geekdojo/geekdojo-brain#1224). Each is
// a stable word in the log and has one sentence (ScopeError.Sentence).
const (
	ReasonUnverifiable               = "unverifiable"
	ReasonRepositoryPublic           = "repository_public"
	ReasonRepositoryReassigned       = "repository_reassigned"
	ReasonGroupMissing               = "group_missing"
	ReasonGroupDefault               = "group_default"
	ReasonGroupInherited             = "group_inherited"
	ReasonGroupBroad                 = "group_broad"
	ReasonGroupEmpty                 = "group_empty"
	ReasonGroupTooLarge              = "group_too_large"
	ReasonGroupWidened               = "group_widened"
	ReasonGroupSame                  = "group_same"
	ReasonGroupPrivateHasPublic      = "group_private_has_public"
	ReasonGroupPrivateAllowsPublic   = "group_private_allows_public"
	ReasonGroupPublicHasPrivate      = "group_public_has_private"
	ReasonGroupPublicUnrestricted    = "group_public_unrestricted"
	ReasonGroupPublicWorkflowOutside = "group_public_workflow_outside"
	ReasonGroupPublicRefNotDefault   = "group_public_ref_not_default"
)

// ScopeError is a scope GitHub reports that Rasputin's policy refuses. It
// unwraps to ErrScopeRefused. RunnerGroupID and RepositoryID name what
// failed, when there is one.
type ScopeError struct {
	Reason        string
	RunnerGroupID int64
	RepositoryID  int64
	// Entry is the workflow entry the ref and outside reasons name, and
	// DefaultBranch the branch the ref reason wants; both are bounded to
	// plain characters before they are kept.
	Entry         string
	DefaultBranch string
	// tooMany marks an unverifiable listing of more than maxRepositories.
	tooMany bool
}

func (e *ScopeError) Error() string {
	return fmt.Sprintf("ghapp: the runner scope was refused: %s (runner group %d, repository %d)", e.Reason, e.RunnerGroupID, e.RepositoryID)
}

// Unwrap lets errors.Is match ErrScopeRefused.
func (e *ScopeError) Unwrap() error { return ErrScopeRefused }

// LogAttrs are the refusal's fields.
func (e *ScopeError) LogAttrs() []slog.Attr {
	return []slog.Attr{slog.String("scope_reason", e.Reason), slog.Int64("runner_group_id", e.RunnerGroupID),
		slog.Int64("repository_id", e.RepositoryID)}
}

// Sentence is the message the owner reads: what GitHub reports that the
// policy refuses, naming the group or repository, and the remedy.
func (e *ScopeError) Sentence() string {
	g, r := strconv.FormatInt(e.RunnerGroupID, 10), strconv.FormatInt(e.RepositoryID, 10)
	switch e.Reason {
	case ReasonUnverifiable:
		switch {
		case e.tooMany:
			return "The GitHub App's installation reaches more than 500 repositories, more than Rasputin reads. Limit the App to the repositories the pool needs, then try again."
		case e.RunnerGroupID != 0:
			return "Repository " + r + " in runner group " + g + " is not among the repositories the GitHub App's installation can reach, or GitHub gives it no default branch. Give the App access to that repository in its installation settings, then try again."
		}
		return "The repositories the GitHub App's installation reaches are not exactly the selected ones (repository " + r + " differs). Install the App on exactly the selected repositories, or update the binding's repositories, then try again."
	case ReasonRepositoryPublic:
		if e.RunnerGroupID != 0 {
			return "Runner group " + g + " holds public repository " + r + ", and this release of Rasputin does not yet run public repositories. Remove the public group from the binding until a release admits it."
		}
		return "Repository " + r + " is public. Repository scope runs only private repositories, so make it private or remove it from the binding."
	case ReasonRepositoryReassigned:
		return "Repository " + r + " belongs to another account than the bound one. Remove it from the binding or from the runner group."
	case ReasonGroupMissing:
		return "Runner group " + g + " does not exist on GitHub, or the GitHub App cannot read it. Bind an existing runner group of the organization."
	case ReasonGroupDefault:
		return "Runner group " + g + " is the organization's Default group, which every repository can use. Create a separate runner group for the pool and bind it."
	case ReasonGroupInherited:
		return "Runner group " + g + " is inherited from the enterprise. Bind a runner group the organization owns."
	case ReasonGroupBroad:
		return "Runner group " + g + " is open to all repositories. Set its repository access to selected repositories."
	case ReasonGroupEmpty:
		return "Runner group " + g + " holds no repositories. Add the repositories the pool serves to it."
	case ReasonGroupTooLarge:
		return "Runner group " + g + " holds more than 500 repositories, more than Rasputin reads. Split it, or remove repositories from it."
	case ReasonGroupWidened:
		return "Runner group " + g + " now holds repository " + r + ", which the owner has not confirmed. Update the binding to confirm the group's repositories, or remove that repository from the group."
	case ReasonGroupSame:
		return "The private and public runner groups must be different groups."
	case ReasonGroupPrivateHasPublic:
		return "Runner group " + g + " is the private group but holds public repository " + r + ". Move it to the public group, which runs only default-branch code."
	case ReasonGroupPrivateAllowsPublic:
		return "Runner group " + g + " is the private group but allows public repositories. Turn that setting off."
	case ReasonGroupPublicHasPrivate:
		return "Runner group " + g + " is the public group but holds private repository " + r + ". GitHub limits the whole group to the listed default-branch files, so move private repositories to the private group, where they get full use."
	case ReasonGroupPublicUnrestricted:
		return "Runner group " + g + " allows public repositories but is not restricted to a non-empty list of selected workflows. Restore the restriction with its full workflow list; jobs refused while it was on will run once it is lifted, so cancel them first."
	case ReasonGroupPublicWorkflowOutside:
		return "Runner group " + g + " lists " + entryOrUnnamed(e.Entry) + " from a repository outside the group. A public-allowing group may list only its own repositories' workflow files."
	case ReasonGroupPublicRefNotDefault:
		return "Runner group " + g + " lists " + entryOrUnnamed(e.Entry) + ", which is not pinned to refs/heads/" + branchOrUnnamed(e.DefaultBranch) + " of its repository. Public repositories run only default-branch code."
	}
	return "The GitHub runner scope was refused (" + e.Reason + ")."
}

// plainRE bounds what of GitHub's text a sentence may repeat.
var plainRE = regexp.MustCompile(`^[A-Za-z0-9._/@-]{1,300}$`)

func entryOrUnnamed(s string) string {
	if plainRE.MatchString(s) {
		return s
	}
	return "an entry"
}

func branchOrUnnamed(s string) string {
	if plainRE.MatchString(s) {
		return s
	}
	return "<default branch>"
}

func plain(s string) string {
	if plainRE.MatchString(s) {
		return s
	}
	return ""
}

// visibilitySelected is a group open only to selected repositories.
const visibilitySelected = "selected"

// boundGroup is one group of a document to check.
type boundGroup struct {
	id       int64
	kind     string
	recorded []int64
}

// groups are d's bound groups, private first.
func (d document) groups() []boundGroup {
	var out []boundGroup
	if d.PrivateGroupID != 0 {
		out = append(out, boundGroup{d.PrivateGroupID, proto.GitHubGroupPrivate, d.PrivateGroupRepositoryIDs})
	}
	if d.PublicGroupID != 0 {
		out = append(out, boundGroup{d.PublicGroupID, proto.GitHubGroupPublic, d.PublicGroupRepositoryIDs})
	}
	return out
}

// resolveScope is the only home of the scope policy: it reads d's scope
// from GitHub with installation token tok and refuses (*ScopeError) what the
// policy does not allow. inst is GitHub's current answer for the
// installation, so the login follows a renamed organization. confirm is set
// by a Bind, which confirms each group's current members; an Issue compares
// them with the recorded ones and refuses a widened group. It only reads:
// every call is a GET.
//
// Call budget (F-1224-08), within issueBound with the list and the mint:
// organization scope reads each bound group and up to five pages of its
// members, and up to five pages of the installation's repositories when a
// public group is bound, at most 17 calls; repository scope reads up to five
// pages, at most 5. A slow GitHub fails the whole check closed as
// unavailable.
func (s *Service) resolveScope(ctx context.Context, tok secret.Value, inst Installation, d document, confirm bool) (proto.GitHubScope, error) {
	sc := proto.GitHubScope{Kind: string(d.Scope), ScaleSetName: d.ScaleSetName,
		Account:      proto.GitHubAccount{ID: inst.Account.ID, Login: inst.Account.Login, Type: inst.Account.Type},
		RunnerGroups: []proto.GitHubRunnerGroup{}, Repositories: []proto.GitHubRepository{}}
	if d.Scope == ScopeRepository {
		return s.resolveRepositories(ctx, tok, inst, d, sc)
	}
	if d.PrivateGroupID != 0 && d.PrivateGroupID == d.PublicGroupID {
		return proto.GitHubScope{}, &ScopeError{Reason: ReasonGroupSame, RunnerGroupID: d.PublicGroupID}
	}
	var public []Repository
	var publicGroup RunnerGroup
	for _, b := range d.groups() {
		g, members, err := s.resolveGroup(ctx, tok, inst, b, confirm)
		if err != nil {
			return proto.GitHubScope{}, err
		}
		rg := proto.GitHubRunnerGroup{ID: g.ID, Name: g.Name, Kind: b.kind, PublicAllowed: g.AllowsPublicRepositories,
			WorkflowsRestricted: g.RestrictedToWorkflows, Workflows: append([]string{}, g.SelectedWorkflows...), RepositoryIDs: []int64{}}
		for _, m := range members {
			rg.RepositoryIDs = append(rg.RepositoryIDs, m.ID)
			sc.Repositories = append(sc.Repositories, proto.GitHubRepository{ID: m.ID, FullName: m.FullName, Private: m.Private})
		}
		sc.RunnerGroups = append(sc.RunnerGroups, rg)
		if b.kind == proto.GitHubGroupPublic {
			public, publicGroup = members, g
		}
	}
	if d.PublicGroupID != 0 {
		if err := s.checkPins(ctx, tok, publicGroup, public); err != nil {
			return proto.GitHubScope{}, err
		}
		if !s.d.PublicRepositories {
			return proto.GitHubScope{}, &ScopeError{Reason: ReasonRepositoryPublic, RunnerGroupID: publicGroup.ID, RepositoryID: public[0].ID}
		}
	}
	return sc, nil
}

// resolveGroup reads one bound group and its members, and refuses what the
// group's kind does not allow.
func (s *Service) resolveGroup(ctx context.Context, tok secret.Value, inst Installation, b boundGroup, confirm bool) (RunnerGroup, []Repository, error) {
	refuse := func(reason string, repo int64) error {
		return &ScopeError{Reason: reason, RunnerGroupID: b.id, RepositoryID: repo}
	}
	g, err := s.d.GitHub.RunnerGroup(ctx, tok, inst.Account.Login, b.id)
	var ge *GitHubError
	if errors.As(err, &ge) && ge.Status == 404 {
		return RunnerGroup{}, nil, refuse(ReasonGroupMissing, 0)
	}
	if err != nil {
		return RunnerGroup{}, nil, err
	}
	if reason := groupRefusal(g, b.id, b.kind); reason != "" {
		return RunnerGroup{}, nil, refuse(reason, 0)
	}
	list, err := s.d.GitHub.RunnerGroupRepositories(ctx, tok, inst.Account.Login, b.id)
	if err != nil {
		return RunnerGroup{}, nil, err
	}
	switch {
	case list.Total == 0 || len(list.Repositories) == 0:
		return RunnerGroup{}, nil, refuse(ReasonGroupEmpty, 0)
	case list.Total > maxRepositories:
		return RunnerGroup{}, nil, refuse(ReasonGroupTooLarge, 0)
	}
	for _, m := range list.Repositories {
		switch {
		case m.Owner.ID != inst.Account.ID:
			return RunnerGroup{}, nil, refuse(ReasonRepositoryReassigned, m.ID)
		case b.kind == proto.GitHubGroupPrivate && !m.Private:
			return RunnerGroup{}, nil, refuse(ReasonGroupPrivateHasPublic, m.ID)
		case b.kind == proto.GitHubGroupPublic && m.Private:
			return RunnerGroup{}, nil, refuse(ReasonGroupPublicHasPrivate, m.ID)
		case !confirm && !slices.Contains(b.recorded, m.ID):
			return RunnerGroup{}, nil, refuse(ReasonGroupWidened, m.ID)
		}
	}
	return g, list.Repositories, nil
}

// groupRefusal is the reason group g, read for ID id, cannot be bound as a
// group of kind, or "" when its settings allow it. It reads g alone; the
// members are resolveGroup's. Both resolveGroup and discovery call it, so
// the groups discovery offers are exactly the ones a bind accepts.
func groupRefusal(g RunnerGroup, id int64, kind string) string {
	switch {
	case g.ID != id:
		return ReasonGroupMissing
	case g.Default:
		return ReasonGroupDefault
	case g.Inherited:
		return ReasonGroupInherited
	case g.Visibility != visibilitySelected:
		return ReasonGroupBroad
	case kind == proto.GitHubGroupPrivate && g.AllowsPublicRepositories:
		return ReasonGroupPrivateAllowsPublic
	case kind == proto.GitHubGroupPublic && (!g.RestrictedToWorkflows || len(g.SelectedWorkflows) == 0):
		return ReasonGroupPublicUnrestricted
	}
	return ""
}

// checkPins refuses a public group whose list names a file outside its own
// members, or one not pinned at exactly refs/heads/<that member's default
// branch>. Default branches come from the installation listing, since the
// group listing gives none; a member missing from it, or without one, is
// unverifiable.
func (s *Service) checkPins(ctx context.Context, tok secret.Value, g RunnerGroup, members []Repository) error {
	inst, err := s.d.GitHub.InstallationRepositories(ctx, tok)
	if err != nil {
		return err
	}
	if inst.Total > maxRepositories {
		return &ScopeError{Reason: ReasonUnverifiable, RunnerGroupID: g.ID, tooMany: true}
	}
	branch := map[int64]string{}
	for _, r := range inst.Repositories {
		branch[r.ID] = r.DefaultBranch
	}
	byName := map[string]Repository{}
	for _, m := range members {
		if branch[m.ID] == "" {
			return &ScopeError{Reason: ReasonUnverifiable, RunnerGroupID: g.ID, RepositoryID: m.ID}
		}
		byName[strings.ToLower(m.FullName)] = m
	}
	for _, entry := range g.SelectedWorkflows {
		file, ref, hasRef := strings.Cut(entry, "@")
		parts := strings.SplitN(file, "/", 3)
		var m Repository
		var ok bool
		if len(parts) == 3 {
			m, ok = byName[strings.ToLower(parts[0]+"/"+parts[1])]
		}
		if !ok {
			return &ScopeError{Reason: ReasonGroupPublicWorkflowOutside, RunnerGroupID: g.ID, Entry: plain(entry)}
		}
		if !hasRef || ref != "refs/heads/"+branch[m.ID] {
			return &ScopeError{Reason: ReasonGroupPublicRefNotDefault, RunnerGroupID: g.ID, RepositoryID: m.ID,
				Entry: plain(entry), DefaultBranch: plain(branch[m.ID])}
		}
	}
	return nil
}

// resolveRepositories is resolveScope for repository scope: the token,
// narrowed to the selected repositories, must reach exactly them, each
// private and owned by the bound account.
func (s *Service) resolveRepositories(ctx context.Context, tok secret.Value, inst Installation, d document, sc proto.GitHubScope) (proto.GitHubScope, error) {
	list, err := s.d.GitHub.InstallationRepositories(ctx, tok)
	if err != nil {
		return proto.GitHubScope{}, err
	}
	if list.Total > maxRepositories {
		return proto.GitHubScope{}, &ScopeError{Reason: ReasonUnverifiable, tooMany: true}
	}
	listed := map[int64]Repository{}
	for _, r := range list.Repositories {
		if !slices.Contains(d.RepositoryIDs, r.ID) {
			return proto.GitHubScope{}, &ScopeError{Reason: ReasonUnverifiable, RepositoryID: r.ID}
		}
		listed[r.ID] = r
	}
	for _, id := range d.RepositoryIDs {
		r, ok := listed[id]
		switch {
		case !ok:
			return proto.GitHubScope{}, &ScopeError{Reason: ReasonUnverifiable, RepositoryID: id}
		case !r.Private:
			return proto.GitHubScope{}, &ScopeError{Reason: ReasonRepositoryPublic, RepositoryID: id}
		case r.Owner.ID != inst.Account.ID:
			return proto.GitHubScope{}, &ScopeError{Reason: ReasonRepositoryReassigned, RepositoryID: id}
		}
		sc.Repositories = append(sc.Repositories, proto.GitHubRepository{ID: r.ID, FullName: r.FullName, Private: r.Private})
	}
	return sc, nil
}
