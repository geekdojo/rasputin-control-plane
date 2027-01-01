package ghapp

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// orgRig is a rig over an organization installation with the fixture
// groups (installed), the release switch set to public, and the fake
// adjusted by set before anything is bound.
func orgRig(t *testing.T, public bool, set func(f *fakeGitHub)) *rig {
	t.Helper()
	gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeOrganization)
	if set != nil {
		gh.set(set)
	}
	return newRigWith(t, gh, public)
}

// orgReq is an organization import of the private group priv and the public
// group pub (0 for none).
func orgReq(t *testing.T, priv, pub int64) BindRequest {
	r := req(ScopeOrganization, pkcs1(testKey(t, 0)))
	r.PrivateRunnerGroupID, r.PublicRunnerGroupID = priv, pub
	return r
}

// update is a scope update (no key) of orgReq.
func update(t *testing.T, priv, pub int64) BindRequest {
	r := orgReq(t, priv, pub)
	r.PrivateKey = secret.Value{}
	return r
}

// scopeErr is err's *ScopeError, failing the test without one.
func scopeErr(t *testing.T, err error) *ScopeError {
	t.Helper()
	var se *ScopeError
	if !errors.As(err, &se) || !errors.Is(err, ErrScopeRefused) {
		t.Fatalf("err = %v, want a *ScopeError matching ErrScopeRefused", err)
	}
	return se
}

// wantRefused checks err is a ScopeError for reason, group and repository.
func wantRefused(t *testing.T, err error, reason string, group, repo int64) *ScopeError {
	t.Helper()
	se := scopeErr(t, err)
	if se.Reason != reason || se.RunnerGroupID != group || se.RepositoryID != repo {
		t.Errorf("refused %s group %d repository %d, want %s group %d repository %d", se.Reason, se.RunnerGroupID, se.RepositoryID, reason, group, repo)
	}
	return se
}

// wantNothingStored fails if A has an entry.
func (r *rig) wantNothingStored() {
	r.t.Helper()
	if _, ok := r.store.raw(appA); ok {
		r.t.Error("an entry was stored")
	}
}

// groupCalls is the runner-group GETs in calls.
func groupCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.Contains(c, "/runner-groups/") {
			out = append(out, c)
		}
	}
	return out
}

// repos is n repositories of the account from id on, all private or all
// public, each with default branch main.
func repos(id int64, n int, private bool) []Repository {
	out := make([]Repository, n)
	for i := range out {
		x := id + int64(i)
		out[i] = repo(x, "acme/r"+strconv.FormatInt(x, 10), private, "main")
	}
	return out
}

// TC-1224-01: the group IDs are checked before any GitHub call.
func TestBind_GroupIDs_TC1224_01(t *testing.T) {
	for name, b := range map[string]func(r BindRequest) BindRequest{
		"neither":          func(r BindRequest) BindRequest { r.PrivateRunnerGroupID = 0; return r },
		"private negative": func(r BindRequest) BindRequest { r.PrivateRunnerGroupID = -7; return r },
		"public negative":  func(r BindRequest) BindRequest { r.PrivateRunnerGroupID, r.PublicRunnerGroupID = 0, -9; return r },
		"negative and one": func(r BindRequest) BindRequest { r.PublicRunnerGroupID = -9; return r },
		"equal":            func(r BindRequest) BindRequest { r.PublicRunnerGroupID = 7; return r },
		"repository IDs":   func(r BindRequest) BindRequest { r.RepositoryIDs = []int64{11}; return r },
		"repository+priv":  func(r BindRequest) BindRequest { r.Scope, r.RepositoryIDs = ScopeRepository, []int64{11}; return r },
		"repository+public": func(r BindRequest) BindRequest {
			r.Scope, r.RepositoryIDs, r.PrivateRunnerGroupID, r.PublicRunnerGroupID = ScopeRepository, []int64{11}, 0, 9
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, nil)
			_, err := r.bind(b(orgReq(t, 7, 0)))
			if !errors.Is(err, ErrScopeInvalid) {
				t.Errorf("Bind = %v, want ErrScopeInvalid", err)
			}
			if n := len(r.gh.callLog()); n != 0 {
				t.Errorf("%d GitHub requests, want none", n)
			}
			r.wantNothingStored()
		})
	}
	t.Run("personal account", func(t *testing.T) {
		gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountUser, ScopeOrganization)
		r := newRigWith(t, gh, true)
		if _, err := r.bind(orgReq(t, 7, 0)); !errors.Is(err, ErrScopeInvalid) {
			t.Errorf("Bind = %v, want ErrScopeInvalid", err)
		}
		if gh.mints() != 0 {
			t.Error("a token was minted for a personal account's organization scope")
		}
		r.wantNothingStored()
	})
	for name, ids := range map[string][2]int64{"private only": {7, 0}, "public only": {0, 9}, "both": {7, 9}} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, nil)
			if _, err := r.bind(orgReq(t, ids[0], ids[1])); err != nil {
				t.Errorf("Bind = %v, want it bound", err)
			}
		})
	}
}

// TC-1224-02: a group that is missing, or answers as another group, is
// refused naming it, and nothing is stored.
func TestBind_GroupMissing_TC1224_02(t *testing.T) {
	for name, c := range map[string]struct {
		set   func(f *fakeGitHub)
		group int64
	}{
		"private 404":         {func(f *fakeGitHub) { delete(f.groups, 7) }, 7},
		"public different id": {func(f *fakeGitHub) { f.groups[9].ID = 99 }, 9},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, c.set)
			_, err := r.bind(orgReq(t, 7, 9))
			wantRefused(t, err, ReasonGroupMissing, c.group, 0)
			r.wantNothingStored()
		})
	}
}

// TC-1224-03: a Default group is refused, with no fallback to another group,
// including on a Free-plan organization whose only group is Default.
func TestBind_GroupDefault_TC1224_03(t *testing.T) {
	for name, c := range map[string]struct {
		set       func(f *fakeGitHub)
		priv, pub int64
		group     int64
	}{
		"private": {func(f *fakeGitHub) { f.groups[7].Default = true }, 7, 0, 7},
		"public":  {func(f *fakeGitHub) { f.groups[9].Default = true }, 0, 9, 9},
		"free plan": {func(f *fakeGitHub) {
			f.groups = map[int64]*RunnerGroup{1: {ID: 1, Name: "Default", Visibility: "all", Default: true}}
		}, 1, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, c.set)
			_, err := r.bind(orgReq(t, c.priv, c.pub))
			wantRefused(t, err, ReasonGroupDefault, c.group, 0)
			want := []string{"GET /orgs/acme/actions/runner-groups/" + strconv.FormatInt(c.group, 10)}
			if got := groupCalls(r.gh.callLog()); !slices.Equal(got, want) {
				t.Errorf("group requests %v, want %v alone", got, want)
			}
			r.wantNothingStored()
		})
	}
}

// TC-1224-04: an inherited group is refused, either kind.
func TestBind_GroupInherited_TC1224_04(t *testing.T) {
	for _, g := range []int64{7, 9} {
		r := orgRig(t, true, func(f *fakeGitHub) { f.groups[g].Inherited = true })
		_, err := r.bind(orgReq(t, 7, 9))
		wantRefused(t, err, ReasonGroupInherited, g, 0)
		r.wantNothingStored()
	}
}

// TC-1224-05: only selected visibility passes, either kind.
func TestBind_GroupBroad_TC1224_05(t *testing.T) {
	for _, g := range []int64{7, 9} {
		for _, vis := range []string{"all", "private"} {
			r := orgRig(t, true, func(f *fakeGitHub) { f.groups[g].Visibility = vis })
			_, err := r.bind(orgReq(t, 7, 9))
			wantRefused(t, err, ReasonGroupBroad, g, 0)
			r.wantNothingStored()
		}
	}
}

// TC-1224-06: the private group's rules.
func TestBind_PrivateGroup_TC1224_06(t *testing.T) {
	t.Run("valid, switch off", func(t *testing.T) {
		r := orgRig(t, false, nil)
		b, err := r.bind(orgReq(t, 7, 0))
		if err != nil {
			t.Fatal(err)
		}
		g := b.EffectiveScope.RunnerGroups
		if len(g) != 1 || g[0].Kind != proto.GitHubGroupPrivate || g[0].ID != 7 || g[0].PublicAllowed || g[0].WorkflowsRestricted ||
			len(g[0].Workflows) != 0 || !slices.Equal(g[0].RepositoryIDs, []int64{21, 22}) {
			t.Errorf("groups %+v, want the one private group", g)
		}
	})
	t.Run("public member", func(t *testing.T) {
		r := orgRig(t, true, func(f *fakeGitHub) { f.members[7][1].Private = false })
		_, err := r.bind(orgReq(t, 7, 0))
		wantRefused(t, err, ReasonGroupPrivateHasPublic, 7, 22)
	})
	t.Run("allows public", func(t *testing.T) {
		r := orgRig(t, true, func(f *fakeGitHub) { f.groups[7].AllowsPublicRepositories = true })
		_, err := r.bind(orgReq(t, 7, 0))
		wantRefused(t, err, ReasonGroupPrivateAllowsPublic, 7, 0)
	})
	t.Run("restricted, short pins", func(t *testing.T) {
		list := []string{"acme/secret-a/.github/workflows/ci.yml@main", "acme-central/.github/.github/workflows/x.yml"}
		r := orgRig(t, false, func(f *fakeGitHub) {
			f.groups[7].RestrictedToWorkflows, f.groups[7].SelectedWorkflows = true, list
		})
		b, err := r.bind(orgReq(t, 7, 0))
		if err != nil {
			t.Fatal(err)
		}
		g := b.EffectiveScope.RunnerGroups[0]
		if !g.WorkflowsRestricted || !slices.Equal(g.Workflows, list) || g.PublicAllowed {
			t.Errorf("group %+v, want the restriction and its entries copied", g)
		}
	})
}

// publicQ is a public group 9 holding only acme/q (1100), default branch
// develop in the installation listing, listing workflows.
func publicQ(workflows ...string) func(f *fakeGitHub) {
	return func(f *fakeGitHub) {
		f.groups[9].RestrictedToWorkflows, f.groups[9].SelectedWorkflows = true, workflows
		f.members[9] = []Repository{repo(1100, "acme/q", false, "")}
		f.instRepos = []Repository{repo(1100, "acme/q", false, "develop")}
	}
}

// TC-1224-07: a public group's list names only its own members' files, each
// pinned at exactly refs/heads/<default branch>.
func TestBind_PublicPins_TC1224_07(t *testing.T) {
	const good = "acme/q/.github/workflows/ci.yml@refs/heads/develop"
	for name, c := range map[string]struct {
		set    func(f *fakeGitHub)
		reason string
	}{
		"unrestricted":   {func(f *fakeGitHub) { publicQ(good)(f); f.groups[9].RestrictedToWorkflows = false }, ReasonGroupPublicUnrestricted},
		"empty list":     {publicQ(), ReasonGroupPublicUnrestricted},
		"other repo":     {publicQ("acme/other/.github/workflows/ci.yml@refs/heads/develop"), ReasonGroupPublicWorkflowOutside},
		"central":        {publicQ("acme-central/.github/.github/workflows/ci.yml@refs/heads/develop"), ReasonGroupPublicWorkflowOutside},
		"short form":     {publicQ("acme/q/.github/workflows/ci.yml@develop"), ReasonGroupPublicRefNotDefault},
		"other branch":   {publicQ("acme/q/.github/workflows/ci.yml@refs/heads/main"), ReasonGroupPublicRefNotDefault},
		"tag":            {publicQ("acme/q/.github/workflows/ci.yml@refs/tags/develop"), ReasonGroupPublicRefNotDefault},
		"sha":            {publicQ("acme/q/.github/workflows/ci.yml@" + strings.Repeat("a1", 20)), ReasonGroupPublicRefNotDefault},
		"no ref":         {publicQ("acme/q/.github/workflows/ci.yml"), ReasonGroupPublicRefNotDefault},
		"one bad of two": {publicQ(good, "acme/q/.github/workflows/x.yml@develop"), ReasonGroupPublicRefNotDefault},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, c.set)
			_, err := r.bind(orgReq(t, 0, 9))
			se := scopeErr(t, err)
			if se.Reason != c.reason || se.RunnerGroupID != 9 {
				t.Errorf("refused %s group %d, want %s group 9", se.Reason, se.RunnerGroupID, c.reason)
			}
			if c.reason == ReasonGroupPublicRefNotDefault && !strings.Contains(se.Sentence(), "refs/heads/develop") {
				t.Errorf("sentence %q does not name the default branch", se.Sentence())
			}
			r.wantNothingStored()
		})
	}
	r := orgRig(t, true, publicQ(good))
	b, err := r.bind(orgReq(t, 0, 9))
	if err != nil {
		t.Fatal(err)
	}
	if g := b.EffectiveScope.RunnerGroups; len(g) != 1 || !slices.Equal(g[0].Workflows, []string{good}) || g[0].Kind != proto.GitHubGroupPublic {
		t.Errorf("groups %+v, want the public group carrying %s", g, good)
	}
}

// TC-1224-08: each listing pages up to five pages of 100, refusing an empty
// group and one of more than 500.
func TestBind_SizeAndPaging_TC1224_08(t *testing.T) {
	member := func(g int64) string {
		return "/orgs/acme/actions/runner-groups/" + strconv.FormatInt(g, 10) + "/repositories"
	}
	pagesOf := func(f *fakeGitHub, path string) []string {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []string
		for _, p := range f.pages {
			if strings.HasPrefix(p, path+"?") {
				out = append(out, p)
			}
		}
		return out
	}
	public250 := func(f *fakeGitHub) {
		f.members[9] = repos(5000, 250, false)
		f.members[9][0].FullName = "acme/site"
		f.instRepos = repos(5000, 250, false)
		f.instRepos[0].FullName = "acme/site"
	}
	t.Run("250 over three pages", func(t *testing.T) {
		for _, c := range []struct {
			name string
			set  func(f *fakeGitHub)
			path string
		}{
			{"private group", func(f *fakeGitHub) { f.members[7] = repos(1000, 250, true) }, member(7)},
			{"public group", public250, member(9)},
			{"installation", public250, "/installation/repositories"},
		} {
			r := orgRig(t, true, c.set)
			if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			want := []string{c.path + "?page=1", c.path + "?page=2", c.path + "?page=3"}
			if got := pagesOf(r.gh, c.path); !slices.Equal(got, want) {
				t.Errorf("%s: pages %v, want %v", c.name, got, want)
			}
		}
	})
	for _, g := range []int64{7, 9} {
		t.Run("empty "+strconv.FormatInt(g, 10), func(t *testing.T) {
			r := orgRig(t, true, func(f *fakeGitHub) { f.members[g] = nil })
			_, err := r.bind(orgReq(t, 7, 9))
			wantRefused(t, err, ReasonGroupEmpty, g, 0)
		})
		t.Run("501 "+strconv.FormatInt(g, 10), func(t *testing.T) {
			r := orgRig(t, true, func(f *fakeGitHub) { f.memberTotal[g] = 501; f.members[g] = repos(3000, 501, g == 7) })
			_, err := r.bind(orgReq(t, 7, 9))
			wantRefused(t, err, ReasonGroupTooLarge, g, 0)
			if p := pagesOf(r.gh, member(g)); len(p) > 5 {
				t.Errorf("%d pages requested, want at most five", len(p))
			}
		})
	}
	t.Run("installation 501", func(t *testing.T) {
		r := orgRig(t, true, func(f *fakeGitHub) { f.instTotal = 501 })
		_, err := r.bind(orgReq(t, 7, 9))
		se := wantRefused(t, err, ReasonUnverifiable, 9, 0)
		if !strings.Contains(se.Sentence(), "more than 500") {
			t.Errorf("sentence %q", se.Sentence())
		}
		if p := pagesOf(r.gh, "/installation/repositories"); len(p) > 5 {
			t.Errorf("%d pages requested, want at most five", len(p))
		}
	})
}

// TC-1224-09: a public group's members are public, the account's, and
// reachable by the installation with a default branch; the release switch
// refuses a valid one while it is off.
func TestBind_PublicMembership_TC1224_09(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(f *fakeGitHub)
		reason string
	}{
		"private member":    {func(f *fakeGitHub) { f.members[9][0].Private = true }, ReasonGroupPublicHasPrivate},
		"other owner":       {func(f *fakeGitHub) { f.members[9][0].Owner.ID = 1 }, ReasonRepositoryReassigned},
		"not installed":     {func(f *fakeGitHub) { f.instRepos = f.instRepos[:2] }, ReasonUnverifiable},
		"no default branch": {func(f *fakeGitHub) { f.instRepos[2].DefaultBranch = "" }, ReasonUnverifiable},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, c.set)
			_, err := r.bind(orgReq(t, 7, 9))
			se := wantRefused(t, err, c.reason, 9, 31)
			if c.reason == ReasonUnverifiable && !strings.Contains(se.Sentence(), "Give the App access to that repository") {
				t.Errorf("sentence %q does not tell the owner to give the App access", se.Sentence())
			}
			r.wantNothingStored()
		})
	}
	t.Run("switch off", func(t *testing.T) {
		r := orgRig(t, false, nil)
		_, err := r.bind(orgReq(t, 7, 9))
		se := wantRefused(t, err, ReasonRepositoryPublic, 9, 31)
		if !strings.Contains(se.Sentence(), "this release of Rasputin does not yet run public repositories") {
			t.Errorf("sentence %q", se.Sentence())
		}
		r.wantNothingStored()
	})
	t.Run("switch on", func(t *testing.T) {
		r := orgRig(t, true, nil)
		if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
			t.Fatal(err)
		}
		// The group listing answers default_branch null, so a pass shows the
		// branches came from the installation listing.
		if !slices.Contains(r.gh.callLog(), "GET /installation/repositories") {
			t.Error("the installation listing was not read")
		}
	})
}

// TC-1224-10: Issue refuses a group that gained a member since the owner
// confirmed it; a scope update confirms the new members.
func TestIssue_ConfirmedMembership_TC1224_10(t *testing.T) {
	r := orgRig(t, true, nil)
	if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
		t.Fatal(err)
	}
	if d := r.store.doc(t, appA); !slices.Equal(d.PrivateGroupRepositoryIDs, []int64{21, 22}) || !slices.Equal(d.PublicGroupRepositoryIDs, []int64{31}) {
		t.Fatalf("stored members %v %v", d.PrivateGroupRepositoryIDs, d.PublicGroupRepositoryIDs)
	}
	restore := func() {
		r.gh.set(func(f *fakeGitHub) {
			f.members[7] = []Repository{repo(21, "acme/secret-a", true, ""), repo(22, "acme/secret-b", true, "")}
			f.members[9] = []Repository{repo(31, "acme/site", false, "")}
		})
	}
	r.gh.set(func(f *fakeGitHub) { f.members[7] = append(f.members[7], repo(23, "acme/secret-c", true, "")) })
	_, err := r.issued(appA)
	wantRefused(t, err, ReasonGroupWidened, 7, 23)
	restore()
	r.gh.set(func(f *fakeGitHub) {
		f.members[9] = append(f.members[9], repo(32, "acme/docs", false, ""))
		f.instRepos = append(f.instRepos, repo(32, "acme/docs", false, "main"))
	})
	_, err = r.issued(appA)
	wantRefused(t, err, ReasonGroupWidened, 9, 32)
	restore()

	r.gh.set(func(f *fakeGitHub) { f.members[7] = f.members[7][:1] })
	if _, err := r.issued(appA); err != nil {
		t.Errorf("a narrowed group: %v", err)
	}
	restore()

	r.gh.set(func(f *fakeGitHub) { f.members[7] = append(f.members[7], repo(23, "acme/secret-c", true, "")) })
	b, err := r.bind(update(t, 7, 9))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.store.doc(t, appA).PrivateGroupRepositoryIDs; !slices.Equal(got, []int64{21, 22, 23}) {
		t.Errorf("stored private members %v after the update", got)
	}
	j, _ := json.Marshal(b)
	if !strings.Contains(string(j), `"repositoryIds":[21,22,23]`) {
		t.Errorf("effectiveScope does not show the confirmed members: %s", j)
	}
	if _, err := r.issued(appA); err != nil {
		t.Errorf("Issue after the confirming update: %v", err)
	}

	// Changing a group ID is a scope update, and confirms the new group.
	r.gh.set(func(f *fakeGitHub) {
		f.groups[8] = &RunnerGroup{ID: 8, Name: "pool-b", Visibility: "selected"}
		f.members[8] = []Repository{repo(41, "acme/b", true, "")}
	})
	if _, err := r.bind(update(t, 8, 9)); err != nil {
		t.Fatal(err)
	}
	if d := r.store.doc(t, appA); d.PrivateGroupID != 8 || !slices.Equal(d.PrivateGroupRepositoryIDs, []int64{41}) {
		t.Errorf("stored %d %v, want group 8 with its members", d.PrivateGroupID, d.PrivateGroupRepositoryIDs)
	}
	// Removing the public group drops its members.
	if _, err := r.bind(update(t, 8, 0)); err != nil {
		t.Fatal(err)
	}
	if d := r.store.doc(t, appA); d.PublicGroupID != 0 || d.PublicGroupRepositoryIDs != nil {
		t.Errorf("stored public %d %v, want none", d.PublicGroupID, d.PublicGroupRepositoryIDs)
	}
}

// TC-1224-11: repository scope reaches exactly the selected repositories,
// each private and the account's.
func TestRepositoryScope_TC1224_11(t *testing.T) {
	t.Run("listing differs", func(t *testing.T) {
		for name, list := range map[string][]Repository{
			"missing one": {repo(11, "acme/a", true, "main")},
			"an extra":    {repo(11, "acme/a", true, "main"), repo(12, "acme/b", true, "main"), repo(99, "acme/x", true, "main")},
		} {
			r := imported(t)
			r.gh.set(func(f *fakeGitHub) { f.instRepos = list })
			_, err := r.issued(appA)
			if se := scopeErr(t, err); se.Reason != ReasonUnverifiable {
				t.Errorf("%s: %s, want unverifiable", name, se.Reason)
			}
		}
	})
	for _, typ := range []string{accountUser, accountOrganization} {
		t.Run("public at bind "+typ, func(t *testing.T) {
			gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(typ, ScopeRepository)
			gh.set(func(f *fakeGitHub) {
				f.instRepos = []Repository{repo(11, "acme/a", true, "main"), repo(12, "acme/b", false, "main")}
			})
			r := newRigWith(t, gh, true)
			_, err := r.bind(req(ScopeRepository, pkcs1(testKey(t, 0)), 11, 12))
			wantRefused(t, err, ReasonRepositoryPublic, 0, 12)
			r.wantNothingStored()
		})
	}
	t.Run("public at issue", func(t *testing.T) {
		r := imported(t)
		r.gh.set(func(f *fakeGitHub) {
			f.instRepos = []Repository{repo(11, "acme/a", true, "main"), repo(12, "acme/b", false, "main")}
		})
		_, err := r.issued(appA)
		wantRefused(t, err, ReasonRepositoryPublic, 0, 12)
	})
	t.Run("reassigned", func(t *testing.T) {
		r := imported(t)
		b := repo(12, "other/b", true, "main")
		b.Owner.ID = 5
		r.gh.set(func(f *fakeGitHub) { f.instRepos = []Repository{repo(11, "acme/a", true, "main"), b} })
		_, err := r.issued(appA)
		wantRefused(t, err, ReasonRepositoryReassigned, 0, 12)
	})
	t.Run("both private", func(t *testing.T) {
		r := imported(t)
		got, err := r.issued(appA)
		if err != nil {
			t.Fatal(err)
		}
		defer got.Reply.Destroy()
		var tok proto.GitHubToken
		if err := json.Unmarshal(got.Reply.Reveal(), &tok); err != nil {
			t.Fatal(err)
		}
		want := []proto.GitHubRepository{{ID: 11, FullName: "acme/r11", Private: true}, {ID: 12, FullName: "acme/r12", Private: true}}
		if tok.Scope.Kind != proto.GitHubScopeRepository || !reflect.DeepEqual(tok.Scope.Repositories, want) || len(tok.Scope.RunnerGroups) != 0 {
			t.Errorf("scope %+v", tok.Scope)
		}
	})
}

// TC-1224-12: one refusal, or any GitHub failure, refuses the whole token,
// and the token reaches no error or record.
func TestIssue_FailsClosed_TC1224_12(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(f *fakeGitHub)
		want error
	}{
		"public group refused": {func(f *fakeGitHub) { f.groups[9].RestrictedToWorkflows = false }, ErrScopeRefused},
		"5xx":                  {func(f *fakeGitHub) { f.scopeStatus = 502 }, ErrUnavailable},
		"transport":            {func(f *fakeGitHub) { f.scopeDrop = true }, ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, nil)
			if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
				t.Fatal(err)
			}
			before := len(r.rec.Records())
			r.gh.set(c.set)
			got, err := r.issued(appA)
			if !errors.Is(err, c.want) {
				t.Errorf("Issue = %v, want %v", err, c.want)
			}
			if got.Reply.Len() != 0 || !reflect.DeepEqual(got.Scope, proto.GitHubScope{}) {
				t.Errorf("Issue returned %d reply bytes and scope %+v, want an empty Issued", got.Reply.Len(), got.Scope)
			}
			if n := len(r.rec.Records()) - before; n != 0 {
				t.Errorf("ghapp wrote %d records on a refusal, want none (the relay writes the one):\n%s", n, r.rec.Text())
			}
			r.wantNoLeak()
		})
	}
}

// TC-1224-13: a refused scope stores nothing beyond the existing rule.
func TestBind_RefusalStoresNothing_TC1224_13(t *testing.T) {
	broken := func(f *fakeGitHub) { f.groups[9].RestrictedToWorkflows = false }
	t.Run("import", func(t *testing.T) {
		r := orgRig(t, true, broken)
		if _, err := r.bind(orgReq(t, 7, 9)); !errors.Is(err, ErrScopeRefused) {
			t.Fatalf("Bind = %v", err)
		}
		r.wantNothingStored()
	})
	t.Run("update", func(t *testing.T) {
		r := orgRig(t, true, nil)
		if _, err := r.bind(orgReq(t, 7, 0)); err != nil {
			t.Fatal(err)
		}
		before, _ := r.store.raw(appA)
		r.gh.set(broken)
		if _, err := r.bind(update(t, 7, 9)); !errors.Is(err, ErrScopeRefused) {
			t.Fatalf("update = %v", err)
		}
		if after, _ := r.store.raw(appA); string(after) != string(before) {
			t.Error("a refused scope update changed the stored binding")
		}
	})
	t.Run("rotation", func(t *testing.T) {
		r := orgRig(t, true, nil)
		if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
			t.Fatal(err)
		}
		r.gh.set(broken)
		if _, err := r.bind(orgReq(t, 7, 9)); !errors.Is(err, ErrScopeRefused) {
			t.Fatalf("rotation = %v", err)
		}
		if d := r.store.doc(t, appA); !d.Suspended || d.Generation != 1 {
			t.Errorf("stored generation %d suspended %t, want the binding left suspended at 1", d.Generation, d.Suspended)
		}
	})
	t.Run("name", func(t *testing.T) {
		r := orgRig(t, true, nil)
		if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
			t.Fatal(err)
		}
		writes := r.store.writeCount()
		b := orgReq(t, 7, 9)
		b.ScaleSetName = "a b"
		if _, err := r.bind(b); !errors.Is(err, ErrNameInvalid) {
			t.Fatalf("rotation = %v", err)
		}
		if r.store.writeCount() != writes || r.store.doc(t, appA).Suspended {
			t.Error("a name refusal reached the suspend")
		}
	})
}

// TC-1224-14: binding and issuing only read: the request log holds the
// installation list, one mint each, and the scope GETs.
func TestScope_OnlyReads_TC1224_14(t *testing.T) {
	allowed := func(c string) bool {
		switch {
		case c == "GET /app/installations", c == "POST /app/installations/4242/access_tokens", c == "GET /installation/repositories",
			// A bind's public-App check (geekdojo/geekdojo-brain#1233).
			c == "GET /app", c == "GET /apps/"+exampleSlug:
			return true
		}
		for _, g := range []string{"7", "9"} {
			if c == "GET /orgs/acme/actions/runner-groups/"+g || c == "GET /orgs/acme/actions/runner-groups/"+g+"/repositories" {
				return true
			}
		}
		return false
	}
	org := orgRig(t, true, nil)
	if _, err := org.bind(orgReq(t, 7, 9)); err != nil {
		t.Fatal(err)
	}
	if _, err := org.issued(appA); err != nil {
		t.Fatal(err)
	}
	repoRig := imported(t)
	if _, err := repoRig.issued(appA); err != nil {
		t.Fatal(err)
	}
	for _, gh := range []*fakeGitHub{org.gh, repoRig.gh} {
		calls := gh.callLog()
		for _, c := range calls {
			if !allowed(c) || strings.Contains(c, "actions/permissions") {
				t.Errorf("request %q is not a read the scope check makes", c)
			}
		}
		if gh.mints() != 2 {
			t.Errorf("%d mints, want one per bind and one per issue", gh.mints())
		}
	}
}

// TC-1224-15 and TC-1224-41 (renamed): an organization renamed on GitHub is
// read under its new login, and its scope's targets carry it.
func TestIssue_OrganizationRenamed_TC1224_15(t *testing.T) {
	r := orgRig(t, true, func(f *fakeGitHub) { f.installations[0].Account.Login = "old-org" })
	if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
		t.Fatal(err)
	}
	r.gh.set(func(f *fakeGitHub) {
		f.installations[0].Account.Login = "new-org"
		f.groups[9].SelectedWorkflows = []string{"new-org/site/.github/workflows/ci.yml@refs/heads/main"}
		f.members[9][0].FullName = "new-org/site"
		f.instRepos[2].FullName = "new-org/site"
	})
	from := len(r.gh.callLog())
	got, err := r.issued(appA)
	if err != nil {
		t.Fatal(err)
	}
	got.Reply.Destroy()
	for _, c := range groupCalls(r.gh.callLog()[from:]) {
		if !strings.HasPrefix(c, "GET /orgs/new-org/") {
			t.Errorf("request %q is not under the new login", c)
		}
	}
	if got.Scope.Account.Login != "new-org" || got.Scope.Account.ID != acctID {
		t.Errorf("account %+v", got.Scope.Account)
	}
	ts, err := got.Scope.Targets(&url.URL{Scheme: "https", Host: "github.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ts {
		if x.ConfigURL != "https://github.com/new-org" {
			t.Errorf("target %s config URL %s", x.Key, x.ConfigURL)
		}
	}
}

// TC-1224-16: the stored document's group and name fields are strict.
func TestDecodeDocument_Scope_TC1224_16(t *testing.T) {
	org := func(extra string) string {
		return `{"version":1,"clientId":"` + clientID + `","appId":1,"installationId":1,"account":{"id":1,"login":"a","type":"Organization"},` +
			`"scope":"organization","repositoryIds":[],"generation":1,"suspended":false,"privateKey":"c2VudGluZWw="` + extra + `}`
	}
	repoDoc := func(extra string) string {
		return `{"version":1,"clientId":"` + clientID + `","appId":1,"installationId":1,"account":{"id":1,"login":"a","type":"User"},` +
			`"scope":"repository","repositoryIds":[1],"generation":1,"suspended":false,"privateKey":"c2VudGluZWw="` + extra + `}`
	}
	for name, raw := range map[string]string{
		"no name":             repoDoc(``),
		"invalid name":        repoDoc(`,"scaleSetName":"a b"`),
		"long name, public":   org(`,"scaleSetName":"` + strings.Repeat("n", 58) + `","publicGroupId":9,"publicGroupRepositoryIds":[31]`),
		"no group":            org(`,"scaleSetName":"rp"`),
		"equal":               org(`,"scaleSetName":"rp","privateGroupId":7,"publicGroupId":7,"privateGroupRepositoryIds":[1],"publicGroupRepositoryIds":[2]`),
		"no members":          org(`,"scaleSetName":"rp","privateGroupId":7`),
		"members, no group":   org(`,"scaleSetName":"rp","privateGroupId":7,"privateGroupRepositoryIds":[1],"publicGroupRepositoryIds":[2]`),
		"repository + group":  repoDoc(`,"scaleSetName":"rp","privateGroupId":7,"privateGroupRepositoryIds":[1]`),
		"repository + member": repoDoc(`,"scaleSetName":"rp","publicGroupRepositoryIds":[1]`),
	} {
		_, err := decodeDocument(secret.New([]byte(raw)))
		if !errors.Is(err, ErrStoredInvalid) {
			t.Errorf("%s: %v, want ErrStoredInvalid", name, err)
			continue
		}
		if strings.Contains(err.Error(), "c2VudGluZWw") || strings.Contains(err.Error(), "a b") {
			t.Errorf("%s: the error %q carries a value", name, err)
		}
	}
	for name, raw := range map[string]string{
		"private only": org(`,"scaleSetName":"rp","privateGroupId":7,"privateGroupRepositoryIds":[21]`),
		"public only":  org(`,"scaleSetName":"rp","publicGroupId":9,"publicGroupRepositoryIds":[31]`),
		"two groups":   org(`,"scaleSetName":"rp","privateGroupId":7,"publicGroupId":9,"privateGroupRepositoryIds":[21],"publicGroupRepositoryIds":[31]`),
		"repository":   repoDoc(`,"scaleSetName":"rp"`),
	} {
		if _, err := decodeDocument(secret.New([]byte(raw))); err != nil {
			t.Errorf("%s: %v, want it decoded", name, err)
		}
	}
}

// TC-1224-19: Issued.Scope is the reply's scope, typed.
func TestIssue_InProcessScope_TC1224_19(t *testing.T) {
	r := orgRig(t, true, nil)
	if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
		t.Fatal(err)
	}
	got, err := r.issued(appA)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Reply.Destroy()
	var tok proto.GitHubToken
	if err := json.Unmarshal(got.Reply.Reveal(), &tok); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tok.Scope, got.Scope) {
		t.Errorf("Issued.Scope %+v differs from the reply's %+v", got.Scope, tok.Scope)
	}
	want := []proto.GitHubRunnerGroup{
		{ID: 7, Name: "pool-private", Kind: proto.GitHubGroupPrivate, Workflows: []string{}, RepositoryIDs: []int64{21, 22}},
		{ID: 9, Name: "pool-public", Kind: proto.GitHubGroupPublic, PublicAllowed: true, WorkflowsRestricted: true,
			Workflows: []string{"acme/site/.github/workflows/ci.yml@refs/heads/main"}, RepositoryIDs: []int64{31}},
	}
	if !reflect.DeepEqual(got.Scope.RunnerGroups, want) {
		t.Errorf("groups %+v, want %+v", got.Scope.RunnerGroups, want)
	}
	repos := []proto.GitHubRepository{{ID: 21, FullName: "acme/secret-a", Private: true}, {ID: 22, FullName: "acme/secret-b", Private: true},
		{ID: 31, FullName: "acme/site", Private: false}}
	if !reflect.DeepEqual(got.Scope.Repositories, repos) {
		t.Errorf("repositories %+v", got.Scope.Repositories)
	}
}

// TC-1224-37: the name is checked first, stored, and carried to the scope,
// the reply and the record.
func TestBind_NameAtImport_TC1224_37(t *testing.T) {
	for name, c := range map[string]struct {
		name string
		pub  int64
	}{
		"missing":          {"", 0},
		"65":               {strings.Repeat("n", 65), 0},
		"space":            {"r p", 0},
		"slash":            {"r/p", 0},
		"58 with a public": {strings.Repeat("n", 58), 9},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, nil)
			b := orgReq(t, 7, c.pub)
			b.ScaleSetName = c.name
			b.PrivateKey = secret.New([]byte("not a key"))
			if _, err := r.bind(b); !errors.Is(err, ErrNameInvalid) {
				t.Errorf("Bind = %v, want ErrNameInvalid", err)
			}
			if r.store.reads != 0 || len(r.gh.callLog()) != 0 || r.apps.calls != 0 {
				t.Errorf("%d reads, %d requests, %d app lookups before the refusal", r.store.reads, len(r.gh.callLog()), r.apps.calls)
			}
		})
	}
	r := orgRig(t, true, nil)
	b := orgReq(t, 7, 0)
	b.ScaleSetName = strings.Repeat("n", 58)
	if _, err := r.bind(b); err != nil {
		t.Errorf("a 58-character name with a private group alone: %v", err)
	}

	r = orgRig(t, true, nil)
	b = orgReq(t, 7, 9)
	b.ScaleSetName = "pool.a_1-x"
	bound, err := r.bind(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.issued(appA)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Reply.Destroy()
	var tok proto.GitHubToken
	_ = json.Unmarshal(got.Reply.Reveal(), &tok)
	if r.store.doc(t, appA).ScaleSetName != b.ScaleSetName || bound.ScaleSetName != b.ScaleSetName || got.Scope.ScaleSetName != b.ScaleSetName ||
		tok.Scope.ScaleSetName != b.ScaleSetName {
		t.Errorf("the name did not reach the store, Binding, scope and reply")
	}
	recs := r.rec.Matching(slog.LevelInfo, "GitHub App credential imported")
	if len(recs) != 1 {
		t.Fatal("no ghapp.imported record")
	}
	for k, want := range map[string]string{"scale_set_name": b.ScaleSetName, "private_group_id": "7", "public_group_id": "9",
		"repositories": "3", "public_repositories": "1", "workflows_restricted": "true"} {
		if v, _ := logkittest.Attr(recs[0], k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
}

// TC-1224-38: a bound name never changes, and a name refusal comes before
// any write or GitHub call.
func TestBind_NameFixed_TC1224_38(t *testing.T) {
	long := strings.Repeat("n", 60)
	for name, c := range map[string]struct {
		bound   string
		next    string
		pub     int64
		key     bool
		wantErr error
	}{
		"rotation renames": {"rp", "rp-other", 0, true, ErrNameChanged},
		"update renames":   {"rp", "rp-other", 0, false, ErrNameChanged},
		"missing":          {"rp", "", 0, true, ErrNameInvalid},
		"malformed":        {"rp", "r p", 0, false, ErrNameInvalid},
		"public, too long": {long, long, 9, false, ErrNameInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, true, nil)
			b := orgReq(t, 7, 0)
			b.ScaleSetName = c.bound
			if _, err := r.bind(b); err != nil {
				t.Fatal(err)
			}
			before, _ := r.store.raw(appA)
			calls, writes := len(r.gh.callLog()), r.store.writeCount()
			n := orgReq(t, 7, c.pub)
			if !c.key {
				n = update(t, 7, c.pub)
			}
			n.ScaleSetName = c.next
			_, err := r.bind(n)
			if !errors.Is(err, c.wantErr) || errors.Is(err, ErrBindingMismatch) {
				t.Errorf("Bind = %v, want %v", err, c.wantErr)
			}
			if after, _ := r.store.raw(appA); string(after) != string(before) || r.store.writeCount() != writes {
				t.Error("the refusal changed the stored binding")
			}
			if len(r.gh.callLog()) != calls {
				t.Error("GitHub was called before the refusal")
			}
		})
	}
	r := orgRig(t, true, nil)
	if _, err := r.bind(orgReq(t, 7, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.bind(orgReq(t, 7, 0)); err != nil {
		t.Errorf("a rotation keeping rp: %v", err)
	}
	if _, err := r.bind(update(t, 7, 9)); err != nil {
		t.Errorf("an update keeping rp: %v", err)
	}
}

// TC-1224-39: one Issue's requests stay within the budget, and a GitHub
// slower than issueBound fails closed without latching.
func TestIssue_CallBudget_TC1224_39(t *testing.T) {
	count := func(t *testing.T, r *rig) int {
		t.Helper()
		from := len(r.gh.callLog())
		got, err := r.issued(appA)
		if err != nil {
			t.Fatal(err)
		}
		got.Reply.Destroy()
		return len(r.gh.callLog()) - from
	}
	t.Run("two groups of 500", func(t *testing.T) {
		r := orgRig(t, true, func(f *fakeGitHub) {
			f.members[7] = repos(1000, 500, true)
			f.members[9] = repos(5000, 500, false)
			f.instRepos = repos(5000, 500, false)
			f.groups[9].SelectedWorkflows = []string{"acme/r5000/.github/workflows/ci.yml@refs/heads/main"}
		})
		if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
			t.Fatal(err)
		}
		if n := count(t, r); n != 19 {
			t.Errorf("%d requests, want 19", n)
		}
	})
	t.Run("two groups of 100", func(t *testing.T) {
		r := orgRig(t, true, func(f *fakeGitHub) { f.members[7] = repos(1000, 100, true) })
		if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
			t.Fatal(err)
		}
		if n := count(t, r); n != 7 {
			t.Errorf("%d requests, want 7", n)
		}
	})
	t.Run("private alone", func(t *testing.T) {
		r := orgRig(t, false, func(f *fakeGitHub) { f.members[7] = repos(1000, 100, true) })
		if _, err := r.bind(orgReq(t, 7, 0)); err != nil {
			t.Fatal(err)
		}
		from := len(r.gh.callLog())
		if n := count(t, r); n != 4 {
			t.Errorf("%d requests, want 4", n)
		}
		if slices.Contains(r.gh.callLog()[from:], "GET /installation/repositories") {
			t.Error("a private group alone read the installation listing")
		}
	})
	t.Run("repository scope of 500", func(t *testing.T) {
		gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeRepository)
		r := newRig(t, gh)
		ids := make([]int64, 500)
		for i := range ids {
			ids[i] = int64(100 + i)
		}
		if _, err := r.bind(req(ScopeRepository, pkcs1(testKey(t, 0)), ids...)); err != nil {
			t.Fatal(err)
		}
		if n := count(t, r); n != 7 {
			t.Errorf("%d requests, want 7", n)
		}
	})
	t.Run("stall", func(t *testing.T) {
		if testing.Short() {
			t.Skip("waits for issueBound")
		}
		t.Parallel()
		r := orgRig(t, true, nil)
		if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
			t.Fatal(err)
		}
		r.gh.set(func(f *fakeGitHub) { f.scopeDelay = issueBound + 5*time.Second })
		start := time.Now()
		got, err := r.issued(appA)
		if !errors.Is(err, ErrUnavailable) || got.Reply.Len() != 0 {
			t.Errorf("Issue = %v with %d bytes, want unavailable and no token", err, got.Reply.Len())
		}
		if el := time.Since(start); el > issueBound+2*time.Second {
			t.Errorf("Issue took %s", el)
		}
		r.gh.set(func(f *fakeGitHub) { f.scopeDelay = 0 })
		if got, err := r.issued(appA); err != nil {
			t.Errorf("the next Issue on a responsive GitHub: %v", err)
		} else {
			got.Reply.Destroy()
		}
	})
}

// TC-1224-41: every scope Issue answers passes proto's Targets, with the
// keys and names TC-1224-22 fixes.
func TestIssue_ScopePassesTargets_TC1224_41(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "github.com"}
	for name, c := range map[string]struct {
		r     func(t *testing.T) *rig
		keys  []string
		names []string
	}{
		"private only": {func(t *testing.T) *rig { return boundOrg(t, 7, 0) }, []string{"group:7"}, []string{"rp"}},
		"public only":  {func(t *testing.T) *rig { return boundOrg(t, 0, 9) }, []string{"group:9"}, []string{"rp-public"}},
		"both":         {func(t *testing.T) *rig { return boundOrg(t, 7, 9) }, []string{"group:7", "group:9"}, []string{"rp", "rp-public"}},
		"repository":   {imported, []string{"repo:11", "repo:12"}, []string{"rp", "rp"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := c.r(t)
			got, err := r.issued(appA)
			if err != nil {
				t.Fatal(err)
			}
			got.Reply.Destroy()
			ts, err := got.Scope.Targets(base)
			if err != nil {
				t.Fatalf("Targets = %v", err)
			}
			var keys, names []string
			for _, x := range ts {
				keys, names = append(keys, x.Key), append(names, x.Name)
			}
			if !slices.Equal(keys, c.keys) || !slices.Equal(names, c.names) {
				t.Errorf("targets %v %v, want %v %v", keys, names, c.keys, c.names)
			}
		})
	}
}

// boundOrg is an orgRig with the switch on and A bound to priv and pub.
func boundOrg(t *testing.T, priv, pub int64) *rig {
	t.Helper()
	r := orgRig(t, true, nil)
	if _, err := r.bind(orgReq(t, priv, pub)); err != nil {
		t.Fatal(err)
	}
	return r
}

// TC-1224-55: each new reason's sentence, exactly, and the two unverifiable
// sentences differ.
func TestScopeError_Sentences_TC1224_55(t *testing.T) {
	for _, c := range []struct {
		e    ScopeError
		want string
	}{
		{ScopeError{Reason: ReasonGroupPublicHasPrivate, RunnerGroupID: 9, RepositoryID: 22},
			"Runner group 9 is the public group but holds private repository 22. GitHub limits the whole group to the listed default-branch files, so move private repositories to the private group, where they get full use."},
		{ScopeError{Reason: ReasonGroupPrivateHasPublic, RunnerGroupID: 7, RepositoryID: 31},
			"Runner group 7 is the private group but holds public repository 31. Move it to the public group, which runs only default-branch code."},
		{ScopeError{Reason: ReasonGroupPrivateAllowsPublic, RunnerGroupID: 7},
			"Runner group 7 is the private group but allows public repositories. Turn that setting off."},
		{ScopeError{Reason: ReasonGroupSame, RunnerGroupID: 7},
			"The private and public runner groups must be different groups."},
		{ScopeError{Reason: ReasonGroupPublicUnrestricted, RunnerGroupID: 9},
			"Runner group 9 allows public repositories but is not restricted to a non-empty list of selected workflows. Restore the restriction with its full workflow list; jobs refused while it was on will run once it is lifted, so cancel them first."},
		{ScopeError{Reason: ReasonGroupPublicWorkflowOutside, RunnerGroupID: 9, Entry: "acme/other/.github/workflows/ci.yml@refs/heads/main"},
			"Runner group 9 lists acme/other/.github/workflows/ci.yml@refs/heads/main from a repository outside the group. A public-allowing group may list only its own repositories' workflow files."},
		{ScopeError{Reason: ReasonGroupPublicRefNotDefault, RunnerGroupID: 9, Entry: "acme/q/.github/workflows/ci.yml@develop", DefaultBranch: "develop"},
			"Runner group 9 lists acme/q/.github/workflows/ci.yml@develop, which is not pinned to refs/heads/develop of its repository. Public repositories run only default-branch code."},
		{ScopeError{Reason: ReasonUnverifiable, RunnerGroupID: 9, RepositoryID: 31},
			"Repository 31 in runner group 9 is not among the repositories the GitHub App's installation can reach, or GitHub gives it no default branch. Give the App access to that repository in its installation settings, then try again."},
	} {
		got := c.e.Sentence()
		if got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.e.Reason, got, c.want)
		}
		if !sentence(got) {
			t.Errorf("%s: %q is not a capitalised sentence ending with a full stop", c.e.Reason, got)
		}
	}
	org := (&ScopeError{Reason: ReasonUnverifiable, RunnerGroupID: 9, RepositoryID: 31}).Sentence()
	repoScope := (&ScopeError{Reason: ReasonUnverifiable, RepositoryID: 31}).Sentence()
	if org == repoScope {
		t.Error("the organization and repository unverifiable sentences are the same")
	}
	// An entry that is not plain text is never repeated.
	odd := (&ScopeError{Reason: ReasonGroupPublicRefNotDefault, RunnerGroupID: 9, Entry: "x y\n<b>", DefaultBranch: "a b"}).Sentence()
	if strings.Contains(odd, "<b>") || strings.Contains(odd, "a b") {
		t.Errorf("sentence %q repeats unbounded text", odd)
	}
}
