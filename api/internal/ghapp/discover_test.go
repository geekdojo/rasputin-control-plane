package ghapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The ghapp half of geekdojo/geekdojo-brain#1233: the public-App check,
// discovery and its preview, the runner group listing and Status.

// mintSpy is the rig's GitHub with every minted token kept, so a test can
// see each was destroyed.
type mintSpy struct {
	GitHubAPI
	mu     sync.Mutex
	minted []secret.Value
}

func (m *mintSpy) CreateToken(ctx context.Context, jwt secret.Value, id int64, body MintBody) (Minted, error) {
	out, err := m.GitHubAPI.CreateToken(ctx, jwt, id, body)
	m.mu.Lock()
	m.minted = append(m.minted, out.Token)
	m.mu.Unlock()
	return out, err
}

// live is the number of minted tokens not yet destroyed.
func (m *mintSpy) live() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, v := range m.minted {
		if v.Len() != 0 {
			n++
		}
	}
	return n
}

// spied is r with its service's GitHub wrapped in a mintSpy.
func spied(t *testing.T, r *rig, public bool) *mintSpy {
	t.Helper()
	spy := &mintSpy{GitHubAPI: r.gh.client(t)}
	svc, err := NewService(Deps{Secrets: r.store, Apps: r.apps, Grants: r.grants, GitHub: spy, Now: func() time.Time { return r.now },
		Log: r.svc.d.Log, PublicRepositories: public})
	if err != nil {
		t.Fatal(err)
	}
	r.svc = svc
	return spy
}

// discReq is a discovery of the rig's App with key (nil for none).
func discReq(key []byte) DiscoverRequest {
	d := DiscoverRequest{ClientID: clientID, InstallationID: instID}
	if key != nil {
		d.PrivateKey = secret.New(key)
	}
	return d
}

func (r *rig) discover(d DiscoverRequest) (Discovery, error) {
	got, err := r.svc.Discover(context.Background(), "alice", appA, d)
	return got, r.keep(err)
}

// key0 is the PEM of the fake's registered key.
func key0(t *testing.T) []byte { return pkcs1(testKey(t, 0)) }

// TC-1233-01: GET /app, then an anonymous GET /apps/{slug}: 200 is public,
// 404 private, and every other answer fails closed as get_app_public; a bad
// or missing slug is never sent; no anonymous request carries Authorization.
func TestGitHub_App_TC1233_01(t *testing.T) {
	k := testKey(t, 0)
	jwt, err := sign(clientID, k, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		set        func(f *fakeGitHub)
		public     bool
		ok         bool
		wantAnonym bool
	}{
		"200":          {set: func(f *fakeGitHub) { f.public = true }, public: true, ok: true, wantAnonym: true},
		"404 captured": {set: func(*fakeGitHub) {}, ok: true, wantAnonym: true},
		"403":          {set: func(f *fakeGitHub) { f.anonStatus = 403 }, wantAnonym: true},
		"500":          {set: func(f *fakeGitHub) { f.anonStatus = 500 }, wantAnonym: true},
		"dropped":      {set: func(f *fakeGitHub) { f.anonDrop = true }, wantAnonym: true},
		"no slug":      {set: func(f *fakeGitHub) { f.appBody = `{"id":1,"name":"Octocat App"}` }},
		"bad slug":     {set: func(f *fakeGitHub) { f.appBody = `{"id":1,"slug":"../installations"}` }},
	} {
		t.Run(name, func(t *testing.T) {
			gh := newFakeGitHub(t, &k.PublicKey)
			gh.set(c.set)
			a, err := gh.client(t).App(context.Background(), jwt)
			anon := slices.ContainsFunc(gh.callLog(), func(s string) bool { return strings.HasPrefix(s, "GET /apps/") })
			if anon != c.wantAnonym {
				t.Errorf("anonymous request made: %v, want %v (%v)", anon, c.wantAnonym, gh.callLog())
			}
			for _, h := range gh.anonAuth {
				if h != "" {
					t.Error("an anonymous request carried Authorization")
				}
			}
			if c.ok {
				if err != nil || a.Public != c.public || a.Slug != exampleSlug || a.Name != "Octocat App" {
					t.Errorf("App = %+v, %v; want public=%v", a, err, c.public)
				}
				return
			}
			var ge *GitHubError
			if !errors.Is(err, ErrUnavailable) || !errors.As(err, &ge) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
			if c.wantAnonym && ge.Op != "get_app_public" {
				t.Errorf("op %q, want get_app_public", ge.Op)
			}
		})
	}
}

// publicRig is a repository-scope rig whose App GitHub answers as public.
func publicRig(t *testing.T) *rig {
	gh := newFakeGitHub(t, &testKey(t, 0).PublicKey, &testKey(t, 1).PublicKey).installed(accountOrganization, ScopeRepository)
	return newRig(t, gh)
}

// TC-1233-02: an import of a public App is refused before any write or mint.
func TestBind_PublicAppImport_TC1233_02(t *testing.T) {
	r := publicRig(t)
	r.gh.set(func(f *fakeGitHub) { f.public = true })
	_, err := r.bind(req(ScopeRepository, key0(t), 11, 12))
	var pe *AppPublicError
	if !errors.Is(err, ErrAppPublic) || !errors.As(err, &pe) {
		t.Fatalf("err = %v, want *AppPublicError", err)
	}
	if r.store.writeCount() != 0 || r.gh.mints() != 0 {
		t.Errorf("%d writes, %d mints after a public App", r.store.writeCount(), r.gh.mints())
	}
}

// TC-1233-03: a rotation whose App became public stays suspended with the
// old key and generation.
func TestBind_PublicAppRotation_TC1233_03(t *testing.T) {
	r := publicRig(t)
	if _, err := r.bind(req(ScopeRepository, key0(t), 11, 12)); err != nil {
		t.Fatal(err)
	}
	r.gh.set(func(f *fakeGitHub) { f.public = true })
	if _, err := r.bind(req(ScopeRepository, pkcs1(testKey(t, 1)), 11, 12)); !errors.Is(err, ErrAppPublic) {
		t.Fatalf("err = %v, want ErrAppPublic", err)
	}
	d := r.store.doc(t, appA)
	if !d.Suspended || !bytes.Equal(d.PrivateKey, key0(t)) || d.Generation != 1 {
		t.Errorf("stored suspended=%v old key=%v generation=%d", d.Suspended, bytes.Equal(d.PrivateKey, key0(t)), d.Generation)
	}
}

// TC-1233-04: a scope update whose App became public keeps the stored
// document byte for byte.
func TestBind_PublicAppScopeUpdate_TC1233_04(t *testing.T) {
	r := publicRig(t)
	if _, err := r.bind(req(ScopeRepository, key0(t), 11, 12)); err != nil {
		t.Fatal(err)
	}
	before, _ := r.store.raw(appA)
	r.gh.set(func(f *fakeGitHub) { f.public = true })
	if _, err := r.bind(req(ScopeRepository, nil, 11)); !errors.Is(err, ErrAppPublic) {
		t.Fatalf("err = %v, want ErrAppPublic", err)
	}
	if after, _ := r.store.raw(appA); !bytes.Equal(before, after) {
		t.Error("the stored document changed")
	}
}

// noAppCalls fails when calls holds GET /app or an anonymous lookup.
func noAppCalls(t *testing.T, calls []string, who string) {
	t.Helper()
	for _, c := range calls {
		if c == "GET /app" || strings.HasPrefix(c, "GET /apps/") {
			t.Errorf("%s made %s", who, c)
		}
	}
}

// TC-1233-05: Issue makes no App or anonymous call.
func TestIssue_NoAppCalls_TC1233_05(t *testing.T) {
	r := imported(t)
	from := len(r.gh.callLog())
	v, err := r.issue(appA)
	if err != nil {
		t.Fatal(err)
	}
	v.Destroy()
	noAppCalls(t, r.gh.callLog()[from:], "Issue")
}

// TC-1233-06 and TC-1233-07: the scope comes from the granted permissions,
// and Found says what kind of owner it is, never a plan name. FoundSentence
// is the api's sentence for each code, pinned word for word, the Default-only
// one with its remedy, so an agent gets the next step the console shows
// (F-1233-23, ARCH-PARITY).
func TestDiscover_ScopeAndFound_TC1233_06_07(t *testing.T) {
	org, repo := perms(ScopeOrganization), perms(ScopeRepository)
	withContents := maps.Clone(org)
	withContents["contents"] = "read"
	noMetadata := maps.Clone(repo)
	delete(noMetadata, "metadata")
	for name, c := range map[string]struct {
		typ        string
		granted    map[string]string
		onlyDef    bool
		scope      Scope
		found      string
		sentence   string
		permsAgain Scope
		err        error
	}{
		"(a) organization set": {typ: accountOrganization, granted: org, scope: ScopeOrganization, found: FoundOrganizationWithRunnerGroups,
			sentence: "An organization with runner groups: the pool runs for the repositories in the group you choose."},
		"(b) repository set": {typ: accountOrganization, granted: repo, scope: ScopeRepository, found: FoundOrganizationRepositoryScope,
			sentence: "An organization App granted repository permissions: the pool runs for the repositories you choose."},
		"(c) organization + contents":  {typ: accountOrganization, granted: withContents, permsAgain: ScopeOrganization},
		"(d) repository, no metadata":  {typ: accountOrganization, granted: noMetadata, permsAgain: ScopeRepository},
		"(e) organization set, a User": {typ: accountUser, granted: org, err: ErrScopeInvalid},
		"personal account": {typ: accountUser, granted: repo, scope: ScopeRepository, found: FoundPersonalAccount,
			sentence: "A personal account: the pool runs in repository scope, for the repositories you choose."},
		"Default group only": {typ: accountOrganization, granted: org, onlyDef: true, scope: ScopeOrganization, found: FoundOrganizationWithoutRunnerGroups,
			sentence: "An organization with only its Default runner group. Create a runner group on GitHub that selects its repositories, then discover again."},
	} {
		t.Run(name, func(t *testing.T) {
			gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(c.typ, ScopeOrganization)
			gh.set(func(f *fakeGitHub) {
				f.installations[0].Permissions = c.granted
				if c.onlyDef {
					f.groups = map[int64]*RunnerGroup{1: {ID: 1, Name: "Default", Visibility: "all", Default: true}}
				}
			})
			r := newRig(t, gh)
			d, err := r.discover(discReq(key0(t)))
			switch {
			case c.err != nil:
				if !errors.Is(err, c.err) {
					t.Errorf("err = %v, want %v", err, c.err)
				}
			case c.permsAgain != "":
				var pe *PermissionsError
				if !errors.As(err, &pe) || !maps.Equal(pe.Required, perms(c.permsAgain)) || pe.Sentence() == "" {
					t.Errorf("err = %v, want a *PermissionsError against %s", err, c.permsAgain)
				}
			default:
				if err != nil || d.Scope != c.scope || d.Found != c.found {
					t.Errorf("scope %q found %q, %v; want %q %q", d.Scope, d.Found, err, c.scope, c.found)
				}
				if d.FoundSentence != c.sentence {
					t.Errorf("FoundSentence = %q, want %q", d.FoundSentence, c.sentence)
				}
				if strings.Contains(strings.ToLower(d.Found), "free") || strings.Contains(strings.ToLower(d.Found), "team") {
					t.Errorf("Found names a plan: %q", d.Found)
				}
			}
		})
	}
}

// TC-1233-08: one table of groups, built from GitHub's runner-groups-org
// example and extended to every refusal: each group's fit reason is exactly
// what resolveGroup refuses the same group with.
func TestDiscover_GroupFits_TC1233_08(t *testing.T) {
	sel := func(id int64, mod func(g *RunnerGroup)) *RunnerGroup {
		g := &RunnerGroup{ID: id, Name: "g", Visibility: "selected", SelectedWorkflows: []string{}}
		mod(g)
		return g
	}
	pinned := []string{"acme/site/.github/workflows/ci.yml@refs/heads/main"}
	groups := map[int64]*RunnerGroup{
		1: sel(1, func(g *RunnerGroup) { g.Default, g.Visibility, g.Name = true, "all", "Default" }),
		2: sel(2, func(g *RunnerGroup) { g.Inherited = true }),
		3: sel(3, func(g *RunnerGroup) { g.Visibility = "private" }),
		4: sel(4, func(g *RunnerGroup) { g.AllowsPublicRepositories = true }),
		5: sel(5, func(g *RunnerGroup) { g.AllowsPublicRepositories, g.RestrictedToWorkflows = true, true }),
		6: sel(6, func(g *RunnerGroup) {
			g.AllowsPublicRepositories, g.RestrictedToWorkflows, g.SelectedWorkflows = true, true, pinned
		}),
		7:  sel(7, func(*RunnerGroup) {}),
		60: sel(61, func(*RunnerGroup) {}), // answers another ID than asked
	}
	r := orgRig(t, true, func(f *fakeGitHub) {
		f.groups = groups
		for id := range groups {
			f.members[id] = []Repository{repo(21, "acme/secret-a", true, "")}
		}
	})
	d, err := r.discover(discReq(key0(t)))
	if err != nil {
		t.Fatal(err)
	}
	inst := Installation{ID: instID, AppID: ghAppID, Account: Account{ID: acctID, Login: "acme", Type: accountOrganization}}
	tok := secret.New([]byte(tokenNeedle))
	for id, g := range groups {
		for _, kind := range []string{proto.GitHubGroupPrivate, proto.GitHubGroupPublic} {
			_, _, rerr := r.svc.resolveGroup(context.Background(), tok, inst, boundGroup{id: id, kind: kind, recorded: []int64{21}}, true)
			want := ""
			var se *ScopeError
			if errors.As(rerr, &se) && se.RepositoryID == 0 {
				want = se.Sentence()
			}
			if got := groupRefusal(*g, id, kind); (got == "") != (want == "") || (got != "" && (&ScopeError{Reason: got, RunnerGroupID: id}).Sentence() != want) {
				t.Errorf("group %d %s: groupRefusal %q, resolveGroup %q", id, kind, got, want)
			}
			if id == 60 {
				continue // a listing carries each group under its own ID
			}
			var c GroupCandidate
			for _, x := range d.RunnerGroups {
				if x.ID == id {
					c = x
				}
			}
			fit := c.PrivateFit
			if kind == proto.GitHubGroupPublic {
				fit = c.PublicFit
			}
			if fit != want {
				t.Errorf("group %d %s fit %q, want resolveGroup's %q", id, kind, fit, want)
			}
		}
	}
	// A group that fits one kind shows a reason for the other only.
	for _, x := range d.RunnerGroups {
		if x.ID == 6 && (x.PrivateFit == "" || x.PublicFit != "") {
			t.Errorf("group 6: private %q public %q", x.PrivateFit, x.PublicFit)
		}
		if x.ID == 7 && (x.PrivateFit != "" || x.PublicFit == "") {
			t.Errorf("group 7: private %q public %q", x.PrivateFit, x.PublicFit)
		}
	}
}

// TC-1233-09: in repository scope a public repository is a candidate with
// its exclusion, and a private one has none.
func TestDiscover_RepositoryCandidates_TC1233_09(t *testing.T) {
	gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeRepository)
	gh.set(func(f *fakeGitHub) {
		f.instRepos = []Repository{repo(11, "acme/private", true, "main"), repo(12, "acme/public", false, "main")}
	})
	r := newRig(t, gh)
	d, err := r.discover(discReq(key0(t)))
	if err != nil {
		t.Fatal(err)
	}
	want := []RepositoryCandidate{{ID: 11, FullName: "acme/private", Private: true},
		{ID: 12, FullName: "acme/public", Excluded: "public repositories run only in organization scope, through a public group"}}
	if !slices.Equal(d.Repositories, want) {
		t.Errorf("candidates %+v", d.Repositories)
	}
}

// TC-1233-10: where the key comes from, and incomplete credentials.
func TestDiscover_KeySource_TC1233_10(t *testing.T) {
	t.Run("(a) no key, no binding", func(t *testing.T) {
		r := imported(t)
		r.store.mu.Lock()
		delete(r.store.entries, "apps/"+appA+"/_github-app")
		r.store.mu.Unlock()
		from := len(r.gh.callLog())
		if _, err := r.discover(discReq(nil)); !errors.Is(err, ErrKeyInvalid) {
			t.Errorf("err = %v", err)
		}
		if len(r.gh.callLog()) != from {
			t.Error("a GitHub call before the refusal")
		}
	})
	t.Run("(b) no key, the same binding", func(t *testing.T) {
		r := imported(t)
		from := len(r.gh.jwts)
		if _, err := r.discover(discReq(nil)); err != nil {
			t.Fatal(err)
		}
		if r.gh.usedKey != 0 || len(r.gh.jwts) == from {
			t.Errorf("the JWT did not verify under the stored key (used %d)", r.gh.usedKey)
		}
	})
	t.Run("(c) no key, another client", func(t *testing.T) {
		r := imported(t)
		d := discReq(nil)
		d.ClientID = "Iv23liOTHERCLIENT"
		if _, err := r.discover(d); !errors.Is(err, ErrBindingMismatch) {
			t.Errorf("err = %v", err)
		}
	})
	for name, mod := range map[string]func(d *DiscoverRequest){
		"(d) empty client ID": func(d *DiscoverRequest) { d.ClientID = "" },
		// 0 is no installation ID since A2 (TC-1233-52); a negative one is
		// still malformed.
		"(d) negative installation": func(d *DiscoverRequest) { d.InstallationID = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeRepository))
			d := discReq(key0(t))
			mod(&d)
			if _, err := r.discover(d); !errors.Is(err, ErrRequestInvalid) {
				t.Errorf("err = %v", err)
			}
			if len(r.gh.callLog()) != 0 {
				t.Error("a GitHub call before the refusal")
			}
		})
	}
}

// TC-1233-11: discovery writes nothing, on success or refusal.
func TestDiscover_WritesNothing_TC1233_11(t *testing.T) {
	r := orgRig(t, false, nil)
	sel := discReq(key0(t))
	sel.Scope, sel.PrivateRunnerGroupID, sel.ScaleSetName = ScopeOrganization, 7, "rp"
	bad := sel
	bad.PublicRunnerGroupID = 9
	for _, d := range []DiscoverRequest{discReq(key0(t)), sel, bad, discReq(nil), discReq([]byte("not a key"))} {
		_, _ = r.discover(d)
	}
	r.gh.set(func(f *fakeGitHub) { f.public = true })
	_, _ = r.discover(discReq(key0(t)))
	if r.store.writeCount() != 0 {
		t.Errorf("%d writes", r.store.writeCount())
	}
	if _, ok := r.store.raw(appA); ok {
		t.Error("the app is bound after discovery")
	}
}

// TC-1233-12: the grant and the app are checked before GitHub.
func TestDiscoverStatus_GrantFirst_TC1233_12(t *testing.T) {
	r := orgRig(t, false, nil)
	ctx := context.Background()
	for _, c := range []struct {
		app  string
		want error
	}{{appB, ErrNotGranted}, {"01J9ZK3Q0M8X7Y6W5V4T3S2R1Z", ErrNoApp}} {
		if _, err := r.svc.Discover(ctx, "alice", c.app, discReq(key0(t))); !errors.Is(err, c.want) {
			t.Errorf("Discover %s: %v, want %v", c.app, err, c.want)
		}
		if _, err := r.svc.Status(ctx, c.app); !errors.Is(err, c.want) {
			t.Errorf("Status %s: %v, want %v", c.app, err, c.want)
		}
	}
	if n := len(r.gh.callLog()); n != 0 {
		t.Errorf("%d GitHub requests", n)
	}
}

// TC-1233-13: the preview, with Confirmed against the stored members, every
// scope refusal as a PreviewRefusal, the name checked first, the release
// switch, and the narrowed mint in repository scope.
func TestDiscover_Preview_TC1233_13(t *testing.T) {
	selOf := func(priv, pub int64) DiscoverRequest {
		d := discReq(key0(t))
		d.Scope, d.PrivateRunnerGroupID, d.PublicRunnerGroupID, d.ScaleSetName = ScopeOrganization, priv, pub, "rp"
		return d
	}
	t.Run("unbound: members by name, none confirmed", func(t *testing.T) {
		r := orgRig(t, false, nil)
		d, err := r.discover(selOf(7, 0))
		if err != nil || d.Preview == nil || d.PreviewRefusal != nil {
			t.Fatalf("%+v, %v", d, err)
		}
		if d.Preview.PublicRepositories != 0 || len(d.Preview.Members) != 2 || d.Preview.Members[0].FullName != "acme/secret-a" {
			t.Errorf("preview %+v", d.Preview)
		}
		for _, m := range d.Preview.Members {
			if m.Confirmed || m.GroupKind != proto.GitHubGroupPrivate {
				t.Errorf("member %+v", m)
			}
		}
	})
	t.Run("bound: recorded members confirmed, a new one not", func(t *testing.T) {
		r := orgRig(t, false, nil)
		if _, err := r.bind(orgReq(t, 7, 0)); err != nil {
			t.Fatal(err)
		}
		r.gh.set(func(f *fakeGitHub) { f.members[7] = append(f.members[7], repo(23, "acme/secret-c", true, "")) })
		d, err := r.discover(selOf(7, 0))
		if err != nil || d.Preview == nil {
			t.Fatalf("%+v, %v", d, err)
		}
		got := map[string]bool{}
		for _, m := range d.Preview.Members {
			got[m.FullName] = m.Confirmed
		}
		if !maps.Equal(got, map[string]bool{"acme/secret-a": true, "acme/secret-b": true, "acme/secret-c": false}) {
			t.Errorf("confirmed %v", got)
		}
	})
	t.Run("every scope refusal is a PreviewRefusal", func(t *testing.T) {
		for reason, set := range map[string]func(f *fakeGitHub){
			ReasonGroupMissing:             func(f *fakeGitHub) { delete(f.groups, 7) },
			ReasonGroupDefault:             func(f *fakeGitHub) { f.groups[7].Default = true },
			ReasonGroupInherited:           func(f *fakeGitHub) { f.groups[7].Inherited = true },
			ReasonGroupBroad:               func(f *fakeGitHub) { f.groups[7].Visibility = "all" },
			ReasonGroupPrivateAllowsPublic: func(f *fakeGitHub) { f.groups[7].AllowsPublicRepositories = true },
			ReasonGroupEmpty:               func(f *fakeGitHub) { f.members[7] = nil },
			ReasonGroupTooLarge:            func(f *fakeGitHub) { f.memberTotal[7] = 501 },
			ReasonGroupPrivateHasPublic:    func(f *fakeGitHub) { f.members[7] = []Repository{repo(31, "acme/site", false, "")} },
			ReasonRepositoryReassigned: func(f *fakeGitHub) {
				x := repo(24, "other/x", true, "")
				x.Owner.ID = 1
				f.members[7] = []Repository{x}
			},
		} {
			r := orgRig(t, false, set)
			d, err := r.discover(selOf(7, 0))
			if err != nil || d.Preview != nil || d.PreviewRefusal == nil || d.PreviewRefusal.Reason != reason || d.PreviewRefusal.Message == "" {
				t.Errorf("%s: %+v, %v", reason, d.PreviewRefusal, err)
			}
		}
	})
	t.Run("an invalid name is refused before GitHub", func(t *testing.T) {
		r := orgRig(t, false, nil)
		sel := selOf(7, 0)
		sel.ScaleSetName = "bad name"
		if _, err := r.discover(sel); !errors.Is(err, ErrNameInvalid) {
			t.Errorf("err = %v", err)
		}
		if len(r.gh.callLog()) != 0 {
			t.Error("a GitHub call before the refusal")
		}
	})
	t.Run("a public group while the switch is off", func(t *testing.T) {
		r := orgRig(t, false, nil)
		d, err := r.discover(selOf(7, 9))
		if err != nil || d.PreviewRefusal == nil || d.PreviewRefusal.Reason != ReasonRepositoryPublic {
			t.Errorf("%+v, %v", d.PreviewRefusal, err)
		}
		if d.PublicRepositoriesEnabled {
			t.Error("publicRepositoriesEnabled")
		}
		for _, g := range d.RunnerGroups {
			if g.ID == 9 && g.PublicFit != d.Statements.PublicNotYet {
				t.Errorf("group 9's public fit %q, want the release statement", g.PublicFit)
			}
		}
	})
	t.Run("repository scope mints with repository_ids", func(t *testing.T) {
		gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeRepository)
		r := newRig(t, gh)
		sel := discReq(key0(t))
		sel.Scope, sel.RepositoryIDs, sel.ScaleSetName = ScopeRepository, []int64{11, 12}, "rp"
		d, err := r.discover(sel)
		if err != nil || d.Preview == nil || len(d.Preview.Members) != 2 {
			t.Fatalf("%+v, %v", d, err)
		}
		if !slices.Equal(gh.lastMint.RepositoryIDs, []int64{11, 12}) {
			t.Errorf("the preview mint named %v", gh.lastMint.RepositoryIDs)
		}
	})
}

// TC-1233-14: a lookup that cannot finish fails closed, writing nothing; a
// GitHub slower than discoverBound returns by the bound.
func TestDiscover_FailsClosed_TC1233_14(t *testing.T) {
	for name, set := range map[string]func(f *fakeGitHub){
		"403":     func(f *fakeGitHub) { f.anonStatus = 403 },
		"500":     func(f *fakeGitHub) { f.anonStatus = 500 },
		"dropped": func(f *fakeGitHub) { f.anonDrop = true },
	} {
		r := orgRig(t, false, set)
		_, err := r.discover(discReq(key0(t)))
		var ge *GitHubError
		if !errors.Is(err, ErrUnavailable) || !errors.As(err, &ge) || ge.Op != "get_app_public" {
			t.Errorf("%s: %v", name, err)
		}
		if r.store.writeCount() != 0 {
			t.Errorf("%s: a write", name)
		}
	}
	t.Run("slow", func(t *testing.T) {
		if testing.Short() {
			t.Skip("waits for discoverBound")
		}
		r := orgRig(t, false, func(f *fakeGitHub) { f.listDelay = discoverBound + 5*time.Second })
		start := time.Now()
		if _, err := r.discover(discReq(key0(t))); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
		if el := time.Since(start); el > discoverBound+2*time.Second {
			t.Errorf("returned after %s", el)
		}
	})
}

// TC-1233-15: a key needle is in no answer or log record, and every minted
// token is destroyed, on success and after a mint that is then refused.
func TestDiscover_SecretsNeverLeave_TC1233_15(t *testing.T) {
	// The key's needles are slices of its own PEM and components
	// (wantNoLeak); the minted token carries one more.
	const needle = "TOKENNEEDLE1233"
	for name, set := range map[string]func(f *fakeGitHub){
		"success":            nil,
		"refused after mint": func(f *fakeGitHub) { f.groups[7].Default = true },
	} {
		r := orgRig(t, false, set)
		spy := spied(t, r, false)
		r.gh.set(func(f *fakeGitHub) { f.token = tokenNeedle + needle })
		sel := discReq(key0(t))
		sel.Scope, sel.PrivateRunnerGroupID, sel.ScaleSetName = ScopeOrganization, 7, "rp"
		d, err := r.discover(sel)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out, _ := json.Marshal(d)
		for _, hay := range []string{string(out), r.rec.Text()} {
			if strings.Contains(hay, needle) || strings.Contains(hay, string(key0(t))[40:80]) {
				t.Errorf("%s: a secret is in an answer or the log", name)
			}
		}
		if len(spy.minted) == 0 || spy.live() != 0 {
			t.Errorf("%s: %d of %d minted tokens not destroyed", name, spy.live(), len(spy.minted))
		}
		r.wantNoLeak()
	}
}

// TC-1233-16: the runner group listing reads every page up to five, treats
// a group missing its restriction fields as unrestricted, and refuses a
// body that is not the listing.
func TestGitHub_RunnerGroups_TC1233_16(t *testing.T) {
	tok := secret.New([]byte(tokenNeedle))
	for _, c := range []struct {
		total, pages int
	}{{100, 1}, {250, 3}, {700, 5}} {
		gh := newFakeGitHub(t)
		gh.set(func(f *fakeGitHub) {
			for i := range c.total {
				id := int64(i + 1)
				f.groups[id] = &RunnerGroup{ID: id, Name: "g", Visibility: "selected"}
			}
		})
		got, err := gh.client(t).RunnerGroups(context.Background(), tok, "acme")
		if err != nil {
			t.Fatal(err)
		}
		if len(gh.pages) != c.pages || len(got) != min(c.total, 500) {
			t.Errorf("total %d: %d pages, %d groups", c.total, len(gh.pages), len(got))
		}
	}
	gh := newFakeGitHub(t)
	gh.set(func(f *fakeGitHub) {
		f.groupsBody = `{"total_count":1,"runner_groups":[{"id":5,"name":"bare","visibility":"selected","default":false,"inherited":false,"allows_public_repositories":true}]}`
	})
	got, err := gh.client(t).RunnerGroups(context.Background(), tok, "acme")
	if err != nil || len(got) != 1 || got[0].RestrictedToWorkflows || got[0].SelectedWorkflows != nil {
		t.Fatalf("%+v, %v", got, err)
	}
	if reason := groupRefusal(got[0], 5, proto.GitHubGroupPublic); reason != ReasonGroupPublicUnrestricted {
		t.Errorf("a group missing the restriction fields: %q", reason)
	}
	for _, body := range []string{`[]`, `{"runner_groups":[]}`, `{"total_count":1,"runner_groups":"x"}`} {
		gh.set(func(f *fakeGitHub) { f.groupsBody = body })
		if _, err := gh.client(t).RunnerGroups(context.Background(), tok, "acme"); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", body, err)
		}
	}
	// The published example's own groups decode.
	gh.set(func(f *fakeGitHub) { f.groupsBody = exampleGroups })
	if got, err := gh.client(t).RunnerGroups(context.Background(), tok, "octo-org"); err != nil || len(got) != 3 || got[1].Name != "octo-runner-group" {
		t.Errorf("the example: %+v, %v", got, err)
	}
}

// TC-1233-17: Status's view and runs-on values, with no key in the answer.
func TestStatus_View_TC1233_17(t *testing.T) {
	ctx := context.Background()
	t.Run("(a) unbound", func(t *testing.T) {
		r := orgRig(t, false, nil)
		v, err := r.svc.Status(ctx, appA)
		if err != nil || v.Bound || v.Binding != nil || v.PublicRepositoriesEnabled || v.Statements.PublicNotYet == "" || len(v.Statements.PrivateApp) == 0 ||
			v.Statements.Targeting != Statements().Targeting {
			t.Errorf("%+v, %v", v, err)
		}
	})
	check := func(t *testing.T, r *rig, private, public string) {
		t.Helper()
		v, err := r.svc.Status(ctx, appA)
		if err != nil || !v.Bound || v.Check != nil || v.RunsOn.Private != private || v.RunsOn.Public != public {
			t.Errorf("%+v, %v", v, err)
		}
		out, _ := json.Marshal(v)
		if strings.Contains(string(out), "PRIVATE KEY") || strings.Contains(string(out), string(key0(t))[40:80]) || strings.Contains(string(out), "privateKey") {
			t.Error("the answer holds the key")
		}
	}
	t.Run("(b) repository scope", func(t *testing.T) { check(t, imported(t), "rp", "") })
	t.Run("(c) private and public groups", func(t *testing.T) {
		r := orgRig(t, true, nil)
		if _, err := r.bind(orgReq(t, 7, 9)); err != nil {
			t.Fatal(err)
		}
		check(t, r, "rp", proto.PoolRunsOn(proto.PublicScaleSetName("rp")))
	})
}

// TC-1233-18: a widened group is group_widened naming the repository; a
// confirming Bind clears it.
func TestStatus_Drift_TC1233_18(t *testing.T) {
	ctx := context.Background()
	r := orgRig(t, false, nil)
	if _, err := r.bind(orgReq(t, 7, 0)); err != nil {
		t.Fatal(err)
	}
	r.gh.set(func(f *fakeGitHub) { f.members[7] = append(f.members[7], repo(23, "acme/secret-c", true, "")) })
	v, err := r.svc.Status(ctx, appA)
	if err != nil {
		t.Fatal(err)
	}
	wantRefused(t, v.Check, ReasonGroupWidened, 7, 23)
	if _, err := r.bind(update(t, 7, 0)); err != nil {
		t.Fatal(err)
	}
	if v, err := r.svc.Status(ctx, appA); err != nil || v.Check != nil {
		t.Errorf("after the confirm: %v, %v", v.Check, err)
	}
	if ids := r.store.doc(t, appA).PrivateGroupRepositoryIDs; !slices.Equal(ids, []int64{21, 22, 23}) {
		t.Errorf("recorded %v", ids)
	}
}

// TC-1233-19: Status's failure paths.
func TestStatus_Failures_TC1233_19(t *testing.T) {
	ctx := context.Background()
	t.Run("(a) suspended", func(t *testing.T) {
		r := imported(t)
		d := r.store.doc(t, appA)
		d.Suspended = true
		r.put(appA, d)
		from := len(r.gh.callLog())
		v, err := r.svc.Status(ctx, appA)
		if err != nil || !errors.Is(v.Check, ErrSuspended) || !v.Binding.Suspended {
			t.Errorf("%+v, %v", v, err)
		}
		if len(r.gh.callLog()) != from {
			t.Error("a GitHub call for a suspended binding")
		}
	})
	t.Run("(b) GitHub 500", func(t *testing.T) {
		r := imported(t)
		r.gh.set(func(f *fakeGitHub) { f.listStatus = 500 })
		if v, err := r.svc.Status(ctx, appA); err != nil || !errors.Is(v.Check, ErrUnavailable) {
			t.Errorf("%+v, %v", v, err)
		}
	})
	t.Run("(c) store read failure", func(t *testing.T) {
		r := imported(t)
		r.store.readErr = errors.New("store down")
		if _, err := r.svc.Status(ctx, appA); err == nil {
			t.Error("no error")
		}
	})
}

// TC-1233-20: for the same binding, Status's check is Issue's error, and
// Status makes no App visibility request.
func TestStatus_SameAsIssue_TC1233_20(t *testing.T) {
	ctx := context.Background()
	for name, set := range map[string]func(r *rig){
		"pass": func(*rig) {},
		"widened": func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.members[7] = append(f.members[7], repo(23, "acme/c", true, "")) })
		},
		"wrong permissions": func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.installations[0].Permissions = perms(ScopeRepository) })
		},
		"two installations": func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.installations = append(f.installations, f.installations[0]) })
		},
		"suspended": func(r *rig) {
			d := r.store.doc(r.t, appA)
			d.Suspended = true
			r.put(appA, d)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := orgRig(t, false, nil)
			if _, err := r.bind(orgReq(t, 7, 0)); err != nil {
				t.Fatal(err)
			}
			set(r)
			from := len(r.gh.callLog())
			v, err := r.svc.Status(ctx, appA)
			if err != nil {
				t.Fatal(err)
			}
			noAppCalls(t, r.gh.callLog()[from:], "Status")
			got, ierr := r.svc.Issue(ctx, r.apps.rows[appA])
			got.Reply.Destroy()
			if (v.Check == nil) != (ierr == nil) || (ierr != nil && v.Check.Error() != ierr.Error()) {
				t.Errorf("Status %v, Issue %v", v.Check, ierr)
			}
		})
	}
}

// TC-1233-41: a v1 document stored before this change is read by Status and
// Issue with no migration, and neither changes it.
func TestStatus_Upgrade_TC1233_41(t *testing.T) {
	r := imported(t)
	before, _ := r.store.raw(appA)
	if v, err := r.svc.Status(context.Background(), appA); err != nil || v.Check != nil {
		t.Fatalf("%+v, %v", v, err)
	}
	v, err := r.issue(appA)
	if err != nil {
		t.Fatal(err)
	}
	v.Destroy()
	if after, _ := r.store.raw(appA); !bytes.Equal(before, after) {
		t.Error("the stored document changed")
	}
}

// TC-1233-42: the public-App message names the App and its slug, why a
// public App stops the pool, and how to make it private.
func TestAppPublicError_Sentence_TC1233_42(t *testing.T) {
	msg := newAppPublicError(AppInfo{Name: "Octocat App", Slug: exampleSlug}).Sentence()
	for _, want := range []string{"Octocat App", "(octoapp)", "is public", "A second installation stops the pool", "Advanced", "Danger zone",
		"Make private", "uninstall it there first", "try again"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q lacks %q", msg, want)
		}
	}
	if !strings.HasPrefix(msg, "The GitHub App") || !strings.HasSuffix(msg, ".") {
		t.Errorf("not a sentence: %q", msg)
	}
	// A name or slug that is not plain is not repeated.
	if m := newAppPublicError(AppInfo{Name: "<script>", Slug: "a b"}).Sentence(); strings.Contains(m, "<script>") || !strings.HasPrefix(m, "The GitHub App is public") {
		t.Errorf("unbounded: %q", m)
	}
}

// The targeting limitation (Bryce, 2027-01-01, via geekdojo/geekdojo-brain#1229):
// the three statements the runs-on lines carry say a job matches only by
// exact name, a public repository's job uses the -public name, and a pool
// runs one architecture.
func TestStatements_Targeting_TC1233(t *testing.T) {
	g := Statements().Targeting
	for _, c := range []struct{ text, want string }{
		{g.ExactName, "only by the exact name"}, {g.ExactName, "self-hosted, linux, arm64 or amd64"},
		{g.PublicName, "-public"}, {g.OneArchitecture, "one architecture"}, {g.OneArchitecture, "install the app again under another name"},
	} {
		if !strings.Contains(c.text, c.want) || !strings.HasSuffix(c.text, ".") {
			t.Errorf("%q lacks %q or is not a sentence", c.text, c.want)
		}
	}
}
