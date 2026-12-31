package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// geekdojo/geekdojo-brain#1223: the token reply's wire form is the one the
// coordinator decodes, and its log value leaves the token out.
func TestGitHubToken_WireAndRedaction(t *testing.T) {
	at := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	g := GitHubToken{Token: "ghs_needle-1223", ExpiresAt: at, InstallationID: 42, Generation: 3}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"token":"ghs_needle-1223","expiresAt":"2026-12-31T10:00:00Z","installationId":42,"generation":3,"scope":{"kind":"","scaleSetName":"","account":{"id":0,"login":"","type":""},"runnerGroups":null,"repositories":null}}`; string(b) != want {
		t.Errorf("wire = %s, want %s", b, want)
	}
	if AppGitHubTokenOp != "github.token" {
		t.Errorf("op = %q", AppGitHubTokenOp)
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("reply", "token", g)
	if strings.Contains(buf.String(), "needle") || !strings.Contains(buf.String(), "installationId=42") {
		t.Errorf("log = %q: want the installation and no token", buf.String())
	}
}

// twoGroups is an organization scope with a private and a public group.
func twoGroups() GitHubScope {
	return GitHubScope{Kind: GitHubScopeOrganization, ScaleSetName: "rp",
		Account: GitHubAccount{ID: 777, Login: "acme", Type: "Organization"},
		RunnerGroups: []GitHubRunnerGroup{
			{ID: 9, Name: "pool-public", Kind: GitHubGroupPublic, PublicAllowed: true, WorkflowsRestricted: true,
				Workflows: []string{"acme/site/.github/workflows/ci.yml@refs/heads/main"}, RepositoryIDs: []int64{31}},
			{ID: 7, Name: "pool-private", Kind: GitHubGroupPrivate, Workflows: []string{}, RepositoryIDs: []int64{21, 22}},
		},
		Repositories: []GitHubRepository{{ID: 21, FullName: "acme/secret-a", Private: true}, {ID: 22, FullName: "acme/secret-b", Private: true},
			{ID: 31, FullName: "acme/site", Private: false}},
	}
}

// TC-1224-20: a token with two groups and public and private repositories
// round-trips through JSON unchanged; its log value shows the kind, the
// name, the group IDs and kinds and the counts, and no login, repository
// name or token.
func TestGitHubToken_ScopeWire_TC1224_20(t *testing.T) {
	g := GitHubToken{Token: "ghs_scope-needle", ExpiresAt: time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC), InstallationID: 42,
		Generation: 2, Scope: twoGroups()}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	var back GitHubToken
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, g) {
		t.Errorf("round trip:\n got %+v\nwant %+v", back, g)
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("reply", "token", g)
	text := buf.String()
	for _, want := range []string{"kind=organization", "scaleSetName=rp", "runnerGroups=9:public,7:private", "repositories=3", "publicRepositories=1", "accountId=777"} {
		if !strings.Contains(text, want) {
			t.Errorf("log %q lacks %s", text, want)
		}
	}
	for _, absent := range []string{"acme", "secret-a", "site", "scope-needle", "pool-public"} {
		if strings.Contains(text, absent) {
			t.Errorf("log %q holds %s", text, absent)
		}
	}
}

// TC-1224-22: Targets, the one rule for the coordinator and the api, with
// GitHub's login and repository name boundaries (F-1224-20).
func TestTargets_TC1224_22(t *testing.T) {
	base, _ := url.Parse("https://github.com")

	t.Run("organization, both groups", func(t *testing.T) {
		got, err := twoGroups().Targets(base)
		if err != nil {
			t.Fatal(err)
		}
		want := []ScaleSetTarget{
			{Key: "group:7", ConfigURL: "https://github.com/acme", RunnerGroupID: 7, RunnerGroupName: "pool-private", Name: "rp", Kind: GitHubGroupPrivate},
			{Key: "group:9", ConfigURL: "https://github.com/acme", RunnerGroupID: 9, RunnerGroupName: "pool-public", Name: "rp-public", Kind: GitHubGroupPublic},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("targets\n got %+v\nwant %+v", got, want)
		}
	})
	t.Run("organization, one group", func(t *testing.T) {
		for _, keep := range []int{0, 1} {
			s := twoGroups()
			s.RunnerGroups = s.RunnerGroups[keep : keep+1]
			got, err := s.Targets(base)
			if err != nil || len(got) != 1 || got[0].Kind != s.RunnerGroups[0].Kind {
				t.Errorf("one %s group: %+v, %v", s.RunnerGroups[0].Kind, got, err)
			}
		}
	})
	t.Run("repository scope", func(t *testing.T) {
		s := GitHubScope{Kind: GitHubScopeRepository, ScaleSetName: "rp", Account: GitHubAccount{ID: 777, Login: "acme", Type: "User"},
			Repositories: []GitHubRepository{{ID: 11, FullName: "acme/a", Private: true}, {ID: 12, FullName: "acme/b", Private: true}}}
		got, err := s.Targets(base)
		if err != nil {
			t.Fatal(err)
		}
		want := []ScaleSetTarget{
			{Key: "repo:11", ConfigURL: "https://github.com/acme/a", RunnerGroupID: 1, Name: "rp", Kind: GitHubGroupPrivate},
			{Key: "repo:12", ConfigURL: "https://github.com/acme/b", RunnerGroupID: 1, Name: "rp", Kind: GitHubGroupPrivate},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("targets\n got %+v\nwant %+v", got, want)
		}
	})
	t.Run("accepted names", func(t *testing.T) {
		s := twoGroups()
		s.Account.Login = "acme-org"
		if _, err := s.Targets(base); err != nil {
			t.Errorf("login acme-org: %v", err)
		}
		for _, fn := range []string{"acme-org/site.github.io", "acme/.github", "acme/a_b-c"} {
			r := GitHubScope{Kind: GitHubScopeRepository, ScaleSetName: "rp", Repositories: []GitHubRepository{{ID: 1, FullName: fn}}}
			if _, err := r.Targets(base); err != nil {
				t.Errorf("%s: %v", fn, err)
			}
		}
	})
	t.Run("refused", func(t *testing.T) {
		org := func(fn func(*GitHubScope)) GitHubScope { s := twoGroups(); fn(&s); return s }
		repo := func(ids []int64, names ...string) GitHubScope {
			s := GitHubScope{Kind: GitHubScopeRepository, ScaleSetName: "rp"}
			for i, id := range ids {
				n := "acme/a"
				if i < len(names) {
					n = names[i]
				}
				s.Repositories = append(s.Repositories, GitHubRepository{ID: id, FullName: n})
			}
			return s
		}
		cases := map[string]struct {
			s    GitHubScope
			base *url.URL
		}{
			"an unknown kind":                   {org(func(s *GitHubScope) { s.Kind = "enterprise" }), base},
			"a nil base":                        {twoGroups(), nil},
			"two groups of one kind":            {org(func(s *GitHubScope) { s.RunnerGroups[0].Kind = GitHubGroupPrivate }), base},
			"an unknown group kind":             {org(func(s *GitHubScope) { s.RunnerGroups[0].Kind = "internal" }), base},
			"no group":                          {org(func(s *GitHubScope) { s.RunnerGroups = nil }), base},
			"group ID 0":                        {org(func(s *GitHubScope) { s.RunnerGroups[0].ID = 0 }), base},
			"group ID -1":                       {org(func(s *GitHubScope) { s.RunnerGroups[1].ID = -1 }), base},
			"an empty login":                    {org(func(s *GitHubScope) { s.Account.Login = "" }), base},
			"a login with /":                    {org(func(s *GitHubScope) { s.Account.Login = "acme/x" }), base},
			"a 40-character login":              {org(func(s *GitHubScope) { s.Account.Login = strings.Repeat("a", 40) }), base},
			"a full name with no /":             {repo([]int64{1}, "acme"), base},
			"a full name with two /":            {repo([]int64{1}, "acme/a/b"), base},
			"repository .":                      {repo([]int64{1}, "acme/."), base},
			"repository ..":                     {repo([]int64{1}, "acme/.."), base},
			"repository with space":             {repo([]int64{1}, "acme/a b"), base},
			"an invalid name":                   {org(func(s *GitHubScope) { s.ScaleSetName = "a b" }), base},
			"repository scope, none":            {repo(nil), base},
			"a repeated ID":                     {repo([]int64{1, 1}, "acme/a", "acme/b"), base},
			"58 characters with a public group": {org(func(s *GitHubScope) { s.ScaleSetName = strings.Repeat("a", 58) }), base},
		}
		for name, c := range cases {
			if got, err := c.s.Targets(c.base); !errors.Is(err, ErrScopeInvalid) || got != nil {
				t.Errorf("%s: %+v, %v, want ErrScopeInvalid", name, got, err)
			}
		}
		// The same 58-character name with only a private group is accepted.
		s := org(func(s *GitHubScope) { s.ScaleSetName = strings.Repeat("a", 58); s.RunnerGroups = s.RunnerGroups[1:] })
		if _, err := s.Targets(base); err != nil {
			t.Errorf("58 characters, private group only: %v", err)
		}
	})
	t.Run("ValidScaleSetName and PublicScaleSetName", func(t *testing.T) {
		for _, ok := range []string{"a", strings.Repeat("b", 64), "a.b", "a_b", "a-b"} {
			if !ValidScaleSetName(ok) {
				t.Errorf("%q refused", ok)
			}
		}
		for _, bad := range []string{"", strings.Repeat("b", 65), "a b", "a/b", "é"} {
			if ValidScaleSetName(bad) {
				t.Errorf("%q accepted", bad)
			}
		}
		if PublicScaleSetName("rp") != "rp-public" {
			t.Errorf("PublicScaleSetName(rp) = %q", PublicScaleSetName("rp"))
		}
	})
}

// The refusal's reason is a stable word, for the coordinator's
// poolscope.scope_invalid record (F-1224-18).
func TestScopeInvalidError_Reason(t *testing.T) {
	s := twoGroups()
	s.RunnerGroups[0].Kind = GitHubGroupPrivate
	_, err := s.Targets(&url.URL{Scheme: "https", Host: "github.com"})
	var se *ScopeInvalidError
	if !errors.As(err, &se) || se.Reason != "group_kind_repeated" || !strings.Contains(err.Error(), "group_kind_repeated") {
		t.Errorf("err = %v, want reason group_kind_repeated", err)
	}
}
