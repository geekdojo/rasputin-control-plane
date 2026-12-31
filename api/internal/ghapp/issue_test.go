package ghapp

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// canonical is b re-encoded with sorted keys, for a byte compare.
func canonical(t *testing.T, b string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(b), &v); err != nil {
		t.Fatalf("%q: %v", b, err)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

// TC-1223-14: the mint body per scope, after the installation check, and the
// reply's fields.
func TestIssue_MintBodyPerScope_TC1223_14(t *testing.T) {
	for _, c := range []struct {
		scope Scope
		ids   []int64
		body  string
		// scope is the runner scope check's GETs after the mint
		// (geekdojo/geekdojo-brain#1224).
		scopeCalls []string
	}{
		{ScopeRepository, []int64{11, 12}, `{"repository_ids":[11,12],"permissions":{"administration":"write","metadata":"read"}}`,
			[]string{"GET /installation/repositories"}},
		{ScopeOrganization, nil, `{"permissions":{"organization_self_hosted_runners":"write","metadata":"read"}}`,
			[]string{"GET /orgs/acme/actions/runner-groups/7", "GET /orgs/acme/actions/runner-groups/7/repositories"}},
	} {
		t.Run(string(c.scope), func(t *testing.T) {
			k := testKey(t, 0)
			gh := newFakeGitHub(t, &k.PublicKey).installed(accountOrganization, c.scope)
			r := newRig(t, gh)
			if _, err := r.bind(req(c.scope, pkcs1(k), c.ids...)); err != nil {
				t.Fatal(err)
			}
			from := len(gh.callLog())
			v, err := r.issue(appA)
			if err != nil {
				t.Fatal(err)
			}
			calls := gh.callLog()[from:]
			if !slices.Equal(calls, append([]string{"GET /app/installations", "POST /app/installations/4242/access_tokens"}, c.scopeCalls...)) {
				t.Errorf("calls %v, want the list, then the mint, then the scope check", calls)
			}
			if got := canonical(t, gh.bodies[from+1]); got != canonical(t, c.body) {
				t.Errorf("mint body %s, want %s", got, c.body)
			}
			var tok proto.GitHubToken
			dec := json.NewDecoder(strings.NewReader(string(v.Reveal())))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&tok); err != nil {
				t.Fatal(err)
			}
			if tok.Token != tokenNeedle || tok.ExpiresAt.IsZero() || tok.InstallationID != instID || tok.Generation != 1 {
				t.Errorf("reply %+v", tok)
			}
			if !strings.Contains(r.rec.Text(), "ghapp.token_issued") {
				t.Error("no ghapp.token_issued record")
			}
			v.Destroy()
			r.wantNoLeak()
		})
	}
}

// TC-1223-15: each issue refusal returns its error and no token; one that
// comes before the mint makes no access_tokens call.
func TestIssue_Refusals_TC1223_15(t *testing.T) {
	cases := []struct {
		name      string
		set       func(r *rig)
		app       string
		want      error
		afterMint bool
	}{
		{"unbound", func(r *rig) { r.store.entries = map[string][]byte{} }, appA, ErrNotBound, false},
		{"suspended", func(r *rig) {
			d := r.store.doc(r.t, appA)
			d.Suspended = true
			r.put(appA, d)
		}, appA, ErrSuspended, false},
		{"ungranted", nil, appB, ErrNotGranted, false},
		{"two installations", func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.installations = append(f.installations, f.installations[0]) })
		}, appA, ErrRefused, false},
		{"another installation", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.installations[0].ID = 1 }) }, appA, ErrBindingMismatch, false},
		{"another account", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.installations[0].Account.ID = 1 }) }, appA, ErrBindingMismatch, false},
		{"another App", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.installations[0].AppID = 1 }) }, appA, ErrBindingMismatch, false},
		{"extra permission", func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.installations[0].Permissions["contents"] = "read" })
		}, appA, nil, false},
		{"missing permission", func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { delete(f.installations[0].Permissions, "metadata") })
		}, appA, nil, false},
		{"other level", func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.installations[0].Permissions["administration"] = "read" })
		}, appA, nil, false},
		{"list 5xx", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.listStatus = 503 }) }, appA, ErrUnavailable, false},
		{"list 401", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.listStatus = 401 }) }, appA, ErrRefused, false},
		{"mint 5xx", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.mintStatus = 500 }) }, appA, ErrUnavailable, true},
		{"mint 422", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.mintStatus = 422 }) }, appA, ErrRefused, true},
		{"empty token", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.token = "" }) }, appA, ErrUnavailable, true},
		{"expired", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.expires = r.now.Add(-time.Second) }) }, appA, ErrUnavailable, true},
		{"expires at now", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.expires = r.now }) }, appA, ErrUnavailable, true},
		{"past the hour", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.expires = r.now.Add(3 * time.Hour) }) }, appA, ErrUnavailable, true},
		{"sealed", func(r *rig) { r.store.readErr = &secretstore.Error{Op: "read", Kind: secretstore.ErrSealed} }, appA, secretstore.ErrSealed, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := imported(t)
			r.now = time.Now()
			if c.set != nil {
				c.set(r)
			}
			mints := r.gh.mints()
			v, err := r.issue(c.app)
			var pe *PermissionsError
			switch {
			case err == nil:
				t.Fatal("Issue succeeded")
			case c.want == nil && !errors.As(err, &pe):
				t.Errorf("Issue = %v, want a PermissionsError", err)
			case c.want != nil && !errors.Is(err, c.want):
				t.Errorf("Issue = %v, want %v", err, c.want)
			}
			if v.Len() != 0 {
				t.Error("a refusal carried a value")
			}
			if !c.afterMint && r.gh.mints() != mints {
				t.Error("a refusal before the mint minted")
			}
			r.wantNoLeak()
		})
	}
}

// TC-1223-16: the leak scan has teeth: with a needle in every error body and
// the token minted, the failing calls of the other cases leave nothing, and
// the scan finds a planted needle (the positive control inside wantNoLeak).
// Here it also covers the error types' own fields directly.
func TestNoLeak_ErrorTypes_TC1223_16(t *testing.T) {
	r := imported(t)
	r.gh.set(func(f *fakeGitHub) { f.listStatus = 401 })
	_, err := r.issue(appA)
	var ge *GitHubError
	if !errors.As(err, &ge) || ge.Status != 401 || ge.RequestID != "REQ-1223" || ge.Op != "list_installations" {
		t.Fatalf("Issue = %v, want a GitHubError naming the call, the status and the request", err)
	}
	r.gh.set(func(f *fakeGitHub) { f.listStatus = 0; f.installations[0].Permissions["contents"] = "read" })
	_, err = r.issue(appA)
	var pe *PermissionsError
	if !errors.As(err, &pe) {
		t.Fatalf("Issue = %v", err)
	}
	r.gh.set(func(f *fakeGitHub) { f.installations[0].Permissions = perms(ScopeRepository); f.mintStatus = 500 })
	_, _ = r.issue(appA)
	r.wantNoLeak()
	if leaks("x", []string{"y"}) != nil || len(leaks("a "+tokenNeedle, []string{tokenNeedle})) != 1 {
		t.Error("leaks does not find what it is given")
	}
}

// TC-1223-18: every constructor refuses a nil collaborator, the zero
// TileGrants grants nothing, and with nothing granted Bind and Issue answer
// ErrNotGranted for any app.
func TestWiring_TC1223_18(t *testing.T) {
	gh := newFakeGitHub(t)
	full := Deps{Secrets: newFakeStore(t), Apps: &fakeApps{}, Grants: TileGrants{}, GitHub: gh.client(t), Now: time.Now, Log: discard()}
	for name, edit := range map[string]func(d *Deps){
		"Secrets": func(d *Deps) { d.Secrets = nil },
		"Apps":    func(d *Deps) { d.Apps = nil },
		"Grants":  func(d *Deps) { d.Grants = nil },
		"GitHub":  func(d *Deps) { d.GitHub = nil },
		"Now":     func(d *Deps) { d.Now = nil },
		"Log":     func(d *Deps) { d.Log = nil },
	} {
		d := full
		edit(&d)
		if _, err := NewService(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("NewService with no %s = %v, want a refusal naming it", name, err)
		}
	}
	u, _ := url.Parse("https://api.github.com")
	if _, err := NewGitHub(nil, u); err == nil {
		t.Error("NewGitHub accepted a nil doer")
	}
	if _, err := NewGitHub(gh.srv.Client(), nil); err == nil {
		t.Error("NewGitHub accepted a nil URL")
	}
	app := &apps.App{ID: appA, SourceTile: tileT}
	if (TileGrants{}).Granted(app) || NewTileGrants(nil).Granted(app) || NewTileGrants([]string{""}).Granted(&apps.App{ID: appA}) {
		t.Error("an empty grant list grants a tile")
	}
	if !NewTileGrants([]string{tileT}).Granted(app) || NewTileGrants([]string{tileT}).Granted(nil) {
		t.Error("a grant does not grant its tile alone")
	}
	svc, err := NewService(Deps{Secrets: newFakeStore(t), Apps: &fakeApps{rows: map[string]*apps.App{appA: app}}, Grants: TileGrants{},
		GitHub: gh.client(t), Now: time.Now, Log: discard()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Bind(context.Background(), "alice", appA, req(ScopeRepository, pkcs1(testKey(t, 0)), 1)); !errors.Is(err, ErrNotGranted) {
		t.Errorf("Bind = %v, want ErrNotGranted", err)
	}
	if _, err := svc.Issue(context.Background(), app); !errors.Is(err, ErrNotGranted) {
		t.Errorf("Issue = %v, want ErrNotGranted", err)
	}
}

// TC-1223-39 (F-1223-13): only the exact set passes; each other set is
// refused at import, scope update and Issue with no mint; Differing names
// the extra key, the missing key as none and the wrong level; the sentence
// names the required set and each differing key, and nothing else from the
// answer (a needle in an unrelated field stays out).
func TestExactPermissions_TC1223_39(t *testing.T) {
	repo := perms(ScopeRepository)
	with := func(edit func(m map[string]string)) map[string]string {
		m := map[string]string{}
		for k, v := range repo {
			m[k] = v
		}
		edit(m)
		return m
	}
	cases := []struct {
		name    string
		granted map[string]string
		diff    map[string]string
	}{
		{"extra", with(func(m map[string]string) { m["contents"] = "read" }), map[string]string{"contents": "read"}},
		{"missing", with(func(m map[string]string) { delete(m, "metadata") }), map[string]string{"metadata": "none"}},
		{"level", with(func(m map[string]string) { m["administration"] = "read" }), map[string]string{"administration": "read"}},
		{"the organization set", perms(ScopeOrganization), map[string]string{"organization_self_hosted_runners": "write", "administration": "none"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := testKey(t, 0)
			gh := newFakeGitHub(t, &k.PublicKey)
			gh.installations = []Installation{{ID: instID, AppID: ghAppID, Account: Account{ID: acctID, Type: accountOrganization}, Permissions: c.granted}}
			gh.listExtra = `"unrelated":"field-needle-1223"`
			r := newRig(t, gh)
			check := func(stage string, err error) {
				t.Helper()
				var pe *PermissionsError
				if !errors.As(err, &pe) {
					t.Fatalf("%s = %v, want a PermissionsError", stage, err)
				}
				if !mapsEqual(pe.Differing, c.diff) || !mapsEqual(pe.Required, repo) {
					t.Errorf("%s: Differing %v Required %v, want %v and %v", stage, pe.Differing, pe.Required, c.diff, repo)
				}
				msg := pe.Sentence()
				for key, lvl := range c.diff {
					if !strings.Contains(msg, key+": "+lvl) {
						t.Errorf("%s: %q does not name %s: %s", stage, msg, key, lvl)
					}
				}
				if !strings.Contains(msg, "administration: write, metadata: read") || !sentence(msg) {
					t.Errorf("%s: %q does not name the required set as a sentence", stage, msg)
				}
				if strings.Contains(msg+pe.Error()+r.rec.Text(), "field-needle") {
					t.Errorf("%s: an unrelated field of the answer reached the message", stage)
				}
			}
			_, err := r.bind(req(ScopeRepository, pkcs1(k), 11))
			check("import", err)
			// Bind exactly, then change the grant: the scope update and Issue
			// both refuse it.
			gh.set(func(f *fakeGitHub) { f.installations[0].Permissions = perms(ScopeRepository) })
			if _, err := r.bind(req(ScopeRepository, pkcs1(k), 11)); err != nil {
				t.Fatalf("the exact set: %v", err)
			}
			minted := gh.mints()
			gh.set(func(f *fakeGitHub) { f.installations[0].Permissions = c.granted })
			_, err = r.bind(req(ScopeRepository, nil, 11, 12))
			check("scope update", err)
			_, err = r.issue(appA)
			check("issue", err)
			if gh.mints() != minted {
				t.Error("a token was minted against the wrong permissions")
			}
			r.wantNoLeak()
		})
	}
	for _, s := range []Scope{ScopeRepository, ScopeOrganization} {
		if pe := diffPermissions(s, perms(s)); pe != nil {
			t.Errorf("%s: the exact set differs: %v", s, pe)
		}
	}
	if pe := diffPermissions(ScopeRepository, map[string]string{"administration": "write", "metadata": "read", "Bad Key!": "x y"}); pe == nil ||
		pe.Differing["unknown"] != "unknown" {
		t.Errorf("a malformed permission is named %v, want unknown", pe)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TC-1223-40 (F-1223-07): an installation list or a mint that answers after
// issueBound gives a deadline error within the bound, and no token; no mint
// is made after the list's deadline.
func TestIssue_Deadline_TC1223_40(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for issueBound")
	}
	for name, set := range map[string]func(f *fakeGitHub){
		"list": func(f *fakeGitHub) { f.listDelay = issueBound + 5*time.Second },
		"mint": func(f *fakeGitHub) { f.mintDelay = issueBound + 5*time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := imported(t)
			r.gh.set(set)
			mints := r.gh.mints()
			start := time.Now()
			v, err := r.issue(appA)
			el := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrUnavailable) {
				t.Errorf("Issue = %v, want a deadline error as unavailable", err)
			}
			if el > issueBound+2*time.Second || el >= 15*time.Second {
				t.Errorf("Issue took %s, want it within issueBound", el)
			}
			if v.Len() != 0 {
				t.Error("a token came back")
			}
			if name == "list" && r.gh.mints() != mints {
				t.Error("a mint was made after the deadline")
			}
		})
	}
}
