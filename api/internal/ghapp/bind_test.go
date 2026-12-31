package ghapp

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1223-06: an organization account's import binds what GitHub reports,
// never what the request says, and stores the key with document version 1,
// generation 1, not suspended; the Binding carries no key and the
// organization consent; ghapp.imported names the binding.
func TestImport_Organization_TC1223_06(t *testing.T) {
	k := testKey(t, 0)
	gh := newFakeGitHub(t, &k.PublicKey).installed(accountOrganization, ScopeOrganization)
	r := newRig(t, gh)
	b, err := r.bind(req(ScopeOrganization, pkcs1(k)))
	if err != nil {
		t.Fatal(err)
	}
	d := r.store.doc(t, appA)
	if d.Version != 1 || d.Generation != 1 || d.Suspended || d.Account.ID != acctID || d.Account.Type != accountOrganization ||
		d.GitHubAppID != ghAppID || string(d.PrivateKey) != string(pkcs1(k)) || d.Scope != ScopeOrganization || len(d.RepositoryIDs) != 0 {
		t.Errorf("stored %+v, want version 1, generation 1, the organization account, App %d and the key", d.binding(proto.GitHubScope{}), ghAppID)
	}
	j, _ := json.Marshal(b)
	if strings.Contains(string(j), "privateKey") || strings.Contains(string(j), "PRIVATE KEY") {
		t.Errorf("the Binding carries the key: %s", j)
	}
	if b.Account.ID != acctID || b.ResidualPrivilege.Scope != ScopeOrganization || !slices.Equal(b.ResidualPrivilege.Docs, scopeDocs(ScopeOrganization)) {
		t.Errorf("binding %s, want the account and the organization consent", j)
	}
	recs := r.rec.Matching(slog.LevelInfo, "GitHub App credential imported")
	if len(recs) != 1 {
		t.Fatalf("want one ghapp.imported record:\n%s", r.rec.Text())
	}
	for key, want := range map[string]string{"event": "ghapp.imported", "app_id": appA, "user": "alice", "client_id": clientID,
		"installation_id": "4242", "account_id": "777", "account_type": accountOrganization, "scope": "organization", "generation": "1"} {
		if got, _ := logkittest.Attr(recs[0], key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	r.wantNoLeak()
}

// TC-1223-07: a personal account binds repository scope, and is refused
// organization scope with nothing stored.
func TestImport_PersonalAccount_TC1223_07(t *testing.T) {
	k := testKey(t, 0)
	gh := newFakeGitHub(t, &k.PublicKey).installed(accountUser, ScopeRepository)
	r := newRig(t, gh)
	if _, err := r.bind(req(ScopeRepository, pkcs1(k), 11, 12)); err != nil {
		t.Fatal(err)
	}
	if d := r.store.doc(t, appA); d.Account.Type != accountUser || !slices.Equal(d.RepositoryIDs, []int64{11, 12}) {
		t.Errorf("stored %+v", d.binding(proto.GitHubScope{}))
	}

	gh2 := newFakeGitHub(t, &k.PublicKey).installed(accountUser, ScopeOrganization)
	r2 := newRig(t, gh2)
	if _, err := r2.bind(req(ScopeOrganization, pkcs1(k))); !errors.Is(err, ErrScopeInvalid) {
		t.Errorf("a personal account at organization scope = %v, want ErrScopeInvalid", err)
	}
	if n := r2.store.writeCount(); n != 0 {
		t.Errorf("%d writes, want none", n)
	}
}

// TC-1223-08: every failed import answers its error and stores nothing.
func TestImport_FailuresStoreNothing_TC1223_08(t *testing.T) {
	k := testKey(t, 0)
	key := pkcs1(k)
	cases := []struct {
		name string
		set  func(r *rig)
		rq   BindRequest
		want error
	}{
		{"GitHub 401", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.listStatus = 401 }) }, req(ScopeRepository, key, 11), ErrRefused},
		{"GitHub 404", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.listStatus = 404 }) }, req(ScopeRepository, key, 11), ErrRefused},
		{"GitHub 5xx", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.listStatus = 502 }) }, req(ScopeRepository, key, 11), ErrUnavailable},
		{"network", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.drop = true }) }, req(ScopeRepository, key, 11), ErrUnavailable},
		{"zero installations", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.installations = nil }) }, req(ScopeRepository, key, 11), ErrRefused},
		{"two installations", func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.installations = append(f.installations, f.installations[0]) })
		}, req(ScopeRepository, key, 11), ErrRefused},
		{"another installation", func(r *rig) { r.gh.set(func(f *fakeGitHub) { f.installations[0].ID = 1 }) }, req(ScopeRepository, key, 11), ErrRefused},
		{"0 repositories", nil, req(ScopeRepository, key), ErrScopeInvalid},
		{"501 repositories", nil, func() BindRequest {
			ids := make([]int64, 501)
			for i := range ids {
				ids[i] = int64(i + 1)
			}
			return req(ScopeRepository, key, ids...)
		}(), ErrScopeInvalid},
		{"organization with IDs", nil, req(ScopeOrganization, key, 11), ErrScopeInvalid},
		{"unknown scope", nil, req("enterprise", key), ErrScopeInvalid},
		{"duplicate ID", nil, req(ScopeRepository, key, 11, 11), ErrScopeInvalid},
		{"repository ID 0", nil, req(ScopeRepository, key, 11, 0), ErrScopeInvalid},
		{"bad client ID", nil, func() BindRequest { b := req(ScopeRepository, key, 11); b.ClientID = "a b"; return b }(), ErrRequestInvalid},
		{"bad installation ID", nil, func() BindRequest { b := req(ScopeRepository, key, 11); b.InstallationID = 0; return b }(), ErrRequestInvalid},
		{"ungranted app", func(r *rig) { r.apps.rows[appA].SourceTile = "other" }, req(ScopeRepository, key, 11), ErrNotGranted},
		{"missing app", func(r *rig) { delete(r.apps.rows, appA) }, req(ScopeRepository, key, 11), ErrNoApp},
		{"app lookup fails", func(r *rig) { r.apps.err = errors.New("db locked") }, req(ScopeRepository, key, 11), nil},
		{"no key and no binding", nil, req(ScopeRepository, nil, 11), ErrKeyInvalid},
		{"no acknowledgement", nil, func() BindRequest {
			b := req(ScopeRepository, key, 11)
			b.AcknowledgeResidualPrivilege = false
			return b
		}(), ErrConsentRequired},
		{"wider permissions", func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { f.installations[0].Permissions["contents"] = "read" })
		}, req(ScopeRepository, key, 11), &PermissionsError{}},
		{"narrower permissions", func(r *rig) {
			r.gh.set(func(f *fakeGitHub) { delete(f.installations[0].Permissions, "metadata") })
		}, req(ScopeRepository, key, 11), &PermissionsError{}},
		{"store sealed", func(r *rig) {
			r.store.createErr = &secretstore.Error{Op: "write", Kind: secretstore.ErrSealed}
		}, req(ScopeRepository, key, 11), secretstore.ErrSealed},
		{"store read fails", func(r *rig) {
			r.store.readErr = &secretstore.Error{Op: "read", Kind: secretstore.ErrUnreachable}
		}, req(ScopeRepository, key, 11), secretstore.ErrUnreachable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gh := newFakeGitHub(t, &k.PublicKey).installed(accountOrganization, ScopeRepository)
			r := newRig(t, gh)
			if c.set != nil {
				c.set(r)
			}
			_, err := r.bind(c.rq)
			var pe *PermissionsError
			switch {
			case err == nil:
				t.Fatal("Bind succeeded")
			case c.want == nil:
			case errors.As(c.want, &pe):
				if !errors.As(err, &pe) {
					t.Errorf("Bind = %v, want a PermissionsError", err)
				}
			case !errors.Is(err, c.want):
				t.Errorf("Bind = %v, want %v", err, c.want)
			}
			if _, ok := r.store.raw(appA); ok {
				t.Error("an entry was stored")
			}
			r.wantNoLeak()
		})
	}
}

// TC-1223-09: a stored entry that is not a version 1 document is refused at
// Issue with no GitHub call, and no value reaches the log.
func TestIssue_StoredDocumentIsStrict_TC1223_09(t *testing.T) {
	for name, raw := range map[string]string{
		"version 2":     `{"version":2,"clientId":"` + clientID + `","appId":1,"installationId":1,"account":{"id":1,"login":"a","type":"User"},"scope":"repository","repositoryIds":[1],"generation":1,"suspended":false,"privateKey":"c2VudGluZWw="}`,
		"unknown field": `{"version":1,"claims":"x","clientId":"` + clientID + `","appId":1,"installationId":1,"account":{"id":1,"login":"a","type":"User"},"scope":"repository","repositoryIds":[1],"generation":1,"suspended":false,"privateKey":"c2VudGluZWw="}`,
		"no privateKey": `{"version":1,"clientId":"` + clientID + `","appId":1,"installationId":1,"account":{"id":1,"login":"a","type":"User"},"scope":"repository","repositoryIds":[1],"generation":1,"suspended":false}`,
		"trailing":      `{"version":1}{}`,
		"not JSON":      `sentinel-not-json`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, newFakeGitHub(t, &testKey(t, 0).PublicKey))
			r.store.entries["apps/"+appA+"/_github-app"] = []byte(raw)
			_, err := r.issue(appA)
			if !errors.Is(err, ErrStoredInvalid) {
				t.Errorf("Issue = %v, want ErrStoredInvalid", err)
			}
			if n := len(r.gh.callLog()); n != 0 {
				t.Errorf("GitHub was called %d times", n)
			}
			if strings.Contains(r.rec.Text(), "c2VudGluZWw") || strings.Contains(err.Error(), "sentinel") {
				t.Error("a stored value reached the log or the error")
			}
		})
	}
}

// TC-1223-10: a rotation suspends, verifies the new key against the same
// account, App and permissions, then writes generation 2 resumed with the new
// key; the next Issue signs with it.
func TestRotate_TC1223_10(t *testing.T) {
	r := imported(t)
	r.gh.set(func(f *fakeGitHub) { f.keys = []*rsa.PublicKey{&testKey(t, 0).PublicKey, &testKey(t, 1).PublicKey} })
	before := r.store.writeCount()
	if _, err := r.bind(req(ScopeRepository, pkcs8(t, testKey(t, 1)), 11, 12)); err != nil {
		t.Fatal(err)
	}
	w := r.store.writes[before:]
	if len(w) != 2 || !w[0].doc.Suspended || w[0].doc.Generation != 1 || w[1].doc.Suspended || w[1].doc.Generation != 2 ||
		string(w[1].doc.PrivateKey) != string(pkcs8(t, testKey(t, 1))) {
		t.Fatalf("writes %+v, want suspended at 1, then 2 resumed with the new key", w)
	}
	if len(r.rec.Matching(slog.LevelInfo, "GitHub App credential rotated")) != 1 {
		t.Error("no ghapp.rotated record")
	}
	if _, err := r.issue(appA); err != nil {
		t.Fatal(err)
	}
	if r.gh.usedKey != 1 {
		t.Errorf("Issue signed with key %d, want the new key", r.gh.usedKey)
	}
	r.wantNoLeak()
}

// TC-1223-11: a rotation naming another client or installation is
// ErrBindingMismatch, with the entry byte-identical and no GitHub call.
func TestRotate_BindingIsImmutable_TC1223_11(t *testing.T) {
	for name, edit := range map[string]func(*BindRequest){
		"client ID":       func(b *BindRequest) { b.ClientID = "Iv23liOTHER" },
		"installation ID": func(b *BindRequest) { b.InstallationID = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := imported(t)
			before, _ := r.store.raw(appA)
			calls := len(r.gh.callLog())
			rq := req(ScopeRepository, pkcs1(testKey(t, 1)), 11)
			edit(&rq)
			if _, err := r.bind(rq); !errors.Is(err, ErrBindingMismatch) {
				t.Errorf("Bind = %v, want ErrBindingMismatch", err)
			}
			after, _ := r.store.raw(appA)
			if string(before) != string(after) || r.store.version["apps/"+appA+"/_github-app"] != 1 {
				t.Error("the entry changed")
			}
			if len(r.gh.callLog()) != calls {
				t.Error("GitHub was called")
			}
		})
	}
}

// TC-1223-12: a rotation whose GitHub check fails leaves the old generation
// suspended, so Issue is refused with no mint; a later good rotation
// restores issuance.
func TestRotate_FailureSuspends_TC1223_12(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(f *fakeGitHub)
		want error
	}{
		"401":              {func(f *fakeGitHub) { f.listStatus = 401 }, ErrRefused},
		"unreachable":      {func(f *fakeGitHub) { f.drop = true }, ErrUnavailable},
		"another account":  {func(f *fakeGitHub) { f.installations[0].Account.ID = 1 }, ErrBindingMismatch},
		"another App":      {func(f *fakeGitHub) { f.installations[0].AppID = 1 }, ErrBindingMismatch},
		"permissions wide": {func(f *fakeGitHub) { f.installations[0].Permissions["contents"] = "read" }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := imported(t)
			r.gh.set(func(f *fakeGitHub) { f.keys = append(f.keys, &testKey(t, 1).PublicKey) })
			r.gh.set(c.set)
			_, err := r.bind(req(ScopeRepository, pkcs1(testKey(t, 1)), 11, 12))
			var pe *PermissionsError
			if c.want == nil && !errors.As(err, &pe) || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("Bind = %v, want %v", err, c.want)
			}
			if d := r.store.doc(t, appA); !d.Suspended || d.Generation != 1 {
				t.Errorf("entry generation %d suspended %t, want 1 and suspended", d.Generation, d.Suspended)
			}
			r.gh.set(func(f *fakeGitHub) { f.listStatus, f.drop = 0, false })
			r.gh.set(func(f *fakeGitHub) { f.installations[0].Account.ID, f.installations[0].AppID = acctID, ghAppID })
			r.gh.set(func(f *fakeGitHub) { f.installations[0].Permissions = perms(ScopeRepository) })
			mints := r.gh.mints()
			if _, err := r.issue(appA); !errors.Is(err, ErrSuspended) {
				t.Errorf("Issue while suspended = %v, want ErrSuspended", err)
			}
			if r.gh.mints() != mints {
				t.Error("a token was minted while suspended")
			}
			if _, err := r.bind(req(ScopeRepository, pkcs1(testKey(t, 1)), 11, 12)); err != nil {
				t.Fatalf("the good rotation: %v", err)
			}
			if _, err := r.issue(appA); err != nil {
				t.Errorf("Issue after the good rotation: %v", err)
			}
			r.wantNoLeak()
		})
	}
}

// TC-1223-13: a suspend write that fails refuses the rotation, leaves the
// entry unchanged and not suspended, and calls GitHub not at all.
func TestRotate_SuspendWriteFails_TC1223_13(t *testing.T) {
	for name, e := range map[string]error{
		"sealed":   &secretstore.Error{Op: "write", Kind: secretstore.ErrSealed},
		"conflict": fmt.Errorf("%w: changed", secrets.ErrConflict),
	} {
		t.Run(name, func(t *testing.T) {
			r := imported(t)
			before, _ := r.store.raw(appA)
			calls := len(r.gh.callLog())
			r.store.replaceErr = e
			_, err := r.bind(req(ScopeRepository, pkcs1(testKey(t, 1)), 11))
			if !errors.Is(err, e) {
				t.Errorf("Bind = %v, want %v", err, e)
			}
			after, _ := r.store.raw(appA)
			if string(before) != string(after) || r.store.doc(t, appA).Suspended {
				t.Error("the entry changed")
			}
			if len(r.gh.callLog()) != calls {
				t.Error("GitHub was called")
			}
		})
	}
}

// TC-1223-17: Revoke deletes the entry and logs ghapp.revoked; on an absent
// entry, a gone row or an ungranted tile it succeeds with no app lookup and
// no grant check.
func TestRevoke_TC1223_17(t *testing.T) {
	r := imported(t)
	lookups, checks := r.apps.calls, r.grants.calls
	if err := r.svc.Revoke(context.Background(), "alice", appA); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.store.raw(appA); ok {
		t.Error("the entry is still there")
	}
	if len(r.rec.Matching(slog.LevelInfo, "GitHub App credential revoked")) != 1 {
		t.Error("no ghapp.revoked record")
	}
	for name, set := range map[string]func(){
		"absent":    func() {},
		"row gone":  func() { delete(r.apps.rows, appA) },
		"ungranted": func() { r.grants.g = TileGrants{} },
	} {
		set()
		if err := r.svc.Revoke(context.Background(), "alice", appA); err != nil {
			t.Errorf("%s: Revoke = %v, want success", name, err)
		}
	}
	if r.apps.calls != lookups || r.grants.calls != checks {
		t.Errorf("Revoke looked up the app %d times and checked the grant %d times", r.apps.calls-lookups, r.grants.calls-checks)
	}
	r.store.deleteErr = &secretstore.Error{Op: "delete", Kind: secretstore.ErrSealed}
	if err := r.svc.Revoke(context.Background(), "alice", appA); !errors.Is(err, secretstore.ErrSealed) {
		t.Errorf("a sealed store's delete = %v, want ErrSealed", err)
	}
	if err := r.svc.Revoke(context.Background(), "alice", "not-an-id"); !errors.Is(err, ErrNoApp) {
		t.Errorf("a malformed ID = %v, want ErrNoApp", err)
	}
}

// TC-1223-37 (F-1223-10): a key-less scope update re-verifies with the
// stored key and writes the new IDs at the next generation with the same
// key; it keeps a suspension; a failed check keeps the old scope; with no
// binding it is key_invalid; a personal account cannot move to organization.
func TestScopeUpdate_TC1223_37(t *testing.T) {
	r := imported(t)
	// Generation 2 with [11], as the case's given.
	if _, err := r.bind(req(ScopeRepository, nil, 11)); err != nil {
		t.Fatal(err)
	}
	r.gh.set(func(f *fakeGitHub) { f.usedKey = -1 })
	if _, err := r.bind(req(ScopeRepository, nil, 11, 12)); err != nil {
		t.Fatal(err)
	}
	if r.gh.usedKey != 0 {
		t.Errorf("verified with key %d, want the stored key", r.gh.usedKey)
	}
	d := r.store.doc(t, appA)
	if d.Generation != 3 || !slices.Equal(d.RepositoryIDs, []int64{11, 12}) || string(d.PrivateKey) != string(pkcs1(testKey(t, 0))) {
		t.Errorf("stored %+v, want [11 12] at generation 3 with the same key", d.binding(proto.GitHubScope{}))
	}
	if len(r.rec.Matching(slog.LevelInfo, "GitHub App binding scope updated")) != 2 {
		t.Error("want a ghapp.scope_updated record per update")
	}

	t.Run("a suspension stays", func(t *testing.T) {
		d := r.store.doc(t, appA)
		d.Suspended = true
		r.put(appA, d)
		if _, err := r.bind(req(ScopeRepository, nil, 11)); err != nil {
			t.Fatal(err)
		}
		if !r.store.doc(t, appA).Suspended {
			t.Error("the scope update lifted the suspension")
		}
		resumed := r.store.doc(t, appA)
		resumed.Suspended = false
		r.put(appA, resumed)
	})
	for name, set := range map[string]func(f *fakeGitHub){
		"401":         func(f *fakeGitHub) { f.listStatus = 401 },
		"unreachable": func(f *fakeGitHub) { f.drop = true },
		"permissions": func(f *fakeGitHub) { f.installations[0].Permissions["contents"] = "read" },
	} {
		t.Run(name, func(t *testing.T) {
			before := r.store.doc(t, appA)
			r.gh.set(set)
			defer r.gh.set(func(f *fakeGitHub) {
				f.listStatus, f.drop = 0, false
				f.installations[0].Permissions = perms(ScopeRepository)
			})
			if _, err := r.bind(req(ScopeRepository, nil, 99)); err == nil {
				t.Fatal("the update succeeded")
			}
			after := r.store.doc(t, appA)
			if after.Generation != before.Generation || !slices.Equal(after.RepositoryIDs, before.RepositoryIDs) {
				t.Errorf("the scope changed to %v at %d", after.RepositoryIDs, after.Generation)
			}
		})
	}
	t.Run("no binding", func(t *testing.T) {
		r2 := newRig(t, newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeRepository))
		if _, err := r2.bind(req(ScopeRepository, nil, 11)); !errors.Is(err, ErrKeyInvalid) {
			t.Errorf("Bind = %v, want ErrKeyInvalid", err)
		}
		if r2.store.writeCount() != 0 {
			t.Error("something was stored")
		}
	})
	t.Run("a personal account to organization", func(t *testing.T) {
		gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountUser, ScopeRepository)
		r2 := newRig(t, gh)
		if _, err := r2.bind(req(ScopeRepository, pkcs1(testKey(t, 0)), 11)); err != nil {
			t.Fatal(err)
		}
		if _, err := r2.bind(req(ScopeOrganization, nil)); !errors.Is(err, ErrScopeInvalid) {
			t.Errorf("Bind = %v, want ErrScopeInvalid", err)
		}
		if _, err := r2.bind(req(ScopeRepository, nil)); !errors.Is(err, ErrScopeInvalid) {
			t.Errorf("Bind with no IDs = %v, want ErrScopeInvalid", err)
		}
	})
	r.wantNoLeak()
}

// TC-1223-38 (README decision 2026-12-31): every Bind without the
// acknowledgement is refused before key parsing, any GitHub call or any store
// call; the consent and a success's residualPrivilege point to GitHub's own
// documentation, fixed per scope here, and carry no Rasputin-written list of
// powers.
func TestConsent_TC1223_38(t *testing.T) {
	r := imported(t)
	reads, writes, calls := r.store.reads, r.store.writeCount(), len(r.gh.callLog())
	for name, rq := range map[string]BindRequest{
		"import":       {ClientID: clientID, InstallationID: instID, Scope: ScopeRepository, RepositoryIDs: []int64{1}, PrivateKey: secret.New([]byte("not a key"))},
		"rotation":     {ClientID: clientID, InstallationID: instID, Scope: ScopeRepository, RepositoryIDs: []int64{1}, PrivateKey: secret.New(pkcs1(testKey(t, 1)))},
		"scope update": {ClientID: clientID, InstallationID: instID, Scope: ScopeRepository, RepositoryIDs: []int64{1, 2}},
	} {
		if _, err := r.svc.Bind(context.Background(), "alice", appA, rq); !errors.Is(err, ErrConsentRequired) {
			t.Errorf("%s = %v, want ErrConsentRequired", name, err)
		}
	}
	if r.store.reads != reads || r.store.writeCount() != writes || len(r.gh.callLog()) != calls || r.apps.calls != 1 {
		t.Error("a refused consent reached the store, GitHub or the app lookup")
	}
	want := map[Scope][]string{
		ScopeRepository: {
			"https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-administration",
			"https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-metadata",
			"https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners",
			"https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation",
		},
		ScopeOrganization: {
			"https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#organization-permissions-for-self-hosted-runners",
			"https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-metadata",
			"https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners",
			"https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation",
		},
	}
	for s, urls := range want {
		rp := NewResidualPrivilege(s)
		var got []string
		for _, d := range rp.Docs {
			got = append(got, d.URL)
			if !strings.HasPrefix(d.URL, "https://docs.github.com/") || d.Title == "" {
				t.Errorf("%s: %+v is not a titled docs.github.com link", s, d)
			}
			if !strings.Contains(rp.Message, d.URL) {
				t.Errorf("%s: the message does not carry %s", s, d.URL)
			}
		}
		if !slices.Equal(got, urls) {
			t.Errorf("%s links = %v, want %v", s, got, urls)
		}
		// No Rasputin-written list of powers: the message names none.
		for _, power := range []string{"delete", "collaborator", "deploy key", "visibility", "runner group", "secrets"} {
			if strings.Contains(strings.ToLower(rp.Message), power) {
				t.Errorf("%s: the message describes a power (%q): %s", s, power, rp.Message)
			}
		}
		if !sentence(rp.Message) {
			t.Errorf("%s: %q is not a sentence", s, rp.Message)
		}
	}
	b, err := r.bind(req(ScopeRepository, nil, 11))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(b.ResidualPrivilege.Docs, NewResidualPrivilege(ScopeRepository).Docs) {
		t.Error("a success's residualPrivilege is not the scope's")
	}
	if u := NewResidualPrivilege("enterprise"); len(u.Docs) != 5 {
		t.Errorf("an unknown scope's consent has %d links, want both scopes' five", len(u.Docs))
	}
}

func sentence(s string) bool {
	return s != "" && s[0] >= 'A' && s[0] <= 'Z' && strings.HasSuffix(s, ".")
}

// F-1223-22 (TC-1223-08): repository scope accepts exactly maxRepositories
// distinct positive IDs, refuses one more, and refuses an ID of 0 or below.
func TestCheckScope_Boundaries_F1223_22(t *testing.T) {
	ids := func(n int) []int64 {
		out := make([]int64, n)
		for i := range out {
			out[i] = int64(i + 1)
		}
		return out
	}
	if maxRepositories != 500 {
		t.Fatalf("maxRepositories = %d, want 500", maxRepositories)
	}
	for _, c := range []struct {
		name string
		ids  []int64
		ok   bool
	}{
		{"1 repository", ids(1), true},
		{"500 repositories", ids(500), true},
		{"501 repositories", ids(501), false},
		{"repository ID 0", []int64{0}, false},
		{"repository ID 0 after a good one", []int64{7, 0}, false},
		{"negative repository ID", []int64{-1}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkScope(ScopeRepository, c.ids, 0, 0)
			switch {
			case c.ok && err != nil:
				t.Errorf("checkScope = %v, want accepted", err)
			case !c.ok && !errors.Is(err, ErrScopeInvalid):
				t.Errorf("checkScope = %v, want ErrScopeInvalid", err)
			}
		})
	}
}
