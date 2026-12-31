package secrets_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
)

func gitHubRef(t *testing.T, appID string) secrets.Ref {
	t.Helper()
	r, err := secrets.AppGitHubCredential(appID)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TC-1223-01: the GitHub credential's path, its refusals, and that it never
// equals one of the app's pushed or runtime entries.
func TestAppGitHubCredential_TC1223_01(t *testing.T) {
	r := gitHubRef(t, appX)
	if got, want := r.String(), "apps/"+appX+"/_github-app"; got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
	for _, id := range []string{"", strings.ToLower(appX), "../x", strings.Repeat("A", 25)} {
		got, err := secrets.AppGitHubCredential(id)
		if !errors.Is(err, secrets.ErrInvalidRef) || got != (secrets.Ref{}) {
			t.Errorf("AppGitHubCredential(%q) = %q, %v; want the zero Ref and ErrInvalidRef", id, got, err)
		}
	}
	for _, name := range []string{"github-app", "_github-app", "github"} {
		if a, err := secrets.AppSecret(appX, name); err == nil && (a == r || a.String() == r.String()) {
			t.Errorf("AppSecret(%s) equals the credential", name)
		}
		if a, err := secrets.AppRuntimeSecret(appX, name); err == nil && (a == r || a.String() == r.String()) {
			t.Errorf("AppRuntimeSecret(%s) equals the credential", name)
		}
	}
	if _, err := secretstore.NewKVPath("rasputin-secrets", r.String()); err != nil {
		t.Errorf("the path is not a store path: %v", err)
	}
}

// TC-1223-02: the actor × operation matrix on the credential. The operator
// writes it while the app exists and deletes it always, and never reads; the
// signer only reads; everyone else, and every key operation, is refused, each
// refusal with one WARN secrets.denied record and no value.
func TestGitHubCredential_ActorMatrix_TC1223_02(t *testing.T) {
	ctx := context.Background()
	ref := gitHubRef(t, appX)
	gone := gitHubRef(t, appY)
	repo, _ := mockRepo(t)
	r := newRig(t, repo, fakeApps{nodes: map[string]string{appX: nodeN}})
	op, signer := secrets.OperatorActor("alice"), secrets.GitHubSignerActor()

	if _, err := r.svc.Create(ctx, op, ref, val(sentinel)); err != nil {
		t.Fatalf("operator create: %v", err)
	}
	if _, err := r.svc.Replace(ctx, op, ref, val(sentinel+"2")); err != nil {
		t.Fatalf("operator replace: %v", err)
	}
	if got, err := r.svc.Read(ctx, signer, ref); err != nil || string(got.Value.Reveal()) != sentinel+"2" {
		t.Fatalf("signer read = %v, want the replaced value", err)
	}
	if _, err := r.svc.Create(ctx, op, gone, val(sentinel)); !errors.Is(r.keep(err), secrets.ErrNoSuchApp) {
		t.Errorf("operator create with the app gone = %v, want ErrNoSuchApp", err)
	}
	// Delete needs no app row: the app may be gone, or its tile ungranted.
	if err := r.svc.Delete(ctx, op, gone); err != nil {
		t.Errorf("operator delete with the app gone = %v, want success", err)
	}

	forbidden := []struct {
		name string
		do   func() error
	}{
		{"operator read", func() error { _, err := r.svc.Read(ctx, op, ref); return err }},
		{"operator exists", func() error { _, err := r.svc.Exists(ctx, op, ref); return err }},
		{"signer create", func() error { _, err := r.svc.Create(ctx, signer, ref, val(sentinel)); return err }},
		{"signer replace", func() error { _, err := r.svc.Replace(ctx, signer, ref, val(sentinel)); return err }},
		{"signer delete", func() error { return r.svc.Delete(ctx, signer, ref) }},
		{"signer exists", func() error { _, err := r.svc.Exists(ctx, signer, ref); return err }},
		{"deploy read on its node", func() error { _, err := r.svc.Read(ctx, secrets.DeployActor(appX, nodeN), ref); return err }},
		{"deploy create", func() error {
			_, err := r.svc.Create(ctx, secrets.DeployActor(appX, nodeN), ref, val(sentinel))
			return err
		}},
		{"runtime read", func() error { _, err := r.svc.Read(ctx, secrets.RuntimeActor(appX, nodeN), ref); return err }},
		{"runtime replace", func() error {
			_, err := r.svc.Replace(ctx, secrets.RuntimeActor(appX, nodeN), ref, val(sentinel))
			return err
		}},
		{"check exists", func() error { _, err := r.svc.Exists(ctx, secrets.CheckActor(), ref); return err }},
		{"device read", func() error { _, err := r.svc.Read(ctx, secrets.DeviceActor("radius"), ref); return err }},
		{"operator key create", func() error { return r.svc.CreateKey(ctx, op, ref) }},
		{"operator key destroy", func() error { return r.svc.DestroyKey(ctx, op, ref) }},
		{"signer key encrypt", func() error { _, err := r.svc.Encrypt(ctx, signer, ref, val(sentinel)); return err }},
		{"runtime key decrypt", func() error {
			_, err := r.svc.Decrypt(ctx, secrets.RuntimeActor(appX, nodeN), ref, val(sentinel))
			return err
		}},
	}
	for _, c := range forbidden {
		before := r.repo.callCount()
		denied := len(r.rec.Matching(slog.LevelWarn, "secret access denied"))
		if err := r.keep(c.do()); !errors.Is(err, secrets.ErrForbidden) {
			t.Errorf("%s = %v, want ErrForbidden", c.name, err)
		}
		if r.repo.callCount() != before {
			t.Errorf("%s reached the repository", c.name)
		}
		recs := r.rec.Matching(slog.LevelWarn, "secret access denied")
		if len(recs) != denied+1 {
			t.Errorf("%s wrote %d denied records, want one", c.name, len(recs)-denied)
			continue
		}
		if a := attrs(recs[len(recs)-1]); a["event"] != "secrets.denied" || a["ref"] != ref.String() || a["reason"] == "" {
			t.Errorf("%s: record %v, want secrets.denied naming the ref and a reason", c.name, a)
		}
	}
	r.assertNoSentinel()
}

// TC-1223-03: the signer reaches nothing but a GitHub credential: every
// operation on an app secret, a runtime entry, a device secret or an app key
// is refused before the repository or the key store is called.
func TestGitHubSigner_ReachesNothingElse_TC1223_03(t *testing.T) {
	ctx := context.Background()
	repo, _ := mockRepo(t)
	r := newRig(t, repo, nil)
	signer := secrets.GitHubSignerActor()
	runtime, err := secrets.AppRuntimeSecret(appX, "session")
	if err != nil {
		t.Fatal(err)
	}
	key, err := secrets.AppKey(appX, "k1")
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []secrets.Ref{appRef(t, appX, "db-pass"), runtime, deviceRef(t, "radius", "nas1"), key} {
		for name, do := range map[string]func() error{
			"read":       func() error { _, err := r.svc.Read(ctx, signer, ref); return err },
			"create":     func() error { _, err := r.svc.Create(ctx, signer, ref, val(sentinel)); return err },
			"replace":    func() error { _, err := r.svc.Replace(ctx, signer, ref, val(sentinel)); return err },
			"delete":     func() error { return r.svc.Delete(ctx, signer, ref) },
			"exists":     func() error { _, err := r.svc.Exists(ctx, signer, ref); return err },
			"key.create": func() error { return r.svc.CreateKey(ctx, signer, ref) },
			"key.encrypt": func() error {
				_, err := r.svc.Encrypt(ctx, signer, ref, val(sentinel))
				return err
			},
			"key.decrypt": func() error {
				_, err := r.svc.Decrypt(ctx, signer, ref, val(sentinel))
				return err
			},
			"key.destroy": func() error { return r.svc.DestroyKey(ctx, signer, ref) },
		} {
			if err := r.keep(do()); !errors.Is(err, secrets.ErrForbidden) {
				t.Errorf("signer %s on %s = %v, want ErrForbidden", name, ref, err)
			}
		}
	}
	if n := r.repo.callCount(); n != 0 {
		t.Errorf("the repository was called %d times", n)
	}
	if seen := r.keys.seen(); len(seen) != 0 {
		t.Errorf("the key store was called: %v", seen)
	}
	r.assertNoSentinel()
}
