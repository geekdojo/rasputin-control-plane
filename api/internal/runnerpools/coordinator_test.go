package runnerpools

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// ---- A ghapp.Service over the real grant ----

// emptyCredentials holds no GitHub App binding.
type emptyCredentials struct{}

func (emptyCredentials) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	return secrets.Secret{}, secretstore.ErrNotFound
}
func (emptyCredentials) Create(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, errors.New("test: read only")
}
func (emptyCredentials) Replace(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, errors.New("test: read only")
}
func (emptyCredentials) Delete(context.Context, secrets.Actor, secrets.Ref) error { return nil }

// countingGitHub counts the GitHub calls and refuses each, so a Bind that
// passed its grant check stops at GitHub verification.
type countingGitHub struct {
	mu    sync.Mutex
	calls int
}

var errGitHubRefused = errors.New("test: GitHub refused")

func (g *countingGitHub) hit() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
}
func (g *countingGitHub) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}
func (g *countingGitHub) ListInstallations(context.Context, secret.Value) ([]ghapp.Installation, error) {
	g.hit()
	return nil, errGitHubRefused
}
func (g *countingGitHub) CreateToken(context.Context, secret.Value, int64, ghapp.MintBody) (ghapp.Minted, error) {
	g.hit()
	return ghapp.Minted{}, errGitHubRefused
}
func (g *countingGitHub) RunnerGroup(context.Context, secret.Value, string, int64) (ghapp.RunnerGroup, error) {
	g.hit()
	return ghapp.RunnerGroup{}, errGitHubRefused
}
func (g *countingGitHub) RunnerGroupRepositories(context.Context, secret.Value, string, int64) (ghapp.RepositoryList, error) {
	g.hit()
	return ghapp.RepositoryList{}, errGitHubRefused
}
func (g *countingGitHub) InstallationRepositories(context.Context, secret.Value) (ghapp.RepositoryList, error) {
	g.hit()
	return ghapp.RepositoryList{}, errGitHubRefused
}
func (g *countingGitHub) App(context.Context, secret.Value) (ghapp.AppInfo, error) {
	g.hit()
	return ghapp.AppInfo{}, errGitHubRefused
}
func (g *countingGitHub) RunnerGroups(context.Context, secret.Value, string) ([]ghapp.RunnerGroup, error) {
	g.hit()
	return nil, errGitHubRefused
}

func (h *harness) ghapp(gh ghapp.GitHubAPI) *ghapp.Service {
	h.t.Helper()
	s, err := ghapp.NewService(ghapp.Deps{Secrets: emptyCredentials{}, Apps: h.apps, Grants: h.grant, GitHub: gh, Now: time.Now, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		h.t.Fatal(err)
	}
	return s
}

// identity is the app identity as main wires it: no tile listed, the
// runner-pool grant, and the catalog's pending retry.
func (h *harness) identity() apps.AppIdentity {
	h.t.Helper()
	a, err := apps.NewAppIdentity(nil, noIssuer{})
	if err != nil {
		h.t.Fatal(err)
	}
	if a, err = a.WithGrant(h.grant.Granted, h.grant.Held, h.cat.RetryPending); err != nil {
		h.t.Fatal(err)
	}
	return a
}

// issued is whether ghapp.Service.Issue got past the grant: a granted app
// with no binding stored is ErrNotBound, an ungranted one ErrNotGranted.
func issued(t *testing.T, gs *ghapp.Service, a *apps.App) bool {
	t.Helper()
	_, err := gs.Issue(context.Background(), a)
	switch {
	case errors.Is(err, ghapp.ErrNotGranted):
		return false
	case errors.Is(err, ghapp.ErrNotBound):
		return true
	}
	t.Fatalf("Issue = %v, want ErrNotGranted or ErrNotBound", err)
	return false
}

// TC-1228-02: ghapp and the identity follow the grant, after a newer catalog
// and after one that drops T; a custom app, an unrecorded hash and an
// ordinary tile's app are refused by all three.
func TestCoordinator_TC1228_02_GhappAndIdentityFollowTheGrant(t *testing.T) {
	h := newHarness(t, standardFloor())
	gs := h.ghapp(&countingGitHub{})
	id := h.identity()
	app := h.install(poolTileT)
	refused := map[string]*apps.App{
		"custom":     h.installCompose("", app.ComposeYAML, 0),
		"unrecorded": h.installCompose(poolTileT, app.ComposeYAML+"# x\n", 5),
		"ordinary":   h.install("ordinary"),
	}
	check := func(label string) {
		t.Helper()
		if !issued(t, gs, app) || !id.Granted(app) {
			t.Errorf("TC-1228-02 %s: the coordinator is not granted", label)
		}
		for name, a := range refused {
			if issued(t, gs, a) || id.Granted(a) {
				t.Errorf("TC-1228-02 %s: the %s app is granted", label, name)
			}
		}
	}
	check("as installed")
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6"), ordinaryTile("ordinary")))
	check("after T moved on")
	applyCatalog(t, h.cat, catalogOf(7, ordinaryTile("ordinary")))
	check("after T was dropped")
}

// TC-1228-36: installed from v5, not deployed; v6 gives T a new compose; the
// owner's deploy of v5's compose is granted with v5's binding, Issue passes,
// and Capacity answers ok, with no upgrade asked for.
func TestCoordinator_TC1228_36_DeployAfterTheCatalogMovedOn(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	h.pool(app, 1)
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))
	if !h.identity().Granted(app) {
		t.Error("TC-1228-36 the deploy would carry no Relay")
	}
	if b, err := h.grant.Check(ctx, app); err != nil || b.CatalogVersion != 5 {
		t.Errorf("TC-1228-36 Check = %+v, %v; want v5's binding", b, err)
	}
	if !issued(t, h.ghapp(&countingGitHub{}), app) {
		t.Error("TC-1228-36 Issue refused the grant")
	}
	if _, err := h.svc.Capacity(ctx, callerOf(app)); err != nil {
		t.Errorf("TC-1228-36 Capacity = %s", codeOf(err))
	}
	if cur, ok := h.bundleTile(poolTileT); !ok || apps.ComposeHash(cur.Compose) == app.ComposeSHA256 {
		t.Error("TC-1228-36 the fixture's v6 did not change T's compose, so upgradeAvailable would be false")
	}
}

// TC-1228-37: a late revert to a recorded compose is granted with its own
// version's binding; a revert to a block-less version is refused.
func TestCoordinator_TC1228_37_RevertAfterTheCatalogMovedOn(t *testing.T) {
	ctx := context.Background()
	t.Run("revert to a recorded version", func(t *testing.T) {
		h := newHarness(t, standardFloor())
		app := h.install(poolTileT)
		h5 := app.ComposeSHA256
		v6 := poolTile(poolTileT, "v6", "6")
		applyCatalog(t, h.cat, catalogOf(6, v6))
		app = h.upgrade(app, v6.Compose, 6)
		applyCatalog(t, h.cat, catalogOf(7, poolTile(poolTileT, "v7", "7")))
		if err := h.apps.RevertCompose(ctx, app.ID, app.ComposeSHA256, app.PreviousComposeYAML, time.Now()); err != nil {
			t.Fatal(err)
		}
		app = h.app(app.ID)
		if app.ComposeSHA256 != h5 {
			t.Fatalf("the revert left hash %s", app.ComposeSHA256)
		}
		if b, err := h.grant.Check(ctx, app); err != nil || b.CatalogVersion != 5 {
			t.Errorf("TC-1228-37 Check = %+v, %v; want v5's binding", b, err)
		}
		if !h.identity().Granted(app) || !issued(t, h.ghapp(&countingGitHub{}), app) {
			t.Error("TC-1228-37 the revert's push or token is refused")
		}
	})
	t.Run("revert to a block-less version", func(t *testing.T) {
		v4 := ordinaryTile(poolTileT)
		h := newHarness(t, catalogOf(4, v4))
		app := h.install(poolTileT)
		v5 := poolTile(poolTileT, "v5", "5")
		applyCatalog(t, h.cat, catalogOf(5, v5))
		app = h.upgrade(app, v5.Compose, 5)
		h.pool(app, 1)
		if err := h.apps.RevertCompose(ctx, app.ID, app.ComposeSHA256, app.PreviousComposeYAML, time.Now()); err != nil {
			t.Fatal(err)
		}
		app = h.app(app.ID)
		if _, err := h.grant.Check(ctx, app); !errors.Is(err, ErrNotRunnerPool) {
			t.Errorf("TC-1228-37 Check of H4 = %v, want ErrNotRunnerPool", err)
		}
		if issued(t, h.ghapp(&countingGitHub{}), app) {
			t.Error("TC-1228-37 H4 got past the token grant")
		}
		if _, err := h.svc.Capacity(ctx, callerOf(app)); codeOf(err) != proto.RunnerPoolForbidden {
			t.Errorf("TC-1228-37 Capacity = %s, want forbidden", codeOf(err))
		}
	})
}

// TC-1228-38: a redeploy or a container restart of the same version writes no
// row and stays granted.
func TestCoordinator_TC1228_38_RedeployAndRestart(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	p := h.pool(app, 2)
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))
	rows := h.bindingCount()
	id := h.identity()
	// What the push step reads: the pending retry (nothing pending) then the
	// grant.
	h.cat.RetryPending(ctx, poolTileT)
	if !id.Granted(app) {
		t.Error("TC-1228-38 the redeploy would carry no Relay")
	}
	if _, err := h.svc.Capacity(ctx, callerOf(app)); err != nil {
		t.Errorf("TC-1228-38 Capacity after a restart = %s", codeOf(err))
	}
	if _, err := h.svc.Reserve(ctx, callerOf(app), p.ID, p.Generation, "repo:1"); err != nil {
		t.Errorf("TC-1228-38 Reserve after a restart = %s", codeOf(err))
	}
	if !issued(t, h.ghapp(&countingGitHub{}), app) {
		t.Error("TC-1228-38 github.token after a restart is refused")
	}
	if n := h.bindingCount(); n != rows {
		t.Errorf("TC-1228-38 rows %d -> %d: a redeploy or a relay call wrote one", rows, n)
	}
}

// TC-1228-39: a rasputin.db captured before and after the first deploy, put
// in place as the whole database of a fresh api whose catalog has no T, is
// granted with v5's binding.
func TestCoordinator_TC1228_39_RestoredDatabase(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	snapshot := func(name string) string {
		dst := filepath.Join(t.TempDir(), name)
		if _, err := h.store.db.ExecContext(ctx, `VACUUM INTO ?`, dst); err != nil {
			t.Fatal(err)
		}
		return dst
	}
	before := snapshot("before-deploy.db")
	if err := h.apps.RecordStatus(ctx, app.ID, proto.AppStatusRunning, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	after := snapshot("after-deploy.db")
	for name, db := range map[string]string{"before the first deploy": before, "after it": after} {
		t.Run(name, func(t *testing.T) {
			fresh := &harness{t: t, dbPath: filepath.Join(t.TempDir(), "rasputin.db"), stateD: t.TempDir(), log: newLogRec()}
			copyFile(t, db, fresh.dbPath)
			fresh.open(catalogOf(9, ordinaryTile("ordinary")))
			got := fresh.app(app.ID)
			if b, err := fresh.grant.Check(ctx, got); err != nil || b.CatalogVersion != 5 {
				t.Errorf("TC-1228-39 Check = %+v, %v; want v5's binding", b, err)
			}
			if !issued(t, fresh.ghapp(&countingGitHub{}), got) || !fresh.identity().Granted(got) {
				t.Error("TC-1228-39 the restored coordinator is not granted")
			}
		})
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// TC-1228-40: Bind for a never-deployed coordinator passes its grant check and
// reaches GitHub; for a custom app it is refused ErrNotGranted before any
// GitHub call.
func TestCoordinator_TC1228_40_BindBeforeTheFirstDeploy(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	custom := h.installCompose("", "services:\n  x:\n    image: x\n", 0)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	req := func() ghapp.BindRequest {
		return ghapp.BindRequest{ClientID: "Iv1.abc", InstallationID: 1, PrivateKey: secret.New(append([]byte(nil), keyPEM...)),
			Scope: ghapp.ScopeRepository, RepositoryIDs: []int64{1}, ScaleSetName: "pool", AcknowledgeResidualPrivilege: true}
	}
	gh := &countingGitHub{}
	gs := h.ghapp(gh)
	if _, err := gs.Bind(ctx, "owner", custom.ID, req()); !errors.Is(err, ghapp.ErrNotGranted) {
		t.Errorf("TC-1228-40 custom Bind = %v, want ErrNotGranted", err)
	}
	if gh.count() != 0 {
		t.Errorf("TC-1228-40 the custom app reached GitHub %d times", gh.count())
	}
	if _, err := gs.Bind(ctx, "owner", app.ID, req()); errors.Is(err, ghapp.ErrNotGranted) {
		t.Errorf("TC-1228-40 the coordinator's Bind = %v, want past its grant", err)
	}
	if gh.count() == 0 {
		t.Error("TC-1228-40 the coordinator's Bind never reached GitHub verification")
	}
}

// TC-1228-19 (the service half): View's settings, members, grant status and
// its reason, the recorded version, the two statements and the three
// exposures, before and after a newer catalog, for an unrecorded app, a
// pending one, and a granted app with no pool.
func TestView_TC1228_19(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	v, err := h.svc.View(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.PoolID != "" || v.Arch != "" || len(v.Members) != 0 || !v.Grant.Granted || v.Grant.CatalogVersion != 5 || v.Reach.EgressMode != proto.RunnerEgressGitHub {
		t.Errorf("TC-1228-19 no pool: %+v, want the defaults, granted at v5", v)
	}
	h.pool(app, 2)
	v, _ = h.svc.View(ctx, app.ID)
	applyCatalog(t, h.cat, catalogOf(6, poolTile(poolTileT, "v6", "6")))
	after, _ := h.svc.View(ctx, app.ID)
	b1, _ := json.Marshal(v)
	b2, _ := json.Marshal(after)
	if string(b1) != string(b2) {
		t.Errorf("TC-1228-19 the view changed with the catalog:\n%s\n%s", b1, b2)
	}
	if v.Arch != "arm64" || v.MaxRunning != 2 || len(v.Members) != 1 || v.Members[0] != (ViewMember{NodeID: armNodeA, Hostname: armNodeA + ".test", Architecture: "arm64"}) {
		t.Errorf("TC-1228-19 settings %+v", v)
	}
	if len(v.HomeNetworkWarnings) != 2 || len(v.SwitchExposures) != 3 {
		t.Errorf("TC-1228-19 %d warnings, %d exposures", len(v.HomeNetworkWarnings), len(v.SwitchExposures))
	}
	for i, sw := range []string{"home", "mesh", "console"} {
		e := v.SwitchExposures[i]
		if e.Switch != sw || e.Opens == "" || e.DNS != "Turning this switch on also lets a job's DNS lookups reach the host's resolver, so a job can carry data out through DNS." {
			t.Errorf("TC-1228-19 exposure %d = %+v", i, e)
		}
	}
	if !strings.Contains(v.SwitchExposures[2].Opens, "port 443, still behind its sign-in") {
		t.Errorf("TC-1228-19 the console exposure %q", v.SwitchExposures[2].Opens)
	}
	unrec := h.installCompose(poolTileT, "services:\n  y:\n    image: y\n", 6)
	if u, _ := h.svc.View(ctx, unrec.ID); u.Grant.Granted || u.Grant.Reason != reasonNotRecorded {
		t.Errorf("TC-1228-19 unrecorded: %+v", u.Grant)
	}
	failInserts(t, h.store)
	applyCatalog(t, h.cat, catalogOf(7, poolTile(poolTileT, "v7", "7")))
	pend := h.install(poolTileT)
	if p, _ := h.svc.View(ctx, pend.ID); p.Grant.Granted || !strings.Contains(p.Grant.Reason, "catalog v7") || p.Grant.Reason == reasonNotRecorded {
		t.Errorf("TC-1228-19 pending: %+v", p.Grant)
	}
	if _, err := h.svc.View(ctx, "01JZZZZZZZZZZZZZZZZZZZZZZZ"); !errors.Is(err, ErrNoApp) {
		t.Errorf("TC-1228-19 absent app: %v", err)
	}
}
