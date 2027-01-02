package api

// TestRunnerPoolSetup_Functional (TC-1233-39, geekdojo/geekdojo-brain#1233)
// proves the pool page's Connect path, after the deploy drawer's calls that
// TestRunnerPoolSetup_FunctionalDrawer walks first
// (runner_pool_drawer_functional_test.go), through the real routes: the real
// ghapp.Service, the real secrets.Service over secretstore.NewMock, and the
// real GitHub client, against an httptest GitHub built from GitHub's own
// published examples and the captured anonymous 404 body
// (ghapp/testdata/README.md). The steps:
//
//  1. discover, and nothing is stored;
//  2. preview a group selection;
//  3. connect (PUT);
//  4. Status passes;
//  5. the group gains a repository, and Status reports group_widened;
//  6. the keyless discover the console sends on drift lists the new
//     repository with confirmed false;
//  7. confirm (a keyless PUT), and Status passes;
//  8. a public App is refused github_app_public, and no entry is stored;
//  9. no response body or log record holds the key.
//
// It does not prove GitHub's real answers, which the bench case TC-1233-40
// does. It runs in CI with the package's tests; to run it and the drawer
// walk alone:
//
//	go test ./api/internal/api -run TestRunnerPoolSetup_Functional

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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storepolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storesession"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The fixture App: synthetic, known only to the fake.
const (
	suClientID = "Iv23liSETUP1233"
	suInstall  = int64(1233)
	suAccount  = int64(4242)
	suGHApp    = int64(1)
	suToken    = "setup-functional-token-needle-1233"
	suGroup    = int64(7)
	suTile     = "github-runner"
	suAppB     = "01J9ZK3Q0M8X7Y6W5V4T3S2R3B"
)

// suRepo is a private repository of the fixture organization.
func suRepo(id int64, name string) ghapp.Repository {
	r := ghapp.Repository{ID: id, FullName: "octo-org/" + name, Private: true, DefaultBranch: "main"}
	r.Owner.ID = suAccount
	return r
}

// suGitHub is GitHub's App API for the setup path: RS256 under the fixture's
// key, one organization installation granted the organization set, the
// runner groups listing and group built from GitHub's runner-groups-org
// example (its second group, made a private, uninherited group the pool
// accepts), GET /app answering GitHub's integration example, and the
// anonymous lookup answering the captured 404, or the example when public.
type suGitHub struct {
	srv     *httptest.Server
	key     *rsa.PublicKey
	app     []byte
	anon404 []byte
	group   map[string]any

	mu      sync.Mutex
	public  bool
	members []ghapp.Repository
}

func suTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "ghapp", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newSuGitHub(t *testing.T, key *rsa.PublicKey) *suGitHub {
	t.Helper()
	var listing struct {
		Groups []map[string]any `json:"runner_groups"`
	}
	if err := json.Unmarshal(suTestdata(t, "github-example-runner-groups-org.json"), &listing); err != nil || len(listing.Groups) != 3 {
		t.Fatalf("the runner groups example: %v", err)
	}
	g := listing.Groups[1]
	g["id"], g["name"], g["inherited"], g["allows_public_repositories"] = suGroup, "rasputin", false, false
	f := &suGitHub{key: key, app: suTestdata(t, "github-example-integration.json"), anon404: suTestdata(t, "github-app-anonymous-404.json"),
		group: g, members: []ghapp.Repository{suRepo(21, "api"), suRepo(22, "site")}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *suGitHub) set(fn func(*suGitHub)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *suGitHub) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	auth := r.Header.Get("Authorization")
	bearer := strings.TrimPrefix(auth, "Bearer ")
	list := func(key string, items any, n int) {
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": n, key: items})
	}
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apps/"):
		switch {
		case auth != "":
			http.Error(w, "an anonymous lookup carried credentials", http.StatusTeapot)
		case f.public:
			_, _ = w.Write(f.app)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write(f.anon404)
		}
	case strings.HasPrefix(r.URL.Path, "/orgs/") || strings.HasPrefix(r.URL.Path, "/installation/"):
		if bearer != suToken {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/orgs/octo-org/actions/runner-groups":
			list("runner_groups", []map[string]any{f.group}, 1)
		case "/orgs/octo-org/actions/runner-groups/" + strconv.FormatInt(suGroup, 10):
			_ = json.NewEncoder(w).Encode(f.group)
		case "/orgs/octo-org/actions/runner-groups/" + strconv.FormatInt(suGroup, 10) + "/repositories":
			list("repositories", f.members, len(f.members))
		case "/installation/repositories":
			list("repositories", f.members, len(f.members))
		default:
			http.Error(w, "unexpected", http.StatusTeapot)
		}
	default:
		if _, err := jwt.Parse(bearer, func(*jwt.Token) (any, error) { return f.key, nil }, jwt.WithValidMethods([]string{"RS256"}),
			jwt.WithIssuer(suClientID)); err != nil {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/app":
			_, _ = w.Write(f.app)
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations":
			_ = json.NewEncoder(w).Encode([]ghapp.Installation{{ID: suInstall, AppID: suGHApp,
				Account:     ghapp.Account{ID: suAccount, Login: "octo-org", Type: "Organization"},
				Permissions: map[string]string{"organization_self_hosted_runners": "write", "metadata": "read"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/"+strconv.FormatInt(suInstall, 10)+"/access_tokens":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": suToken, "expires_at": time.Now().Add(time.Hour)})
		default:
			http.Error(w, "unexpected", http.StatusTeapot)
		}
	}
}

// suObserver discards the store session's login outcomes.
type suObserver struct{}

func (suObserver) ObserveAudited(context.Context, error) {}

// suAppTargets is secrets.AppTargets over the fixture's apps store.
type suAppTargets struct{ s *apps.Store }

func (a suAppTargets) TargetNode(ctx context.Context, id string) (string, bool, error) {
	app, err := a.s.Get(ctx, id)
	if err != nil || app == nil {
		return "", false, err
	}
	return app.TargetNode, true, nil
}

// suNoSwitch is a secrets.Switch: the path sets no operator secret.
type suNoSwitch struct{}

func (suNoSwitch) MarkSwitched(context.Context) error { return nil }

// suWalk is a functional walk's real services and its calls: the real
// secrets.Service over secretstore.NewMock and the real ghapp.Service over
// grants and the fake GitHub's real client, as main wires them, set on the
// fixture's server. Every answer body is kept for the key search.
type suWalk struct {
	t      *testing.T
	f      *apiFixture
	c      *http.Cookie
	m      *secretstore.Mock
	keyPEM string
	// needle is a slice of the key's base64 body, which no body or log
	// record may hold.
	needle string
	gh     *suGitHub
	bodies []string
}

func newSuWalk(t *testing.T, f *apiFixture, grants ghapp.Grants) *suWalk {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	w := &suWalk{t: t, f: f, c: f.authenticate(t), m: secretstore.NewMock(time.Now), keyPEM: keyPEM,
		needle: strings.Split(keyPEM, "\n")[3], gh: newSuGitHub(t, &k.PublicKey)}
	session := func(cfg storesession.Config) *storesession.Session {
		cfg.Role, cfg.Login, cfg.Observer, cfg.Log = "rasputin-api", w.m, suObserver{}, slog.New(slog.DiscardHandler)
		s, err := storesession.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	repo, err := secrets.NewRepository(session(storesession.Config{Store: w.m}))
	if err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.NewService(secrets.Deps{Repo: repo, Transit: session(storesession.Config{Transit: w.m}),
		Apps: suAppTargets{s: f.appsStore}, Switch: suNoSwitch{}, Log: slog.New(f.logs)})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(w.gh.srv.URL)
	client, err := ghapp.NewGitHub(w.gh.srv.Client(), base)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := ghapp.NewService(ghapp.Deps{Secrets: sec, Apps: f.appsStore, Grants: grants, GitHub: client, Now: time.Now, Log: slog.New(f.logs)})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetPoolCredentials(svc)
	return w
}

// call sends body as JSON and answers the status and body.
func (w *suWalk) call(method, path string, body any) (int, []byte) {
	w.t.Helper()
	raw := ""
	if body != nil {
		b, _ := json.Marshal(body)
		raw = string(b)
	}
	r := w.f.do(w.t, method, path, raw, w.c)
	w.bodies = append(w.bodies, r.Body.String())
	return r.Code, r.Body.Bytes()
}

// stored reports whether app has a GitHub App entry in the store.
func (w *suWalk) stored(app string) bool {
	w.t.Helper()
	p, err := secretstore.NewKVPath(storepolicy.Mount, "apps/"+app+"/_github-app")
	if err != nil {
		w.t.Fatal(err)
	}
	kv, err := w.m.Read(context.Background(), secret.Value{}, p, 0)
	if errors.Is(err, secretstore.ErrNotFound) {
		return false
	}
	if err != nil {
		w.t.Fatal(err)
	}
	kv.Destroy()
	return true
}

// status is app's GitHub App Status.
func (w *suWalk) status(app string) gitHubAppStatus {
	w.t.Helper()
	code, b := w.call(http.MethodGet, "/api/apps/"+app+"/runner-pool/github-app", nil)
	var s gitHubAppStatus
	if err := json.Unmarshal(b, &s); code != http.StatusOK || err != nil {
		w.t.Fatalf("Status %s = %d %s", app, code, b)
	}
	return s
}

// suDiscovery is the part of a discovery the walks assert.
type suDiscovery struct {
	InstallationID int64  `json:"installationId"`
	Scope          string `json:"scope"`
	Found          string `json:"found"`
	RunnerGroups   []struct {
		ID         int64  `json:"id"`
		PrivateFit string `json:"privateFit"`
	} `json:"runnerGroups"`
	Preview *struct {
		Members []struct {
			FullName  string `json:"fullName"`
			Confirmed bool   `json:"confirmed"`
		} `json:"members"`
		PublicRepositories int `json:"publicRepositories"`
	} `json:"preview"`
	PreviewRefusal any `json:"previewRefusal"`
}

// discover posts body to path and answers the discovery, failing on any
// other answer.
func (w *suWalk) discover(path string, body map[string]any) suDiscovery {
	w.t.Helper()
	code, b := w.call(http.MethodPost, path, body)
	var d suDiscovery
	if err := json.Unmarshal(b, &d); code != http.StatusOK || err != nil {
		w.t.Fatalf("discover %s = %d %s", path, code, b)
	}
	return d
}

// refusedPublic reports whether a call answered 422 github_app_public with
// the sentence that says how to make the App private.
func refusedPublic(code int, b []byte) bool {
	var e codedError
	_ = json.Unmarshal(b, &e)
	return code == http.StatusUnprocessableEntity && e.Code == codeGitHubAppPublic && strings.Contains(e.Error, "Make private")
}

// noSecretReached fails the test when a body or log record holds the key or
// the installation token.
func (w *suWalk) noSecretReached(step string) {
	w.t.Helper()
	for _, s := range append(w.bodies, logText(w.f.logs)) {
		if strings.Contains(s, w.needle) || strings.Contains(s, suToken) {
			w.t.Errorf("%s: a secret reached a body or the log: %.200s", step, s)
		}
	}
}

func TestRunnerPoolSetup_Functional(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	w := newSuWalk(t, f, ghapp.NewTileGrants([]string{suTile}))
	gh, keyPEM := w.gh, w.keyPEM
	call, stored, status := w.call, w.stored, w.status
	discover := func(body map[string]any) suDiscovery {
		t.Helper()
		return w.discover(discoverPath, body)
	}
	now := time.Now().UTC()
	for _, id := range []string{opAppID, suAppB} {
		if err := f.appsStore.Create(ctx, &apps.App{ID: id, Name: "runners-" + id[len(id)-1:], ComposeYAML: "services: {}\n",
			TargetNode: "n1", SourceTile: suTile, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}

	ids := map[string]any{"clientId": suClientID, "installationId": suInstall}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range []map[string]any{ids, extra} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	selection := map[string]any{"scope": "organization", "privateRunnerGroupId": suGroup, "scaleSetName": "rp"}

	// 1. Discover, and nothing is stored.
	d := discover(with(map[string]any{"privateKey": keyPEM}))
	if d.Scope != "organization" || d.Found != ghapp.FoundOrganizationWithRunnerGroups || len(d.RunnerGroups) != 1 ||
		d.RunnerGroups[0].ID != suGroup || d.RunnerGroups[0].PrivateFit != "" || d.Preview != nil {
		t.Fatalf("step 1: %+v", d)
	}
	if stored(opAppID) || status(opAppID).Bound {
		t.Fatal("step 1: discovery stored a binding")
	}

	// 2. Preview the group.
	d = discover(with(map[string]any{"privateKey": keyPEM, "scope": "organization", "privateRunnerGroupId": suGroup, "scaleSetName": "rp"}))
	if d.Preview == nil || d.PreviewRefusal != nil || len(d.Preview.Members) != 2 || d.Preview.Members[0].FullName != "octo-org/api" ||
		d.Preview.Members[0].Confirmed || d.Preview.PublicRepositories != 0 {
		t.Fatalf("step 2: %+v", d.Preview)
	}

	// 3. Connect.
	put := with(selection)
	put["privateKey"], put["acknowledgeResidualPrivilege"] = keyPEM, true
	if code, b := call(http.MethodPut, poolPath, put); code != http.StatusOK {
		t.Fatalf("step 3: %d %s", code, b)
	}
	if !stored(opAppID) {
		t.Fatal("step 3: no binding stored")
	}

	// 4. Status passes.
	if s := status(opAppID); !s.Bound || s.Check == nil || !s.Check.OK || s.RunsOn.Private != "rp" {
		t.Fatalf("step 4: %+v", s)
	}

	// 5. The group gains a repository: group_widened.
	gh.set(func(g *suGitHub) { g.members = append(g.members, suRepo(23, "new")) })
	if s := status(opAppID); s.Check == nil || s.Check.OK || s.Check.Code != codeGitHubScopeRefused || s.Check.Reason != ghapp.ReasonGroupWidened || !strings.Contains(s.Check.Message, "octo-org/new") &&
		!strings.Contains(s.Check.Message, "23") {
		t.Fatalf("step 5: %+v", s.Check)
	}

	// 6. The keyless discover on drift names the new repository, unconfirmed.
	d = discover(with(selection))
	confirmed := map[string]bool{}
	if d.Preview != nil {
		for _, mb := range d.Preview.Members {
			confirmed[mb.FullName] = mb.Confirmed
		}
	}
	if c, ok := confirmed["octo-org/new"]; !ok || c || !confirmed["octo-org/api"] || !confirmed["octo-org/site"] {
		t.Fatalf("step 6: %v", confirmed)
	}

	// 7. Confirm with no key, and Status passes.
	confirm := with(selection)
	confirm["acknowledgeResidualPrivilege"] = true
	if code, b := call(http.MethodPut, poolPath, confirm); code != http.StatusOK {
		t.Fatalf("step 7: %d %s", code, b)
	}
	if s := status(opAppID); s.Check == nil || !s.Check.OK {
		t.Fatalf("step 7: %+v", s.Check)
	}

	// 8. A public App is refused, and nothing is stored for it.
	gh.set(func(g *suGitHub) { g.public = true })
	put8 := with(selection)
	put8["privateKey"], put8["acknowledgeResidualPrivilege"] = keyPEM, true
	if code, b := call(http.MethodPut, "/api/apps/"+suAppB+"/runner-pool/github-app", put8); !refusedPublic(code, b) {
		t.Fatalf("step 8: %d %s", code, b)
	}
	if stored(suAppB) || status(suAppB).Bound {
		t.Fatal("step 8: a public App's binding was stored")
	}

	// 9. No body or log record holds the key.
	w.noSecretReached("step 9")
}
