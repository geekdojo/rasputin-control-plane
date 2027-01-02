package ghapp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

const (
	appA     = "01J9ZK3Q0M8X7Y6W5V4T3S2R1A"
	appB     = "01J9ZK3Q0M8X7Y6W5V4T3S2R1B"
	tileT    = "runner-pool"
	clientID = "Iv23liTESTCLIENT1223"
	instID   = int64(4242)
	acctID   = int64(777)
	ghAppID  = int64(9001)
	// tokenNeedle is the installation token the fake mints.
	tokenNeedle = "ghs_tokenneedle1223tokenneedle1223xyz"
	// bodyNeedle is in every error body the fake sends.
	bodyNeedle = "body-needle-1223-must-not-leak"
)

var (
	keysOnce sync.Once
	keys     [3]*rsa.PrivateKey
)

// testKey is one of three fixed-per-run synthetic RSA-2048 keys.
func testKey(t *testing.T, i int) *rsa.PrivateKey {
	t.Helper()
	keysOnce.Do(func() {
		for j := range keys {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			keys[j] = k
		}
	})
	return keys[i]
}

// pkcs1 and pkcs8 are k's PEM.
func pkcs1(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func pkcs8(t *testing.T, k any) []byte {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
}

func perms(s Scope) map[string]string { return requiredPermissions(s) }

// fakeGitHub is GitHub's App API over httptest: it verifies each JWT against
// the registered public keys, lists installations, and mints tokens.
type fakeGitHub struct {
	t   *testing.T
	srv *httptest.Server

	mu sync.Mutex
	// keys are the public keys a JWT may verify under; usedKey is the index
	// of the one the last JWT verified with, -1 when none.
	keys    []*rsa.PublicKey
	usedKey int
	jwts    []string
	// installations is the list answer.
	installations []Installation
	// listStatus and mintStatus, when not 0, answer with that status and
	// bodyNeedle.
	listStatus, mintStatus int
	// listDelay and mintDelay hold the answer back.
	listDelay, mintDelay time.Duration
	// token and expires are the mint answer.
	token   string
	expires time.Time
	// listExtra is appended to each listed installation's JSON (an unrelated
	// field carrying a needle).
	listExtra string
	calls     []string
	bodies    []string
	// drop closes the connection with no answer.
	drop bool

	// The runner scope (geekdojo/geekdojo-brain#1224). groups are the
	// organization's runner groups by ID (absent answers 404); members are
	// each group's repositories; instRepos is the organization installation's
	// listing (repository scope lists the last mint's repository_ids as
	// private repositories of the account, unless instRepos is set).
	// memberTotal and instTotal override total_count; scopeStatus answers
	// every scope GET with that status; scopeDelay holds them back.
	groups      map[int64]*RunnerGroup
	members     map[int64][]Repository
	instRepos   []Repository
	memberTotal map[int64]int
	instTotal   int
	scopeStatus int
	scopeDelay  time.Duration
	// scopeDrop closes a scope GET's connection with no answer.
	scopeDrop bool
	lastMint  MintBody
	// pages logs each listing GET as path?page=N.
	pages []string

	// The App and its visibility (geekdojo/geekdojo-brain#1233). GET /app
	// answers appBody, GitHub's published integration example unless set.
	// An anonymous GET /apps/{slug} answers 200 when public, otherwise
	// anonStatus, or 404 with the body GitHub answered for a private App;
	// anonDrop closes it with no answer. anonAuth logs the Authorization
	// header of every anonymous request, which must be empty.
	appBody    string
	public     bool
	anonStatus int
	anonDrop   bool
	anonAuth   []string
	// groupsBody, when set, is the runner group listing's answer;
	// groupsTotal overrides its total_count.
	groupsBody  string
	groupsTotal int
}

// The answers GitHub publishes or was measured giving (testdata/README.md).
var (
	exampleIntegration = mustRead("testdata/github-example-integration.json")
	exampleGroups      = mustRead("testdata/github-example-runner-groups-org.json")
	anonymous404       = mustRead("testdata/github-app-anonymous-404.json")
)

func mustRead(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// exampleSlug is the slug of GitHub's integration example.
const exampleSlug = "octoapp"

// serveAnonymous answers GET /apps/{slug}, which carries no credential.
func (f *fakeGitHub) serveAnonymous(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.anonAuth = append(f.anonAuth, r.Header.Get("Authorization"))
	public, status, drop := f.public, f.anonStatus, f.anonDrop
	f.mu.Unlock()
	if r.Header.Get("Authorization") != "" {
		f.t.Errorf("an anonymous request carries Authorization")
		http.Error(w, `{"message":"`+bodyNeedle+`"}`, http.StatusBadRequest)
		return
	}
	if drop {
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		_ = c.Close()
		return
	}
	switch {
	case status != 0:
		http.Error(w, `{"message":"`+bodyNeedle+`"}`, status)
	case public:
		_, _ = io.WriteString(w, exampleIntegration)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, anonymous404)
	}
}

// groupListing is the runner group listing built from GitHub's example: each
// of f.groups in ID order, in the example's item shape, paged by 100.
func (f *fakeGitHub) groupListing(w http.ResponseWriter, r *http.Request) {
	p, _ := strconv.Atoi(r.URL.Query().Get("page"))
	f.pages = append(f.pages, r.URL.Path+"?page="+strconv.Itoa(p))
	if f.groupsBody != "" {
		_, _ = io.WriteString(w, f.groupsBody)
		return
	}
	var shape struct {
		RunnerGroups []map[string]any `json:"runner_groups"`
	}
	if err := json.Unmarshal([]byte(exampleGroups), &shape); err != nil || len(shape.RunnerGroups) == 0 {
		f.t.Fatalf("the runner group example: %v", err)
	}
	ids := slices.Sorted(maps.Keys(f.groups))
	var items []map[string]any
	for _, id := range ids[min((p-1)*100, len(ids)):min(p*100, len(ids))] {
		g := f.groups[id]
		item := maps.Clone(shape.RunnerGroups[1])
		item["id"], item["name"], item["visibility"], item["default"], item["inherited"] = g.ID, g.Name, g.Visibility, g.Default, g.Inherited
		item["allows_public_repositories"], item["restricted_to_workflows"], item["selected_workflows"] =
			g.AllowsPublicRepositories, g.RestrictedToWorkflows, g.SelectedWorkflows
		if g.SelectedWorkflows == nil {
			delete(item, "selected_workflows")
		}
		items = append(items, item)
	}
	total := len(ids)
	if f.groupsTotal != 0 {
		total = f.groupsTotal
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"total_count": total, "runner_groups": items})
}

func newFakeGitHub(t *testing.T, pub ...*rsa.PublicKey) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{t: t, keys: pub, usedKey: -1, token: tokenNeedle, expires: time.Now().Add(time.Hour),
		groups: map[int64]*RunnerGroup{}, members: map[int64][]Repository{}, memberTotal: map[int64]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// installed sets the one installation of account type typ with exactly the
// scope's permissions. For organization scope it also sets a valid private
// group 7 holding private repositories 21 and 22, and a valid public group 9
// holding public repository 31 (acme/site, default branch main), its one
// listed file pinned at refs/heads/main.
func (f *fakeGitHub) installed(typ string, s Scope) *fakeGitHub {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installations = []Installation{{ID: instID, AppID: ghAppID, Account: Account{ID: acctID, Login: "acme", Type: typ}, Permissions: perms(s)}}
	if s == ScopeOrganization {
		f.groups[7] = &RunnerGroup{ID: 7, Name: "pool-private", Visibility: "selected", SelectedWorkflows: []string{}}
		f.members[7] = []Repository{repo(21, "acme/secret-a", true, ""), repo(22, "acme/secret-b", true, "")}
		f.groups[9] = &RunnerGroup{ID: 9, Name: "pool-public", Visibility: "selected", AllowsPublicRepositories: true,
			RestrictedToWorkflows: true, SelectedWorkflows: []string{"acme/site/.github/workflows/ci.yml@refs/heads/main"}}
		f.members[9] = []Repository{repo(31, "acme/site", false, "")}
		f.instRepos = []Repository{repo(21, "acme/secret-a", true, "main"), repo(22, "acme/secret-b", true, "main"),
			repo(31, "acme/site", false, "main")}
	}
	return f
}

// repo is a repository of the bound account.
func repo(id int64, fullName string, private bool, defaultBranch string) Repository {
	r := Repository{ID: id, FullName: fullName, Private: private, DefaultBranch: defaultBranch}
	r.Owner.ID = acctID
	return r
}

// serveScope answers the runner scope GETs, which carry the installation
// token, never a JWT.
func (f *fakeGitHub) serveScope(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	tok, status, delay, drop := f.token, f.scopeStatus, f.scopeDelay, f.scopeDrop
	f.mu.Unlock()
	if drop {
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		_ = c.Close()
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+tok {
		http.Error(w, `{"message":"`+bodyNeedle+`"}`, http.StatusUnauthorized)
		return
	}
	f.wait(r.Context(), delay)
	if status != 0 {
		http.Error(w, `{"message":"`+bodyNeedle+`"}`, status)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "unexpected", http.StatusTeapot)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	page := func(all []Repository, total int, groupListing bool) {
		p, _ := strconv.Atoi(r.URL.Query().Get("page"))
		f.pages = append(f.pages, r.URL.Path+"?page="+strconv.Itoa(p))
		if r.URL.Query().Get("per_page") != "100" || p < 1 {
			f.t.Errorf("listing %s per_page %q page %q", r.URL.Path, r.URL.Query().Get("per_page"), r.URL.Query().Get("page"))
		}
		lo, hi := min((p-1)*100, len(all)), min(p*100, len(all))
		var out []map[string]any
		for _, x := range all[lo:hi] {
			m := map[string]any{"id": x.ID, "full_name": x.FullName, "private": x.Private, "owner": map[string]any{"id": x.Owner.ID}}
			// The group listing answers default_branch null (live read,
			// 2026-12-31); the installation listing a branch, or "" here.
			if groupListing {
				m["default_branch"] = nil
			} else {
				m["default_branch"] = x.DefaultBranch
			}
			out = append(out, m)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": total, "repositories": out})
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/installation/repositories":
		all := f.instRepos
		if all == nil {
			for _, id := range f.lastMint.RepositoryIDs {
				all = append(all, repo(id, "acme/r"+strconv.FormatInt(id, 10), true, "main"))
			}
		}
		total := len(all)
		if f.instTotal != 0 {
			total = f.instTotal
		}
		page(all, total, false)
	case len(parts) == 4 && parts[0] == "orgs" && parts[2] == "actions" && parts[3] == "runner-groups":
		f.groupListing(w, r)
	case len(parts) >= 5 && parts[0] == "orgs" && parts[2] == "actions" && parts[3] == "runner-groups":
		id, _ := strconv.ParseInt(parts[4], 10, 64)
		g, ok := f.groups[id]
		if !ok || g == nil {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		if len(parts) == 5 {
			_ = json.NewEncoder(w).Encode(g)
			return
		}
		total := len(f.members[id])
		if n, ok := f.memberTotal[id]; ok {
			total = n
		}
		page(f.members[id], total, true)
	default:
		http.Error(w, "unexpected", http.StatusTeapot)
	}
}

func (f *fakeGitHub) set(fn func(f *fakeGitHub)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	f.bodies = append(f.bodies, string(body))
	if strings.HasPrefix(r.URL.Path, "/orgs/") || strings.HasPrefix(r.URL.Path, "/installation/") {
		f.mu.Unlock()
		w.Header().Set("X-GitHub-Request-Id", "REQ-1224")
		f.serveScope(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/apps/") {
		f.mu.Unlock()
		f.serveAnonymous(w, r)
		return
	}
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.jwts = append(f.jwts, raw)
	f.usedKey = -1
	for i, k := range f.keys {
		if _, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return k, nil }, jwt.WithValidMethods([]string{"RS256"})); err == nil {
			f.usedKey = i
			break
		}
	}
	verified := f.usedKey >= 0
	listStatus, mintStatus, listDelay, mintDelay := f.listStatus, f.mintStatus, f.listDelay, f.mintDelay
	insts, token, expires, extra, drop, appBody := f.installations, f.token, f.expires, f.listExtra, f.drop, f.appBody
	f.mu.Unlock()

	w.Header().Set("X-GitHub-Request-Id", "REQ-1223")
	if drop {
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		_ = c.Close()
		return
	}
	if !verified {
		http.Error(w, `{"message":"`+bodyNeedle+`"}`, http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/app":
		if appBody == "" {
			appBody = exampleIntegration
		}
		_, _ = io.WriteString(w, appBody)
	case r.Method == http.MethodGet && r.URL.Path == "/app/installations":
		if r.URL.Query().Get("per_page") != "2" {
			f.t.Errorf("list per_page = %q", r.URL.Query().Get("per_page"))
		}
		f.wait(r.Context(), listDelay)
		if listStatus != 0 {
			http.Error(w, `{"message":"`+bodyNeedle+`"}`, listStatus)
			return
		}
		var parts []string
		for _, in := range insts {
			b, _ := json.Marshal(in)
			if extra != "" {
				b = append(b[:len(b)-1], []byte(","+extra+"}")...)
			}
			parts = append(parts, string(b))
		}
		_, _ = io.WriteString(w, "["+strings.Join(parts, ",")+"]")
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/app/installations/") && strings.HasSuffix(r.URL.Path, "/access_tokens"):
		f.wait(r.Context(), mintDelay)
		if mintStatus != 0 {
			http.Error(w, `{"message":"`+bodyNeedle+`"}`, mintStatus)
			return
		}
		var mb MintBody
		_ = json.Unmarshal(body, &mb)
		f.mu.Lock()
		f.lastMint = mb
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "expires_at": expires})
	default:
		http.Error(w, "unexpected", http.StatusTeapot)
	}
}

func (f *fakeGitHub) wait(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (f *fakeGitHub) callLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeGitHub) mints() int {
	n := 0
	for _, c := range f.callLog() {
		if strings.HasSuffix(c, "/access_tokens") {
			n++
		}
	}
	return n
}

func (f *fakeGitHub) client(t *testing.T) *GitHub {
	t.Helper()
	u, _ := url.Parse(f.srv.URL)
	g, err := NewGitHub(f.srv.Client(), u)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// write is one store write the fake saw: the decoded document.
type write struct {
	op  string
	doc document
}

// fakeStore is the credential store: one entry per Ref, holding the actor
// rules the real secrets service enforces (operator writes, signer reads),
// recording each write and answering the errors a test sets.
type fakeStore struct {
	t       *testing.T
	mu      sync.Mutex
	entries map[string][]byte
	version map[string]int
	writes  []write
	reads   int
	// readErr, createErr, replaceErr, deleteErr answer the next calls.
	readErr, createErr, replaceErr, deleteErr error
	// replaceErrAt, when > 0, fails only the replace with that ordinal.
	replaceErrAt int
	replaces     int
	values       []string
}

func newFakeStore(t *testing.T) *fakeStore {
	return &fakeStore{t: t, entries: map[string][]byte{}, version: map[string]int{}}
}

func (f *fakeStore) Read(_ context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if a != secrets.GitHubSignerActor() {
		return secrets.Secret{}, secrets.ErrForbidden
	}
	if f.readErr != nil {
		return secrets.Secret{}, f.readErr
	}
	b, ok := f.entries[r.String()]
	if !ok {
		return secrets.Secret{}, fmt.Errorf("read: %w", secretstore.ErrNotFound)
	}
	return secrets.Secret{Value: secret.New(b), Version: f.version[r.String()]}, nil
}

func (f *fakeStore) Create(_ context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a == secrets.GitHubSignerActor() || a == (secrets.Actor{}) {
		return 0, secrets.ErrForbidden
	}
	if f.createErr != nil {
		return 0, f.createErr
	}
	if _, ok := f.entries[r.String()]; ok {
		return 0, secrets.ErrExists
	}
	return f.put("create", r, v), nil
}

func (f *fakeStore) Replace(_ context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a == secrets.GitHubSignerActor() || a == (secrets.Actor{}) {
		return 0, secrets.ErrForbidden
	}
	f.replaces++
	if f.replaceErr != nil && (f.replaceErrAt == 0 || f.replaceErrAt == f.replaces) {
		return 0, f.replaceErr
	}
	if _, ok := f.entries[r.String()]; !ok {
		return 0, secretstore.ErrNotFound
	}
	return f.put("replace", r, v), nil
}

func (f *fakeStore) Delete(_ context.Context, a secrets.Actor, r secrets.Ref) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a == secrets.GitHubSignerActor() || a == (secrets.Actor{}) {
		return secrets.ErrForbidden
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.entries, r.String())
	f.writes = append(f.writes, write{op: "delete"})
	return nil
}

func (f *fakeStore) put(op string, r secrets.Ref, v secret.Value) int {
	b := append([]byte(nil), v.Reveal()...)
	f.entries[r.String()] = b
	f.version[r.String()]++
	f.values = append(f.values, string(b))
	var d document
	if err := json.Unmarshal(b, &d); err != nil {
		f.t.Errorf("a write is not a document: %v", err)
	}
	f.writes = append(f.writes, write{op: op, doc: d})
	return f.version[r.String()]
}

// raw is the entry's bytes for app, and whether it is there.
func (f *fakeStore) raw(app string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.entries["apps/"+app+"/_github-app"]
	return append([]byte(nil), b...), ok
}

// doc is the stored document for app.
func (f *fakeStore) doc(t *testing.T, app string) document {
	t.Helper()
	b, ok := f.raw(app)
	if !ok {
		t.Fatalf("no entry for %s", app)
	}
	d, err := decodeDocument(secret.New(b))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (f *fakeStore) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

// fakeApps is the apps lookup: rows by ID, or err; calls counts lookups.
type fakeApps struct {
	mu    sync.Mutex
	rows  map[string]*apps.App
	err   error
	calls int
}

func (f *fakeApps) Get(_ context.Context, id string) (*apps.App, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.rows[id], nil
}

// countingGrants counts grant checks over a TileGrants.
type countingGrants struct {
	mu    sync.Mutex
	g     TileGrants
	calls int
}

func (c *countingGrants) Granted(a *apps.App) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return c.g.Granted(a)
}

func (c *countingGrants) GrantsTile(id string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return c.g.GrantsTile(id)
}

// rig is a Service over the fakes, app A granted (tile T) and app B ungranted.
type rig struct {
	t      *testing.T
	svc    *Service
	store  *fakeStore
	gh     *fakeGitHub
	apps   *fakeApps
	grants *countingGrants
	rec    *logkittest.Recorder
	now    time.Time
	errs   []error
}

func newRig(t *testing.T, gh *fakeGitHub) *rig {
	t.Helper()
	return newRigWith(t, gh, false)
}

// newRigWith is newRig with the public-repository release switch set to
// public.
func newRigWith(t *testing.T, gh *fakeGitHub, public bool) *rig {
	t.Helper()
	log, rec := logkittest.New()
	r := &rig{t: t, store: newFakeStore(t), gh: gh, rec: rec, now: time.Now(),
		apps: &fakeApps{rows: map[string]*apps.App{
			appA: {ID: appA, SourceTile: tileT, TargetNode: "n1"},
			appB: {ID: appB, SourceTile: "other", TargetNode: "n1"},
		}},
		grants: &countingGrants{g: NewTileGrants([]string{tileT})},
	}
	svc, err := NewService(Deps{Secrets: r.store, Apps: r.apps, Grants: r.grants, GitHub: gh.client(t),
		Now: func() time.Time { return r.now }, Log: log, PublicRepositories: public})
	if err != nil {
		t.Fatal(err)
	}
	r.svc = svc
	return r
}

func (r *rig) keep(err error) error {
	if err != nil {
		r.errs = append(r.errs, err)
	}
	return err
}

// req is an acknowledged request for scope s with key (nil for none), named
// rp. An organization request binds the private group 7.
func req(s Scope, key []byte, ids ...int64) BindRequest {
	r := BindRequest{ClientID: clientID, InstallationID: instID, Scope: s, RepositoryIDs: ids, ScaleSetName: "rp", AcknowledgeResidualPrivilege: true}
	if s == ScopeOrganization {
		r.PrivateRunnerGroupID = 7
	}
	if key != nil {
		r.PrivateKey = secret.New(key)
	}
	return r
}

func (r *rig) bind(b BindRequest) (Binding, error) {
	got, err := r.svc.Bind(context.Background(), "alice", appA, b)
	return got, r.keep(err)
}

func (r *rig) issue(app string) (secret.Value, error) {
	v, err := r.svc.Issue(context.Background(), r.apps.rows[app])
	return v.Reply, r.keep(err)
}

// issued is Issue's whole answer.
func (r *rig) issued(app string) (Issued, error) {
	v, err := r.svc.Issue(context.Background(), r.apps.rows[app])
	return v, r.keep(err)
}

// imported is a rig with A bound at repository scope over key 0 and [11, 12].
func imported(t *testing.T) *rig {
	t.Helper()
	gh := newFakeGitHub(t, &testKey(t, 0).PublicKey).installed(accountOrganization, ScopeRepository)
	r := newRig(t, gh)
	if _, err := r.bind(req(ScopeRepository, pkcs1(testKey(t, 0)), 11, 12)); err != nil {
		t.Fatalf("import: %v", err)
	}
	return r
}

// put stores d for app directly, as an earlier release would have.
func (r *rig) put(app string, d document) {
	r.t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		r.t.Fatal(err)
	}
	r.store.mu.Lock()
	r.store.entries["apps/"+app+"/_github-app"] = b
	r.store.version["apps/"+app+"/_github-app"]++
	r.store.mu.Unlock()
}

// wantNoLeak is TC-1223-16's scan: no 24-character slice of any key's
// components, no JWT the fake saw, the token, or the fake's body needle in
// the log, the errors, or the errors' fields and LogAttrs. A planted needle
// proves the scan finds what it looks for.
func (r *rig) wantNoLeak(extra ...string) {
	r.t.Helper()
	var hay strings.Builder
	hay.WriteString(r.rec.Text())
	for _, err := range r.errs {
		hay.WriteString(err.Error())
		var ge *GitHubError
		if errors.As(err, &ge) {
			fmt.Fprintf(&hay, "%v %v %v", ge.Op, ge.RequestID, ge.LogAttrs())
		}
		var pe *PermissionsError
		if errors.As(err, &pe) {
			fmt.Fprintf(&hay, "%v %v %v %s", pe.Required, pe.Differing, pe.LogAttrs(), pe.Sentence())
		}
	}
	text := hay.String()
	needles := append([]string{tokenNeedle, bodyNeedle}, extra...)
	for _, k := range keys {
		if k == nil {
			continue
		}
		for _, n := range []string{k.D.String(), k.Primes[0].String(), k.Primes[1].String(),
			string(pkcs1(k))[40:]} {
			if len(n) >= 24 {
				for i := 0; i+24 <= len(n); i += 24 {
					needles = append(needles, n[i:i+24])
				}
			}
		}
	}
	r.gh.mu.Lock()
	for _, j := range r.gh.jwts {
		if len(j) >= 24 {
			needles = append(needles, j[len(j)-24:])
		}
	}
	r.gh.mu.Unlock()
	if hits := leaks(text, needles); len(hits) > 0 {
		r.t.Errorf("a secret reached the log or an error: %q", hits)
	}
	// Positive control: the same scan finds a planted key slice, JWT tail
	// and token.
	planted := needles[len(needles)-1]
	if len(leaks(text+" "+planted+" "+tokenNeedle, needles)) < 2 {
		r.t.Error("the scan cannot find a planted needle")
	}
}

// leaks is every needle in text.
func leaks(text string, needles []string) []string {
	var hits []string
	for _, n := range needles {
		if strings.Contains(text, n) {
			hits = append(hits, n)
		}
	}
	return hits
}

// discard is a logger for constructors that need one.
func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }
