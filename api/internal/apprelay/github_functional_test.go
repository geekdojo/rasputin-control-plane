package apprelay_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The fixture GitHub App (geekdojo/geekdojo-brain#1223): synthetic, in
// memory, and known only to the fake.
const (
	fnClientID = "Iv23liFUNCTIONAL1223"
	fnInstall  = int64(5150)
	fnAccount  = int64(8080)
	fnGHApp    = int64(31337)
	fnToken    = "ghs_functionaltokenneedle1223abcdefghij"
	fnAppC     = "01J9ZK3Q0M8X7Y6W5V4T3S2R1C"
)

// The App's answers, from ghapp's testdata (cited in its README.md).
var (
	fnAppExample   = fnTestdata("github-example-integration.json")
	fnAnonymous404 = fnTestdata("github-app-anonymous-404.json")
)

func fnTestdata(name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "ghapp", "testdata", name))
	if err != nil {
		panic(err)
	}
	return b
}

// fnGitHub is GitHub's App API for the rig: RS256 under the registered
// public keys, one installation with the repository set, and a minted token.
// The runner scope reads (geekdojo/geekdojo-brain#1224) carry the minted
// token: an organization's runner groups and their members, and the
// installation's repositories (for repository scope, the last mint's
// repositories, private, unless instRepos is set).
type fnGitHub struct {
	srv       *httptest.Server
	mu        sync.Mutex
	keys      []*rsa.PublicKey
	perms     map[string]string
	calls     []string
	body      []string
	jwts      []string
	bad       int
	groups    map[int64]*ghapp.RunnerGroup
	members   map[int64][]ghapp.Repository
	instRepos []ghapp.Repository
	lastMint  []int64
}

func newFnGitHub(t *testing.T) *fnGitHub {
	t.Helper()
	f := &fnGitHub{perms: map[string]string{"administration": "write", "metadata": "read"},
		groups: map[int64]*ghapp.RunnerGroup{}, members: map[int64][]ghapp.Repository{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fnGitHub) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	f.body = append(f.body, string(b))
	if strings.HasPrefix(r.URL.Path, "/orgs/") || strings.HasPrefix(r.URL.Path, "/installation/") {
		defer f.mu.Unlock()
		f.serveScope(w, r, raw)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/apps/") {
		// The anonymous App lookup (geekdojo/geekdojo-brain#1233): the
		// fixture App is private, so it answers GitHub's captured 404 body
		// for a private App (ghapp/testdata/README.md).
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected", http.StatusTeapot)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(fnAnonymous404)
		return
	}
	f.jwts = append(f.jwts, raw)
	ok := false
	for _, k := range f.keys {
		if _, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return k, nil }, jwt.WithValidMethods([]string{"RS256"}),
			jwt.WithIssuer(fnClientID)); err == nil {
			ok = true
		}
	}
	if !ok {
		f.bad++
	}
	perms := map[string]string{}
	for k, v := range f.perms {
		perms[k] = v
	}
	f.mu.Unlock()
	if !ok {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/app":
		// GitHub's published example for GET /app (ghapp/testdata/README.md).
		_, _ = w.Write(fnAppExample)
	case r.Method == http.MethodGet && r.URL.Path == "/app/installations":
		_ = json.NewEncoder(w).Encode([]ghapp.Installation{{ID: fnInstall, AppID: fnGHApp,
			Account: ghapp.Account{ID: fnAccount, Login: "acme", Type: "Organization"}, Permissions: perms}})
	case r.Method == http.MethodPost && r.URL.Path == "/app/installations/5150/access_tokens":
		var mb struct {
			RepositoryIDs []int64 `json:"repository_ids"`
		}
		_ = json.Unmarshal(b, &mb)
		f.mu.Lock()
		f.lastMint = mb.RepositoryIDs
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": fnToken, "expires_at": time.Now().Add(time.Hour)})
	default:
		http.Error(w, "unexpected", http.StatusTeapot)
	}
}

// fnRepo is a repository of the fixture account.
func fnRepo(id int64, fullName string, private bool, branch string) ghapp.Repository {
	r := ghapp.Repository{ID: id, FullName: fullName, Private: private, DefaultBranch: branch}
	r.Owner.ID = fnAccount
	return r
}

// serveScope answers a runner scope GET under f.mu; bearer must be the
// minted token.
func (f *fnGitHub) serveScope(w http.ResponseWriter, r *http.Request, bearer string) {
	if bearer != fnToken {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "unexpected", http.StatusTeapot)
		return
	}
	list := func(all []ghapp.Repository) {
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(all), "repositories": all})
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/installation/repositories":
		all := f.instRepos
		if all == nil {
			for _, id := range f.lastMint {
				all = append(all, fnRepo(id, "acme/r"+strconv.FormatInt(id, 10), true, "main"))
			}
		}
		list(all)
	case len(parts) >= 5 && parts[0] == "orgs" && parts[1] == "acme" && parts[3] == "runner-groups":
		id, _ := strconv.ParseInt(parts[4], 10, 64)
		g, ok := f.groups[id]
		switch {
		case !ok:
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		case len(parts) == 5:
			_ = json.NewEncoder(w).Encode(g)
		default:
			list(f.members[id])
		}
	default:
		http.Error(w, "unexpected", http.StatusTeapot)
	}
}

func (f *fnGitHub) set(fn func(f *fnGitHub)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fnGitHub) log() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...), append([]string(nil), f.body...)
}

func fnKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// TC-1223-27 to -32 and -41: the GitHub token operation end to end, on the
// relay rig: the real store under the shipped rasputin-api policy, the real
// secrets service, the bus enforcing the auth callout, and the pool
// credential service over a fake GitHub that checks RS256 under the fixture
// App's public key. Documented in docs/testing-app-relay.md.
func TestAppRelay_GitHubTokenAgainstTheRealStore(t *testing.T) {
	rg, ok := newRelayRig(t, previousRelease(t), nil)
	if !ok {
		return
	}
	ctx, gh := rg.ctx, rg.gh
	k0, pem0 := fnKey(t)
	k1, pem1 := fnKey(t)
	gh.set(func(f *fnGitHub) { f.keys = []*rsa.PublicKey{&k0.PublicKey} })
	token := proto.AppSecretCall{AppID: fnAppA, Op: proto.AppGitHubTokenOp}
	bind := func(key []byte, ids ...int64) (ghapp.Binding, error) {
		rq := ghapp.BindRequest{ClientID: fnClientID, InstallationID: fnInstall, Scope: ghapp.ScopeRepository,
			RepositoryIDs: ids, ScaleSetName: "rp", AcknowledgeResidualPrivilege: true}
		if key != nil {
			rq.PrivateKey = secret.New(key)
		}
		return rg.pool.Bind(ctx, "alice", fnAppA, rq)
	}
	credPath := func(app string) secretstore.KVPath {
		r, err := secrets.AppGitHubCredential(app)
		if err != nil {
			t.Fatal(err)
		}
		p, err := secretstore.NewKVPath(storepolicy.Mount, r.String())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	var replies []proto.AppSecretReply
	callAs := func(c proto.AppSecretCall, node string) proto.AppSecretReply {
		t.Helper()
		nc := rg.ncN
		if node == fnNodeM {
			nc = rg.ncM
		}
		r := rg.call(t, nc, node, c)
		replies = append(replies, r)
		return r
	}

	t.Run("TC-1223-27 import and token", func(t *testing.T) {
		b, err := bind(pem0, 11)
		if err != nil {
			t.Fatalf("import: %v", err)
		}
		if b.Account.ID != fnAccount || b.Generation != 1 || b.GitHubAppID != fnGHApp {
			t.Errorf("binding %+v", b)
		}
		from, _ := gh.log()
		r := callAs(token, fnNodeN)
		if r.Code != proto.AppSecretOK {
			t.Fatalf("token call = %+v", r)
		}
		var tok proto.GitHubToken
		if err := json.Unmarshal([]byte(r.Value), &tok); err != nil || tok.Token != fnToken || tok.InstallationID != fnInstall {
			t.Errorf("reply value %v, %v", tok.InstallationID, err)
		}
		calls, bodies := gh.log()
		calls, bodies = calls[len(from):], bodies[len(from):]
		if len(calls) != 3 || calls[0] != "GET /app/installations" || calls[1] != "POST /app/installations/5150/access_tokens" ||
			calls[2] != "GET /installation/repositories" {
			t.Errorf("GitHub saw %v, want the list, the mint, then the scope check (geekdojo/geekdojo-brain#1224)", calls)
		}
		if len(bodies) == 3 && bodies[1] != `{"repository_ids":[11],"permissions":{"administration":"write","metadata":"read"}}` {
			t.Errorf("mint body %s", bodies[1])
		}
		if gh.bad != 0 {
			t.Errorf("%d JWTs did not verify", gh.bad)
		}
	})

	t.Run("TC-1223-28 foreign app and forged identity", func(t *testing.T) {
		now := time.Now().UTC()
		if err := rg.appStore.Create(ctx, &apps.App{ID: fnAppC, Name: "app-c", ComposeYAML: "services: {}\n", TargetNode: fnNodeN,
			SourceTile: fnTileRelayOnly, LastStatus: proto.AppStatusRunning, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name string
			call proto.AppSecretCall
			node string
			code string
		}{
			{"B, granted and unbound", proto.AppSecretCall{AppID: fnAppB, Op: proto.AppGitHubTokenOp}, fnNodeM, proto.AppSecretNotFound},
			{"C, a relay identity only", proto.AppSecretCall{AppID: fnAppC, Op: proto.AppGitHubTokenOp}, fnNodeN, proto.AppSecretForbidden},
			{"N as B", proto.AppSecretCall{AppID: fnAppB, Op: proto.AppGitHubTokenOp}, fnNodeN, proto.AppSecretForbidden},
		} {
			if r := callAs(c.call, c.node); r.Code != c.code || strings.Contains(r.Value+r.Message, fnToken) {
				t.Errorf("%s = %+v, want %s and no token", c.name, r, c.code)
			}
		}
		raw := []byte(`{"appId":"` + fnAppA + `","op":"github.token","claims":{"iss":"x"}}`)
		if r := rawCall(t, rg, raw); r.Code != proto.AppSecretInvalid || r.Value != "" {
			t.Errorf("a call carrying claims = %+v, want invalid", r)
		}
	})

	t.Run("TC-1223-29 nobody reads the key back", func(t *testing.T) {
		for _, name := range []string{"_github-app", "../_github-app"} {
			if r := callAs(proto.AppSecretCall{AppID: fnAppA, Op: proto.AppSecretRead, Name: name}, fnNodeN); r.Code != proto.AppSecretInvalid || r.Value != "" {
				t.Errorf("a runtime read of %s = %+v, want invalid", name, r)
			}
		}
		ref, _ := secrets.AppGitHubCredential(fnAppA)
		for name, a := range map[string]secrets.Actor{"operator": secrets.OperatorActor("alice"), "deploy": secrets.DeployActor(fnAppA, fnNodeN)} {
			if got, err := rg.svc.Read(ctx, a, ref); !errors.Is(err, secrets.ErrForbidden) || got.Value.Len() != 0 {
				t.Errorf("%s read = %v, want ErrForbidden", name, err)
			}
		}
	})

	t.Run("TC-1223-41 the permissions recheck before each token", func(t *testing.T) {
		gh.set(func(f *fnGitHub) { f.perms["contents"] = "read" })
		before, _ := gh.log()
		if r := callAs(token, fnNodeN); r.Code != proto.AppSecretUnavailable || !strings.Contains(r.Message, "contents: read") {
			t.Errorf("widened = %+v, want unavailable naming contents", r)
		}
		after, _ := gh.log()
		for _, c := range after[len(before):] {
			if strings.HasSuffix(c, "/access_tokens") {
				t.Error("a token was minted against widened permissions")
			}
		}
		gh.set(func(f *fnGitHub) { delete(f.perms, "contents") })
		if r := callAs(token, fnNodeN); r.Code != proto.AppSecretOK {
			t.Errorf("restored = %+v, want ok", r)
		}
	})

	t.Run("TC-1223-30 rotation on the real store", func(t *testing.T) {
		// Another App's key: GitHub refuses it, and the binding stays suspended.
		if _, err := bind(pem1, 11); !errors.Is(err, ghapp.ErrRefused) {
			t.Fatalf("rotation with another App's key = %v, want ErrRefused", err)
		}
		if r := callAs(token, fnNodeN); r.Code != proto.AppSecretUnavailable {
			t.Errorf("token while suspended = %+v, want unavailable", r)
		}
		// The App's new key, registered on GitHub: generation 2, and the old
		// key no longer verifies.
		gh.set(func(f *fnGitHub) { f.keys = []*rsa.PublicKey{&k0.PublicKey, &k1.PublicKey} })
		b, err := bind(pem1, 11)
		if err != nil || b.Generation != 2 || b.Suspended {
			t.Fatalf("good rotation = %+v, %v", b, err)
		}
		gh.set(func(f *fnGitHub) { f.keys = []*rsa.PublicKey{&k1.PublicKey} })
		bad := gh.bad
		if r := callAs(token, fnNodeN); r.Code != proto.AppSecretOK || gh.bad != bad {
			t.Errorf("token after rotation = %+v (bad JWTs %d), want ok under the new key", r, gh.bad-bad)
		}
		old, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{Issuer: fnClientID,
			IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}).SignedString(k0)
		req, _ := http.NewRequest(http.MethodGet, gh.srv.URL+"/app/installations", nil)
		req.Header.Set("Authorization", "Bearer "+old)
		resp, err := gh.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("a JWT under the old key = %d, want 401", resp.StatusCode)
		}
		v, err := rg.sess.Read(ctx, credPath(fnAppA), 0)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			Generation int  `json:"generation"`
			Suspended  bool `json:"suspended"`
		}
		_ = json.Unmarshal(v.Data["value"].Reveal(), &d)
		v.Destroy()
		if d.Generation != 2 || d.Suspended {
			t.Errorf("raw entry generation %d suspended %t, want 2 and resumed", d.Generation, d.Suspended)
		}
	})

	t.Run("TC-1223-31 key deletion on the real store", func(t *testing.T) {
		if err := rg.pool.Revoke(ctx, "alice", fnAppA); err != nil {
			t.Fatal(err)
		}
		if _, err := rg.sess.Versions(ctx, credPath(fnAppA)); !errors.Is(err, secretstore.ErrNotFound) {
			t.Errorf("metadata read after revoke = %v, want not found", err)
		}
		if r := callAs(token, fnNodeN); r.Code != proto.AppSecretNotFound {
			t.Errorf("token after revoke = %+v, want not_found", r)
		}
		if _, err := bind(pem1, 11); err != nil {
			t.Fatalf("re-import: %v", err)
		}
	})

	t.Run("TC-1223-32 sealed store; no leaks anywhere", func(t *testing.T) {
		if err := rg.store.RestartSealed(ctx); err != nil {
			t.Fatal(err)
		}
		if r := callAs(token, fnNodeN); r.Code != proto.AppSecretUnavailable {
			t.Errorf("token with the store sealed = %+v, want unavailable", r)
		}
		if _, err := rg.pool.Bind(ctx, "alice", fnAppB, ghapp.BindRequest{ClientID: fnClientID, InstallationID: fnInstall,
			PrivateKey: secret.New(pem0), Scope: ghapp.ScopeRepository, RepositoryIDs: []int64{1}, ScaleSetName: "rp", AcknowledgeResidualPrivilege: true}); err == nil ||
			!(errors.Is(err, secretstore.ErrSealed) || errors.Is(err, secretstore.ErrUnreachable) || errors.Is(err, secretstore.ErrDenied)) {
			t.Errorf("an import with the store sealed = %v, want a store refusal", err)
		}
		var needles []string
		for _, k := range []*rsa.PrivateKey{k0, k1} {
			d := k.D.String()
			for i := 0; i+24 <= len(d); i += 24 {
				needles = append(needles, d[i:i+24])
			}
			p := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
			needles = append(needles, p[40:64], p[200:224])
		}
		gh.mu.Lock()
		for _, j := range gh.jwts {
			if len(j) > 24 {
				needles = append(needles, j[len(j)-24:])
			}
		}
		gh.mu.Unlock()
		needles = append(needles, fnToken)
		hay := rg.rec.Text()
		for _, r := range replies {
			if r.Code != proto.AppSecretOK {
				hay += r.Message + r.Value
			}
		}
		for _, n := range needles {
			if strings.Contains(hay, n) {
				t.Errorf("a key slice, JWT or token reached the log or a refusal: %q", n)
			}
		}
		// Positive control: the scan finds a planted needle.
		if !strings.Contains(hay+needles[0], needles[0]) || strings.Count(hay+fnToken, fnToken) != 1 {
			t.Error("the needle scan cannot find a planted needle")
		}
	})
}

// rawCall publishes raw bytes as N's agent and returns the reply.
func rawCall(t *testing.T, rg *relayRig, raw []byte) proto.AppSecretReply {
	t.Helper()
	reply := proto.AppSecretReplyPrefix(fnNodeN) + "raw1223"
	sub, err := rg.ncN.SubscribeSync(reply)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	if err := rg.ncN.PublishRequest(proto.AppSecretCallSubject(fnNodeN), reply, raw); err != nil {
		t.Fatal(err)
	}
	m, err := sub.NextMsg(10 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var r proto.AppSecretReply
	if err := json.Unmarshal(m.Data, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TC-1224-34: the runner scope end to end on the relay rig: the real store,
// bus and callout, and the pool credential service over the fake GitHub.
// With the release switch off a private group alone is issued and a public
// group refused; with it on (test wiring) both groups are issued; each
// policy break makes the next token unavailable for the whole pool, and
// restoring it brings tokens back; nothing but the mint is written.
func TestAppRelay_RunnerScope_TC1224_34(t *testing.T) {
	rg, ok := newRelayRig(t, previousRelease(t), nil)
	if !ok {
		return
	}
	ctx, gh := rg.ctx, rg.gh
	k, pemKey := fnKey(t)
	const pin = "acme/site/.github/workflows/ci.yml@refs/heads/main"
	reset := func(f *fnGitHub) {
		f.keys = []*rsa.PublicKey{&k.PublicKey}
		f.perms = map[string]string{"organization_self_hosted_runners": "write", "metadata": "read"}
		f.groups = map[int64]*ghapp.RunnerGroup{
			7: {ID: 7, Name: "pool-private", Visibility: "selected", SelectedWorkflows: []string{}},
			9: {ID: 9, Name: "pool-public", Visibility: "selected", AllowsPublicRepositories: true, RestrictedToWorkflows: true,
				SelectedWorkflows: []string{pin}},
		}
		f.members = map[int64][]ghapp.Repository{
			7: {fnRepo(21, "acme/secret-a", true, ""), fnRepo(22, "acme/secret-b", true, "")},
			9: {fnRepo(31, "acme/site", false, "")},
		}
		f.instRepos = []ghapp.Repository{fnRepo(21, "acme/secret-a", true, "main"), fnRepo(22, "acme/secret-b", true, "main"),
			fnRepo(31, "acme/site", false, "main")}
	}
	gh.set(reset)
	bind := func(svc *ghapp.Service, priv, pub int64) (ghapp.Binding, error) {
		return svc.Bind(ctx, "alice", fnAppA, ghapp.BindRequest{ClientID: fnClientID, InstallationID: fnInstall, PrivateKey: secret.New(pemKey),
			Scope: ghapp.ScopeOrganization, PrivateRunnerGroupID: priv, PublicRunnerGroupID: pub, ScaleSetName: "rp", AcknowledgeResidualPrivilege: true})
	}
	token := func(t *testing.T) (proto.AppSecretReply, proto.GitHubToken) {
		t.Helper()
		r := rg.call(t, rg.ncN, fnNodeN, proto.AppSecretCall{AppID: fnAppA, Op: proto.AppGitHubTokenOp})
		var tok proto.GitHubToken
		if r.Code == proto.AppSecretOK {
			if err := json.Unmarshal([]byte(r.Value), &tok); err != nil {
				t.Fatal(err)
			}
		} else if r.Value != "" || strings.Contains(r.Message, fnToken) {
			t.Errorf("a refusal carried a value: %+v", r)
		}
		return r, tok
	}

	t.Run("switch off", func(t *testing.T) {
		if _, err := bind(rg.pool, 7, 0); err != nil {
			t.Fatal(err)
		}
		r, tok := token(t)
		if r.Code != proto.AppSecretOK || len(tok.Scope.RunnerGroups) != 1 || tok.Scope.RunnerGroups[0].Kind != proto.GitHubGroupPrivate {
			t.Errorf("token = %+v, scope %+v, want one private group", r, tok.Scope)
		}
		_, err := bind(rg.pool, 7, 9)
		var se *ghapp.ScopeError
		if !errors.As(err, &se) || se.Reason != ghapp.ReasonRepositoryPublic {
			t.Errorf("binding a public group with the switch off = %v, want repository_public", err)
		}
	})

	rg.issuer.use(rg.poolOn)
	t.Run("switch on", func(t *testing.T) {
		if _, err := bind(rg.poolOn, 7, 9); err != nil {
			t.Fatal(err)
		}
		r, tok := token(t)
		g := tok.Scope.RunnerGroups
		if r.Code != proto.AppSecretOK || len(g) != 2 || g[0].Kind != proto.GitHubGroupPrivate || g[1].Kind != proto.GitHubGroupPublic ||
			len(g[1].Workflows) != 1 || g[1].Workflows[0] != pin || !g[1].PublicAllowed {
			t.Errorf("token = %+v, groups %+v, want both groups with the pin", r, g)
		}
	})

	for name, brk := range map[string]func(f *fnGitHub){
		"a private repository in the public group": func(f *fnGitHub) {
			f.members[9] = append(f.members[9], fnRepo(32, "acme/secret-c", true, ""))
			f.instRepos = append(f.instRepos, fnRepo(32, "acme/secret-c", true, "main"))
		},
		"public access on the private group": func(f *fnGitHub) { f.groups[7].AllowsPublicRepositories = true },
		"the public group's list emptied":    func(f *fnGitHub) { f.groups[9].SelectedWorkflows = nil },
		"a pin changed to @main":             func(f *fnGitHub) { f.groups[9].SelectedWorkflows = []string{"acme/site/.github/workflows/ci.yml@main"} },
	} {
		t.Run(name, func(t *testing.T) {
			gh.set(brk)
			if r, _ := token(t); r.Code != proto.AppSecretUnavailable {
				t.Errorf("token = %+v, want unavailable for the whole pool", r)
			}
			gh.set(reset)
			if r, _ := token(t); r.Code != proto.AppSecretOK {
				t.Errorf("token after the restore = %+v, want ok", r)
			}
		})
	}

	calls, _ := gh.log()
	for _, c := range calls {
		method, path, _ := strings.Cut(c, " ")
		if method != http.MethodGet && !(method == http.MethodPost && strings.HasSuffix(path, "/access_tokens")) {
			t.Errorf("GitHub saw %s, a write other than the mint", c)
		}
	}
	if strings.Contains(rg.rec.Text(), fnToken) {
		t.Error("the token reached the log")
	}
}
