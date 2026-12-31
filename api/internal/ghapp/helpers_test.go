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
	"net/http"
	"net/http/httptest"
	"net/url"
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
}

func newFakeGitHub(t *testing.T, pub ...*rsa.PublicKey) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{t: t, keys: pub, usedKey: -1, token: tokenNeedle, expires: time.Now().Add(time.Hour)}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// installed sets the one installation of account type typ with exactly the
// scope's permissions.
func (f *fakeGitHub) installed(typ string, s Scope) *fakeGitHub {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installations = []Installation{{ID: instID, AppID: ghAppID, Account: Account{ID: acctID, Login: "acme", Type: typ}, Permissions: perms(s)}}
	return f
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
	insts, token, expires, extra, drop := f.installations, f.token, f.expires, f.listExtra, f.drop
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
	log, rec := logkittest.New()
	r := &rig{t: t, store: newFakeStore(t), gh: gh, rec: rec, now: time.Now(),
		apps: &fakeApps{rows: map[string]*apps.App{
			appA: {ID: appA, SourceTile: tileT, TargetNode: "n1"},
			appB: {ID: appB, SourceTile: "other", TargetNode: "n1"},
		}},
		grants: &countingGrants{g: NewTileGrants([]string{tileT})},
	}
	svc, err := NewService(Deps{Secrets: r.store, Apps: r.apps, Grants: r.grants, GitHub: gh.client(t),
		Now: func() time.Time { return r.now }, Log: log})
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

// req is an acknowledged request for scope s with key (nil for none).
func req(s Scope, key []byte, ids ...int64) BindRequest {
	r := BindRequest{ClientID: clientID, InstallationID: instID, Scope: s, RepositoryIDs: ids, AcknowledgeResidualPrivilege: true}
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
