package logoutrelay

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

const (
	testIssuer = "https://signin.ci.internal/realms/rasputin"
	appA       = "01JQ3K7Z9V2M8X4N6R5T0B1C2A"
	appB       = "01JQ3K7Z9V2M8X4N6R5T0B1C2B"
	testSub    = "6f1c2a90-sub-of-the-person"
	testSID    = "4b7e-sid-of-the-session"
	testNode   = "node-1"
	testName   = "Immich"
)

func clientOf(appID string) string { return flows.AppClientID(appID) }

// keyServer is the app door's key set on a TLS test server, and the key the
// tokens are signed with.
type keyServer struct {
	key  *rsa.PrivateKey
	srv  *httptest.Server
	down atomic.Bool
}

func newKeyServer(t *testing.T) *keyServer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := &keyServer{key: k}
	ks.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ks.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "kid-a",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())}}})
	}))
	t.Cleanup(ks.srv.Close)
	return ks
}

// client reaches the key server whatever host a request names, as the
// api's loopback key client reaches the identity service for the door's
// issuer.
func (ks *keyServer) client() *http.Client {
	inner := ks.srv.Client().Transport
	u, _ := url.Parse(ks.srv.URL)
	return &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		req = req.Clone(req.Context())
		req.URL.Scheme, req.URL.Host = u.Scheme, u.Host
		return inner.RoundTrip(req)
	})}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// signWith signs claims under key with kid.
func signWith(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid})
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (ks *keyServer) sign(t *testing.T, claims map[string]any) string {
	return signWith(t, ks.key, "kid-a", claims)
}

// logoutClaims are a valid logout token's claims for appID's client at now.
func logoutClaims(appID string, now time.Time) map[string]any {
	return map[string]any{
		"iss": testIssuer, "aud": clientOf(appID), "sub": testSub, "sid": testSID, "jti": "jti-1",
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "typ": "Logout",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
}

// fakeTargets resolves appA (and appB) as declaring apps on testNode.
type fakeTargets struct {
	mu    sync.Mutex
	known map[string]apps.Target
	err   error
	calls int
}

func newTargets() *fakeTargets {
	return &fakeTargets{known: map[string]apps.Target{
		clientOf(appA): {AppID: appA, Name: testName, Node: testNode, Port: 2283, Path: "/api/oauth/backchannel-logout"},
		clientOf(appB): {AppID: appB, Name: "Mealie", Node: testNode, Port: 9000, Path: "/api/auth/backchannel"},
	}}
}

func (f *fakeTargets) BackchannelTarget(_ context.Context, clientID string) (apps.Target, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return apps.Target{}, false, f.err
	}
	t, ok := f.known[clientID]
	return t, ok, nil
}

func (f *fakeTargets) forget(clientID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.known, clientID)
}

func (f *fakeTargets) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakeBus answers the relay's request with answer.
type fakeBus struct {
	mu       sync.Mutex
	answer   func(subject string, cmd proto.AppLogoutCmd) (*nats.Msg, error)
	subjects []string
	tokens   []string
}

func (b *fakeBus) RequestWithContext(_ context.Context, subject string, data []byte) (*nats.Msg, error) {
	var cmd proto.AppLogoutCmd
	_ = json.Unmarshal(data, &cmd)
	b.mu.Lock()
	b.subjects = append(b.subjects, subject)
	b.tokens = append(b.tokens, string(cmd.Token))
	answer := b.answer
	b.mu.Unlock()
	if answer == nil {
		return ackMsg(proto.AppLogoutAck{Outcome: proto.LogoutDelivered, Status: 200}), nil
	}
	return answer(subject, cmd)
}

func ackMsg(a proto.AppLogoutAck) *nats.Msg {
	b, _ := json.Marshal(a)
	return &nats.Msg{Data: b}
}

// fakeSilence reads silence against node, inventory's row for the node (nil
// for none), through inventory's own reading.
type fakeSilence struct{ node *proto.Node }

// countingRunner wraps the real runner: it counts submissions and lets a
// test look at, or take, what prepare held before the job starts.
type countingRunner struct {
	inner     Runner
	held      *accounts.Held
	submits   atomic.Int32
	onPrepare func(jobID string, held *accounts.Held)
	// failAfter makes SubmitPrepared run prepare, then fail; failBefore
	// fails without calling it.
	failAfter, failBefore bool
}

var errSubmit = errors.New("the jobs store is read-only")

func (c *countingRunner) SubmitPrepared(ctx context.Context, kind string, spec any, by string, prepare func(string) error) (*jobs.Job, error) {
	c.submits.Add(1)
	switch {
	case c.failBefore:
		return nil, errSubmit
	case c.failAfter:
		if err := prepare("01JJOBFA1LED0000000000000A"); err != nil {
			return nil, err
		}
		return nil, errSubmit
	}
	return c.inner.SubmitPrepared(ctx, kind, spec, by, func(id string) error {
		err := prepare(id)
		if c.onPrepare != nil {
			c.onPrepare(id, c.held)
		}
		return err
	})
}

// rig is the relay over a real runner, store and bus connection, with fake
// targets, agent bus and inventory.
type rig struct {
	t       *testing.T
	now     time.Time
	ks      *keyServer
	targets *fakeTargets
	bus     *fakeBus
	silence fakeSilence
	held    *accounts.Held
	reg     *Register
	store   *jobs.Store
	jr      *jobs.Runner
	runner  *countingRunner
	relay   *Relay
	h       *Handler
	rec     *logkittest.Recorder
	dbPath  string
}

func startNATS(t *testing.T) *nats.Conn {
	t.Helper()
	ns, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(2 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(func() { ns.Shutdown(); ns.WaitForShutdown() })
	nc, err := nats.Connect("", nats.InProcessServer(ns))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, now: time.Now(), ks: newKeyServer(t), targets: newTargets(), bus: &fakeBus{}, held: accounts.NewHeld(), reg: NewRegister()}
	r.silence = fakeSilence{node: &proto.Node{ID: testNode, AgentVersion: "2026.12.1-dev.251", LastSeen: time.Now()}}
	r.dbPath = filepath.Join(t.TempDir(), "jobs.db")
	store, err := jobs.OpenStore(t.Context(), r.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	r.store = store
	r.jr = jobs.NewRunner(store, startNATS(t))
	r.jr.SetBackoff(func(int) time.Duration { return 0 })
	r.runner = &countingRunner{inner: r.jr, held: r.held}
	log, rec := logkittest.New()
	r.rec = rec
	relay, err := NewRelay(RelayDeps{
		Targets: r.targets,
		Verifiers: func(clientID string) (*idtoken.Verifier, error) {
			return idtoken.New(context.Background(), testIssuer, clientID, r.ks.client(), func() time.Time { return r.now })
		},
		Runner: r.runner, Held: r.held, Reg: r.reg, Bus: r.bus, Silence: &r.silence, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.relay = relay
	r.jr.Register(relay.Workflow())
	h, err := NewHandler(relay, log)
	if err != nil {
		t.Fatal(err)
	}
	r.h = h
	return r
}

func (s *fakeSilence) ExplainNoResponder(_ context.Context, subject string) inventory.NoResponder {
	return inventory.ExplainNoResponder(s.node, subject)
}

// form is a logout_token form body.
func form(tokens ...string) string {
	return url.Values{"logout_token": tokens}.Encode()
}

// post is postBody with a string body.
func (r *rig) post(client, peer, body string) *httptest.ResponseRecorder {
	r.t.Helper()
	return r.postBody(client, peer, strings.NewReader(body))
}

// postBody posts body to client's path from peer, through a mux that sets
// the route's {client} as auth's does.
func (r *rig) postBody(client, peer string, body interface{ Read([]byte) (int, error) }) *httptest.ResponseRecorder {
	r.t.Helper()
	mux := http.NewServeMux()
	mux.Handle("POST /api/identity/backchannel/{client}", r.h)
	req := httptest.NewRequest(http.MethodPost, "https://127.0.0.1/api/identity/backchannel/"+client, body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = peer
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

// accept runs the relay's Accept on token for target appID, as the handler
// does, keeping a copy of the value it hands over.
func (r *rig) accept(appID, token string) (string, bool, secret.Value, error) {
	r.t.Helper()
	tg, ok, err := r.targets.BackchannelTarget(context.Background(), clientOf(appID))
	if err != nil || !ok {
		r.t.Fatalf("no target for %s", appID)
	}
	raw := secret.New([]byte(token))
	kept := raw
	id, owned, err := r.relay.Accept(r.t.Context(), tg, raw)
	if !owned {
		raw.Destroy()
	}
	return id, owned, kept, err
}

// job reads a job after the runner has finished every job.
func (r *rig) job(id string) *jobs.Job {
	r.t.Helper()
	r.jr.Wait()
	j, err := r.store.GetJob(context.Background(), id)
	if err != nil || j == nil {
		r.t.Fatalf("job %s: %v", id, err)
	}
	return j
}

func (r *rig) events(event string) int {
	n := 0
	for _, rec := range r.rec.Records() {
		if v, ok := logkittest.Attr(rec, "event"); ok && v == event {
			n++
		}
	}
	return n
}

// nothingHeld reports whether Held holds nothing for id.
func (r *rig) nothingHeld(id string) bool {
	v, ok := r.held.Take(id)
	if ok {
		v.Destroy()
	}
	return !ok
}
