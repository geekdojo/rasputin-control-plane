package poolscope

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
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

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
)

// The functional rig for TC-1224-35: the real scaleset v0.5.0 client, built
// through ghclient.NewClient for each target, against one httptest TLS
// server playing GitHub Enterprise Server's REST API (under /api/v3) and the
// Actions service with its runner group and scale set endpoints; and the
// real RelayTokenSource and RelayLedger over one TLS 1.3 Unix socket playing
// the app relay, whose token reply carries the api's current scope.

// actionsRig is the Actions service: its groups and sets, and every request.
type actionsRig struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	groups []scaleset.RunnerGroup
	sets   map[int]scaleset.RunnerScaleSet
	nextID int
	log    []string
	// groupFail is the statuses the next runner group lookups answer with,
	// one each, before the lookups answer normally.
	groupFail []int
}

func newActionsRig(t *testing.T) *actionsRig {
	a := &actionsRig{t: t, groups: []scaleset.RunnerGroup{{ID: 1, Name: "Default", IsDefault: true}, {ID: 7, Name: "pool-private"},
		{ID: 9, Name: "pool-public"}}, sets: map[int]scaleset.RunnerScaleSet{}, nextID: 500}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.srv.Close)
	return a
}

// adminJWT is a JWT scaleset reads exp from, an hour out.
func adminJWT() string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))) + ".c2ln"
}

func (a *actionsRig) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.log = append(a.log, r.Method+" "+r.URL.Path)
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	p := r.URL.Path
	const sets = "/actions/_apis/runtime/runnerscalesets"
	switch {
	case r.Method == http.MethodPost && p == "/api/v3/orgs/acme/actions/runners/registration-token":
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ghs_") {
			reply(http.StatusUnauthorized, map[string]string{"message": "Bad credentials"})
			return
		}
		reply(http.StatusCreated, map[string]string{"token": "regtoken", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
	case r.Method == http.MethodPost && p == "/api/v3/actions/runner-registration":
		reply(http.StatusOK, map[string]string{"url": a.srv.URL + "/actions/", "token": adminJWT()})
	case r.Method == http.MethodGet && p == "/actions/_apis/runtime/runnergroups/" && len(a.groupFail) > 0:
		status := a.groupFail[0]
		a.groupFail = a.groupFail[1:]
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "7")
		}
		reply(status, map[string]string{"message": http.StatusText(status)})
	case r.Method == http.MethodGet && p == "/actions/_apis/runtime/runnergroups/":
		var found []scaleset.RunnerGroup
		for _, g := range a.groups {
			if g.Name == r.URL.Query().Get("groupName") {
				found = append(found, g)
			}
		}
		reply(http.StatusOK, map[string]any{"count": len(found), "value": found})
	case r.Method == http.MethodGet && p == sets:
		group, _ := strconv.Atoi(r.URL.Query().Get("runnerGroupId"))
		var found []scaleset.RunnerScaleSet
		for _, s := range a.sets {
			if s.RunnerGroupID == group && s.Name == r.URL.Query().Get("name") {
				found = append(found, s)
			}
		}
		reply(http.StatusOK, map[string]any{"count": len(found), "value": found})
	case r.Method == http.MethodGet && strings.HasPrefix(p, sets+"/"):
		id, _ := strconv.Atoi(strings.TrimPrefix(p, sets+"/"))
		s, ok := a.sets[id]
		if !ok {
			reply(http.StatusNotFound, map[string]string{"message": "not found"})
			return
		}
		reply(http.StatusOK, s)
	case r.Method == http.MethodPost && p == sets:
		var s scaleset.RunnerScaleSet
		if err := json.Unmarshal(body, &s); err != nil {
			reply(http.StatusBadRequest, map[string]string{"message": "bad"})
			return
		}
		s.ID = a.nextID
		a.nextID++
		a.sets[s.ID] = s
		reply(http.StatusOK, s)
	default:
		reply(http.StatusTeapot, map[string]string{"message": "unexpected"})
	}
}

// state is the groups and sets as JSON, to compare before and after.
func (a *actionsRig) state() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	b, _ := json.Marshal(struct {
		G []scaleset.RunnerGroup
		S map[int]scaleset.RunnerScaleSet
	}{a.groups, a.sets})
	return string(b)
}

func (a *actionsRig) count(method, path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.log {
		if c == method+" "+path {
			n++
		}
	}
	return n
}

// relayRig is the app relay socket: the coordinator's runtime secret, and
// the api's token reply over the current scope, or a refusal.
type relayRig struct {
	fakeRelay
	scopeMu sync.Mutex
	scope   proto.GitHubScope
	refused bool
	n       int
}

func (r *relayRig) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path != "/v1/github/token" {
		r.fakeRelay.ServeHTTP(w, req)
		return
	}
	r.scopeMu.Lock()
	defer r.scopeMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.refused {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"code":"unavailable","message":"The GitHub runner scope no longer passes Rasputin's policy.","correlationId":"CID35"}`)
		return
	}
	r.n++
	_ = json.NewEncoder(w).Encode(proto.GitHubToken{Token: fmt.Sprintf("ghs_functional%04d", r.n), ExpiresAt: time.Now().Add(time.Hour),
		InstallationID: 4242, Generation: 1, Scope: r.scope})
}

func (r *relayRig) setScope(fn func(s *proto.GitHubScope, refused *bool)) {
	r.scopeMu.Lock()
	defer r.scopeMu.Unlock()
	fn(&r.scope, &r.refused)
}

// serveRelay serves h over TLS 1.3 on a Unix socket under a CA it writes,
// and returns the socket and the CA's path.
func serveRelay(t *testing.T, h http.Handler) (string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ps")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test relay CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{proto.AppRelayServerName},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)},
		ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "relay.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, caPath
}

// coordinator is one coordinator process's Reconciler over the rigs.
func coordinator(t *testing.T, a *actionsRig, sock, caPath string) (*Reconciler, *logkittest.Recorder) {
	t.Helper()
	relay, err := ghclient.NewRelayClient(sock, caPath, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	src, err := ghclient.NewRelayTokenSource(relay)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := NewRelayLedger(relay)
	if err != nil {
		t.Fatal(err)
	}
	base := a.srv.Client()
	base.Timeout = 5 * time.Second
	log, rec := logkittest.New()
	r, err := NewReconciler(Deps{Source: src, Ledger: ledger, Log: log, GitHubURL: &url.URL{Scheme: "https", Host: strings.TrimPrefix(a.srv.URL, "https://")},
		Clients: func(t proto.ScaleSetTarget) (ScaleSetAPI, error) {
			return ghclient.NewClient(ghclient.ClientConfig{GitHubConfigURL: t.ConfigURL, InstallationID: 4242,
				SystemInfo: scaleset.SystemInfo{System: "test"}}, src, base, scaleset.WithRetry(scaleset.RetryConfig{Max: 0}))
		}})
	if err != nil {
		t.Fatal(err)
	}
	return r, rec
}

// TC-1224-35: the coordinator end to end.
func TestCoordinator_Functional_TC1224_35(t *testing.T) {
	const sets = "/actions/_apis/runtime/runnerscalesets"
	t.Run("create, reuse, fresh process", func(t *testing.T) {
		a := newActionsRig(t)
		relay := &relayRig{scope: twoGroups()}
		sock, caPath := serveRelay(t, relay)
		r, _ := coordinator(t, a, sock, caPath)
		c, err := r.Connect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Sets) != 2 || c.Sets[0].Name != "rp" || c.Sets[0].RunnerGroupID != 7 || c.Sets[1].Name != "rp-public" || c.Sets[1].RunnerGroupID != 9 {
			t.Fatalf("sets %+v", c.Sets)
		}
		if got := a.sets[c.Sets[1].ScaleSetID]; got.Name != "rp-public" || got.RunnerGroupID != 9 {
			t.Errorf("the Actions service holds %+v", got)
		}
		if _, err := r.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		fresh, _ := coordinator(t, a, sock, caPath)
		if _, err := fresh.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := a.count(http.MethodPost, sets); n != 2 {
			t.Errorf("%d creates, want the two of the first Connect", n)
		}
		if err := c.Admit(t.Context()); err != nil {
			t.Errorf("Admit = %v", err)
		}
	})
	t.Run("collision", func(t *testing.T) {
		a := newActionsRig(t)
		a.sets[77] = scaleset.RunnerScaleSet{ID: 77, Name: "rp-public", RunnerGroupID: 9, RunnerGroupName: "pool-public"}
		before := a.state()
		sock, caPath := serveRelay(t, &relayRig{scope: twoGroups()})
		r, _ := coordinator(t, a, sock, caPath)
		if _, err := r.Connect(t.Context()); !errors.Is(err, ErrNameCollision) {
			t.Fatalf("Connect = %v, want ErrNameCollision", err)
		}
		if a.state() != before {
			t.Error("the foreign set or a group changed")
		}
	})
	t.Run("refusal, then latch", func(t *testing.T) {
		a := newActionsRig(t)
		relay := &relayRig{scope: twoGroups()}
		sock, caPath := serveRelay(t, relay)
		r, _ := coordinator(t, a, sock, caPath)
		c, err := r.Connect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		relay.setScope(func(_ *proto.GitHubScope, refused *bool) { *refused = true })
		for range 2 {
			err := c.Admit(t.Context())
			var re *ghclient.RelayError
			if !errors.As(err, &re) || re.Code != "unavailable" || errors.Is(err, ErrScopeChanged) {
				t.Errorf("Admit while refused = %v, want the relay's unavailable and no latch", err)
			}
		}
		relay.setScope(func(_ *proto.GitHubScope, refused *bool) { *refused = false })
		if err := c.Admit(t.Context()); err != nil {
			t.Errorf("Admit after the refusal = %v", err)
		}
		for name, change := range map[string]func(s *proto.GitHubScope){
			"private member": func(s *proto.GitHubScope) { s.RunnerGroups[0].RepositoryIDs = []int64{21, 22, 23} },
			"public pin": func(s *proto.GitHubScope) {
				s.RunnerGroups[1].Workflows = []string{"acme/site/.github/workflows/y.yml@refs/heads/main"}
			},
		} {
			c, err := r.Connect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			relay.setScope(func(s *proto.GitHubScope, _ *bool) { change(s) })
			if err := c.Admit(t.Context()); !errors.Is(err, ErrScopeChanged) {
				t.Errorf("%s: Admit = %v, want ErrScopeChanged", name, err)
			}
			relay.setScope(func(s *proto.GitHubScope, _ *bool) { *s = twoGroups() })
			if err := c.Admit(t.Context()); !errors.Is(err, ErrScopeChanged) {
				t.Errorf("%s: Admit after the revert = %v, want the latch to hold", name, err)
			}
		}
	})
}

// TC-1225-28, F-1225-26: a runner group lookup that fails at the Actions
// service (a 503, then a 429 with Retry-After) fails Connect with
// ErrGroupLookup wrapped around the real scaleset v0.5.0 client's error
// (a RateLimitError for the 429), creates nothing, and the next Connect,
// once the service answers, connects. A group the service reports under
// another ID is still a mismatch with no ErrGroupLookup.
func TestConnect_GroupLookupRetryable_TC1225_28(t *testing.T) {
	const sets = "/actions/_apis/runtime/runnerscalesets"
	a := newActionsRig(t)
	a.groupFail = []int{http.StatusServiceUnavailable, http.StatusTooManyRequests}
	sock, caPath := serveRelay(t, &relayRig{scope: twoGroups()})
	r, _ := coordinator(t, a, sock, caPath)
	for i, want := range []string{"503", "429"} {
		_, err := r.Connect(t.Context())
		if !errors.Is(err, ErrGroupLookup) || !errors.Is(err, ErrScopeMismatch) {
			t.Fatalf("Connect %d on a %s = %v, want ErrGroupLookup", i+1, want, err)
		}
		var rl *scaleset.RateLimitError
		if got := errors.As(err, &rl); got != (want == "429") {
			t.Fatalf("Connect %d on a %s: RateLimitError %v", i+1, want, got)
		}
	}
	if n := a.count(http.MethodPost, sets); n != 0 {
		t.Fatalf("%d creates while the lookup failed, want 0", n)
	}
	c, err := r.Connect(t.Context())
	if err != nil || len(c.Sets) != 2 {
		t.Fatalf("Connect after the service recovered = %v, %v", c, err)
	}

	b := newActionsRig(t)
	b.groups[2].ID = 8
	sock, caPath = serveRelay(t, &relayRig{scope: twoGroups()})
	r, _ = coordinator(t, b, sock, caPath)
	if _, err := r.Connect(t.Context()); !errors.Is(err, ErrScopeMismatch) || errors.Is(err, ErrGroupLookup) {
		t.Fatalf("Connect on another group ID = %v, want a mismatch that is no lookup failure", err)
	}
}
