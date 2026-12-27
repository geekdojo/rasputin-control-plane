package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The sign-in at the home door (geekdojo/geekdojo-brain#1035): the
// supervisor's half, TC-1035-01 to -10.

const fixtureSecret = "fixture-mesh-client-secret-0123456789"

// testCA is a controlplane CA in a temporary directory.
func testCA(t *testing.T) *tlsca.CA {
	t.Helper()
	ca, err := tlsca.Ensure(tlsca.ControlplaneConfig(), t.TempDir(), "x", tlscatest.Deps())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// testSignIn is the sign-in the root builds for cluster ci.
func testSignIn(t *testing.T) *SignInConfig {
	t.Helper()
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	return &SignInConfig{Issuer: table.Home.Issuer, ClientID: "rasputin-mesh",
		Hosts: []string{"ci.local", table.Home.Host}, AllowedGroups: []string{"user", "admin"}}
}

// withSignIn sets MeshCA and SignIn on a test supervisor's config.
func withSignIn(ca *tlsca.CA, si *SignInConfig) func(*DockerSupervisorConfig) {
	return func(c *DockerSupervisorConfig) { c.MeshCA, c.SignIn = ca, si }
}

// writeSecretFile puts the client secret file in place, as SetSignInSecret
// would.
func writeSecretFile(t *testing.T, s *DockerSupervisor, v string) {
	t.Helper()
	if err := os.MkdirAll(s.signInHostDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.signInSecretPath(), []byte(v), 0o600); err != nil {
		t.Fatal(err)
	}
}

func render(t *testing.T, s *DockerSupervisor) []byte {
	t.Helper()
	b, err := s.renderConfig()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TC-1035-01: with SignIn set and the secret file present, the config holds
// the oidc block, key by key, with no groups scope; node.expiry stays 0; the
// secret's value is nowhere in the file.
func TestRenderConfig_TC1035_01_OIDCBlock(t *testing.T) {
	s := newTestSupervisor(t, newFakeDocker(), withSignIn(testCA(t), testSignIn(t)))
	writeSecretFile(t, s, fixtureSecret)
	body := render(t, s)
	if bytes.Contains(body, []byte(fixtureSecret)) {
		t.Fatal("the rendered config carries the client secret's value")
	}
	var cfg struct {
		Node struct {
			Expiry any `yaml:"expiry"`
		} `yaml:"node"`
		OIDC map[string]any `yaml:"oidc"`
	}
	if err := yaml.Unmarshal(body, &cfg); err != nil {
		t.Fatalf("the config does not parse: %v\n%s", err, body)
	}
	if fmt.Sprint(cfg.Node.Expiry) != "0" {
		t.Errorf("node.expiry = %v, want 0", cfg.Node.Expiry)
	}
	want := map[string]any{
		"only_start_if_oidc_is_available": false,
		"issuer":                          "https://sso-ci.local/realms/rasputin",
		"client_id":                       "rasputin-mesh",
		"client_secret_path":              "/etc/headscale-oidc/client_secret",
		"scope":                           []any{"openid", "profile", "email"},
		"extra_params":                    map[string]any{"prompt": "login"},
		"allowed_groups":                  []any{"user", "admin"},
		"email_verified_required":         false,
		"pkce":                            map[string]any{"enabled": true, "method": "S256"},
	}
	if len(cfg.OIDC) != len(want) {
		t.Errorf("oidc has keys %v, want exactly %d", keysOf(cfg.OIDC), len(want))
	}
	for k, v := range want {
		if got, ok := cfg.OIDC[k]; !ok || fmt.Sprint(got) != fmt.Sprint(v) {
			t.Errorf("oidc.%s = %v (present %t), want %v", k, got, ok, v)
		}
	}
	if scopes, _ := cfg.OIDC["scope"].([]any); slices.Contains(scopes, any("groups")) {
		t.Error("the scope list asks for groups, which the realm has no client scope for")
	}
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TC-1035-02: the block renders only when the file exists. SignIn set with
// no file is byte-identical to SignIn nil; SignIn nil with a file present
// has no block either.
func TestRenderConfig_TC1035_02_ClosedState(t *testing.T) {
	ca := testCA(t)
	fd := newFakeDocker()
	on := newTestSupervisor(t, fd, withSignIn(ca, testSignIn(t)))
	off := newTestSupervisor(t, fd, withSignIn(ca, nil), func(c *DockerSupervisorConfig) { c.StateDir = on.cfg.StateDir })
	if a, b := render(t, on), render(t, off); !bytes.Equal(a, b) {
		t.Errorf("SignIn with no secret file renders differently from SignIn nil:\n%s\n---\n%s", a, b)
	}
	writeSecretFile(t, on, fixtureSecret)
	if body := render(t, off); bytes.Contains(body, []byte("\noidc:")) {
		t.Errorf("SignIn nil with a secret file renders an oidc block:\n%s", body)
	}
	if body := render(t, on); !bytes.Contains(body, []byte("\noidc:\n")) {
		t.Errorf("SignIn with the secret file renders no oidc block:\n%s", body)
	}
}

// TC-1035-03 (the supervisor's half): the test-only override renders
// only_start_if_oidc_is_available: true.
func TestRenderConfig_TC1035_03_RequireIssuerAtStart(t *testing.T) {
	si := testSignIn(t)
	si.RequireIssuerAtStart = true
	s := newTestSupervisor(t, newFakeDocker(), withSignIn(testCA(t), si))
	writeSecretFile(t, s, fixtureSecret)
	if body := render(t, s); !bytes.Contains(body, []byte("\n  only_start_if_oidc_is_available: true\n")) {
		t.Errorf("the override does not render true:\n%s", body)
	}
}

// TC-1035-04: SignIn adds the two host mappings, the read-only sign-in mount
// and SSL_CERT_FILE; with SignIn nil the arguments equal the list taken at
// 21e314fc; the two specifications differ.
func TestRunArgs_TC1035_04_ReachAndTrust(t *testing.T) {
	ca := testCA(t)
	fd := newFakeDocker()
	off := newTestSupervisor(t, fd, withSignIn(ca, nil))
	on := newTestSupervisor(t, fd, withSignIn(ca, testSignIn(t)), func(c *DockerSupervisorConfig) { c.StateDir = off.cfg.StateDir })
	for _, s := range []*DockerSupervisor{off, on} {
		s.runImage, s.imageID = s.cfg.Image, fd.imageIDValue()
	}
	offArgs, err := off.runArgs()
	if err != nil {
		t.Fatal(err)
	}
	state := off.cfg.StateDir
	golden := []string{"run", "-d", "--name", "rasputin-headscale", "--restart", "unless-stopped",
		"-p", "127.0.0.1:18080:8080", "-p", "127.0.0.1:3478:3478/udp",
		"-v", state + "/config:/etc/headscale:ro", "-v", state + "/data:/var/lib/headscale",
		"-v", state + "/certs:/etc/headscale-certs:ro", off.cfg.Image, "serve"}
	if !slices.Equal(offArgs, golden) {
		t.Errorf("SignIn nil arguments\n%q\nwant the 21e314fc list\n%q", offArgs, golden)
	}
	onArgs, err := on.runArgs()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(onArgs, " ")
	for _, want := range []string{
		"--add-host ci.local:host-gateway",
		"--add-host sso-ci.local:host-gateway",
		"-v " + state + "/oidc:/etc/headscale-oidc:ro",
		"-e SSL_CERT_FILE=/etc/headscale-oidc/controlplane-ca.pem",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("SignIn arguments lack %q:\n%s", want, joined)
		}
	}
	if n := len(onArgs); onArgs[n-2] != on.cfg.Image || onArgs[n-1] != "serve" {
		t.Errorf("the image and its command are not last: %q", onArgs)
	}
	if specHash(fd.imageIDValue(), offArgs) == specHash(fd.imageIDValue(), onArgs) {
		t.Error("turning sign-in on leaves the specification unchanged")
	}
}

// TC-1035-05: NewDockerSupervisor refuses an incomplete SignIn, naming the
// field, and accepts a nil one.
func TestNewDockerSupervisor_TC1035_05_RefusesIncompleteSignIn(t *testing.T) {
	ca := testCA(t)
	for _, tc := range []struct {
		field string
		ca    *tlsca.CA
		edit  func(*SignInConfig)
	}{
		{"MeshCA", nil, func(*SignInConfig) {}},
		{"SignIn.Issuer", ca, func(c *SignInConfig) { c.Issuer = "" }},
		{"SignIn.ClientID", ca, func(c *SignInConfig) { c.ClientID = "" }},
		{"SignIn.Hosts", ca, func(c *SignInConfig) { c.Hosts = nil }},
		{"SignIn.AllowedGroups", ca, func(c *SignInConfig) { c.AllowedGroups = []string{} }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			si := testSignIn(t)
			tc.edit(si)
			s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir(), MeshCA: tc.ca, SignIn: si})
			if err == nil || s != nil || !strings.Contains(err.Error(), tc.field) {
				t.Errorf("NewDockerSupervisor = %v, %v; want no supervisor and an error naming %s", s, err, tc.field)
			}
		})
	}
	if s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir(), MeshCA: ca}); err != nil || s == nil {
		t.Errorf("a nil SignIn is refused: %v", err)
	}
}

// TC-1035-06: the CA's copy is written beside the secret at 0644, not
// rewritten for the same CA, and rewritten for a different one.
func TestTrustFile_TC1035_06_CACopy(t *testing.T) {
	ca := testCA(t)
	fd := newFakeDocker()
	s := newTestSupervisor(t, fd, withSignIn(ca, testSignIn(t)))
	if err := s.prepareHostDirs(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(s.signInHostDir()); err != nil || !fi.IsDir() {
		t.Fatalf("prepareHostDirs made no %s: %v", s.signInHostDir(), err)
	}
	if _, _, err := s.reconcileConfig(); err != nil {
		t.Fatal(err)
	}
	check := func(want []byte) {
		t.Helper()
		b, err := os.ReadFile(s.signInTrustPath())
		if err != nil || !bytes.Equal(b, want) {
			t.Fatalf("the CA copy is %q (%v), want the CA's PEM", b, err)
		}
		if fi, _ := os.Stat(s.signInTrustPath()); fi.Mode().Perm() != 0o644 {
			t.Errorf("the CA copy's mode is %v, want 0644", fi.Mode().Perm())
		}
	}
	check(ca.CertPEM)
	unchanged := mtimes(t, s.signInTrustPath())
	if _, _, err := s.reconcileConfig(); err != nil {
		t.Fatal(err)
	}
	unchanged()
	other := testCA(t)
	s2 := newTestSupervisor(t, fd, withSignIn(other, testSignIn(t)), func(c *DockerSupervisorConfig) { c.StateDir = s.cfg.StateDir })
	if _, _, err := s2.reconcileConfig(); err != nil {
		t.Fatal(err)
	}
	check(other.CertPEM)
}

// signInRig is rcRig's state (a running, labelled container, its inputs
// applied) for a supervisor with SignIn set.
func signInRig(t *testing.T) (*rcRig, *tlsca.CA) {
	t.Helper()
	ca := testCA(t)
	r := &rcRig{t: t, fd: newFakeDocker(), logs: &captureHandler{}, gate: &recordingGate{}}
	r.fd.imagePresent = true
	r.s = newTestSupervisor(t, r.fd, withSignIn(ca, testSignIn(t)), func(c *DockerSupervisorConfig) {
		c.Log, c.DataGate = slog.New(r.logs), r.gate
	})
	spec := wantSpec(t, r.s, r.fd)
	r.s.runImage, r.s.imageID = "", ""
	r.fd.containerExists, r.fd.containerState, r.fd.label = true, "running", spec
	markApplied(t, r.s)
	return r, ca
}

// recordIsInputs fails unless the record holds the supervisor's current
// inputs digest, and returns it.
func recordIsInputs(t *testing.T, s *DockerSupervisor) string {
	t.Helper()
	d, err := s.inputsDigest()
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := s.readApplied()
	if err != nil || rec != d {
		t.Fatalf("the record is %q (%v), want the inputs' digest %q", rec, err, d)
	}
	return d
}

// TC-1035-07: the secret and the CA copy are start inputs. A secret file
// appearing restarts once and brings the block; a changed secret restarts
// once; nothing changed restarts nothing; a changed CA copy restarts once.
// The record follows the inputs each time.
func TestReconcileConfig_TC1035_07_SignInInputs(t *testing.T) {
	r, _ := signInRig(t)
	d0 := recordIsInputs(t, r.s)
	ctx := context.Background()

	r.reset()
	writeSecretFile(t, r.s, fixtureSecret)
	if err := r.s.ReconcileConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("the secret's first appearance: %d restarts, want 1", n)
	}
	if b, _ := os.ReadFile(r.configPath()); !bytes.Contains(b, []byte("\noidc:\n")) {
		t.Error("the secret's first appearance left no oidc block")
	}
	d1 := recordIsInputs(t, r.s)

	r.reset()
	writeSecretFile(t, r.s, fixtureSecret+"-rotated")
	if err := r.s.ReconcileConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("a changed secret: %d restarts, want 1", n)
	}
	d2 := recordIsInputs(t, r.s)

	r.reset()
	if err := r.s.ReconcileConfig(ctx); err != nil {
		t.Fatal(err)
	}
	r.noLifecycle()
	if recordIsInputs(t, r.s) != d2 {
		t.Error("an unchanged reconcile moved the record")
	}

	r.reset()
	other := newTestSupervisor(t, r.fd, withSignIn(testCA(t), testSignIn(t)), func(c *DockerSupervisorConfig) {
		c.StateDir, c.Log, c.DataGate = r.s.cfg.StateDir, slog.New(r.logs), r.gate
	})
	if err := other.ReconcileConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("a changed CA copy: %d restarts, want 1", n)
	}
	d3 := recordIsInputs(t, other)
	if seen := map[string]bool{d0: true, d1: true, d2: true, d3: true}; len(seen) != 4 {
		t.Errorf("the digests %v do not all differ", []string{d0, d1, d2, d3})
	}
}

// TC-1035-08: SetSignInSecret refuses an empty value and writes nothing;
// writes a value at 0600 and restarts when the bytes changed; writes nothing
// and restarts nothing for the same value. No log record and no error holds
// the value.
func TestSetSignInSecret_TC1035_08(t *testing.T) {
	r, _ := signInRig(t)
	ctx := context.Background()
	var errs []error
	if w, rs, err := r.s.SetSignInSecret(ctx, secret.Value{}); err == nil || w || rs {
		t.Errorf("an empty value: written %t restarted %t err %v, want a refusal", w, rs, err)
	} else {
		errs = append(errs, err)
	}
	if _, err := os.Stat(r.s.signInSecretPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an empty value left a file: %v", err)
	}
	r.reset()
	w, rs, err := r.s.SetSignInSecret(ctx, secret.New([]byte(fixtureSecret)))
	if err != nil || !w || !rs {
		t.Fatalf("a new value: written %t restarted %t err %v, want both and no error", w, rs, err)
	}
	if n := r.count("restart"); n != 1 {
		t.Errorf("a new value: %d restarts, want 1", n)
	}
	b, err := os.ReadFile(r.s.signInSecretPath())
	if err != nil || string(b) != fixtureSecret {
		t.Fatalf("the secret file holds %q (%v)", b, err)
	}
	if fi, _ := os.Stat(r.s.signInSecretPath()); fi.Mode().Perm() != 0o600 {
		t.Errorf("the secret file's mode is %v, want 0600", fi.Mode().Perm())
	}
	unchanged := mtimes(t, r.s.signInSecretPath())
	r.reset()
	w, rs, err = r.s.SetSignInSecret(ctx, secret.New([]byte(fixtureSecret)))
	if err != nil || w || rs {
		t.Errorf("the same value: written %t restarted %t err %v, want neither", w, rs, err)
	}
	unchanged()
	r.noLifecycle()
	// A write that fails names the path and is a *SecretWriteError.
	if err := os.Remove(r.s.signInSecretPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(r.s.signInSecretPath(), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	var we *SecretWriteError
	if _, _, err := r.s.SetSignInSecret(ctx, secret.New([]byte(fixtureSecret))); !errors.As(err, &we) || we.Path != r.s.signInSecretPath() {
		t.Errorf("a failed write = %v, want a *SecretWriteError naming %s", err, r.s.signInSecretPath())
	} else {
		errs = append(errs, err)
	}
	r.logs.mu.Lock()
	defer r.logs.mu.Unlock()
	for _, rec := range r.logs.recs {
		for k, v := range rec {
			if strings.Contains(v, fixtureSecret) {
				t.Errorf("log field %s carries the secret: %v", k, rec)
			}
		}
	}
	for _, err := range errs {
		if strings.Contains(err.Error(), fixtureSecret) {
			t.Errorf("an error carries the secret: %v", err)
		}
	}
}

// routeStub is a TLS Headscale stand-in: /health passes, /oidc/callback
// answers code (a 302 to /elsewhere, which answers 400, when code is 302; a
// dropped connection when code is 0), and every request is counted by path.
type routeStub struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits map[string]int
	code int
}

func newRouteStub(t *testing.T, ca *tlsca.CA, code int) *routeStub {
	t.Helper()
	st := &routeStub{hits: map[string]int{}, code: code}
	paths, err := ca.MintLeafToDisk(filepath.Join(t.TempDir(), "leaf"), tlsca.LeafSpec{Usage: tlsca.UsageServer,
		CommonName: "127.0.0.1", IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(paths.CertPath, paths.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	st.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.hits[r.URL.Path]++
		code := st.code
		st.mu.Unlock()
		switch r.URL.Path {
		case "/health":
			_, _ = w.Write([]byte(`{"status":"pass"}`))
		case "/oidc/callback":
			switch code {
			case 0:
				c, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = c.Close()
				}
			case http.StatusFound:
				http.Redirect(w, r, "/elsewhere", http.StatusFound)
			default:
				w.WriteHeader(code)
			}
		case "/elsewhere":
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	st.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	st.srv.StartTLS()
	t.Cleanup(st.srv.Close)
	return st
}

func (st *routeStub) count(path string) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.hits[path]
}

func (st *routeStub) set(code int) {
	st.mu.Lock()
	st.code = code
	st.mu.Unlock()
}

// probedSupervisor is a sign-in supervisor whose health and route probes
// reach st, over a fake docker with a running container.
func probedSupervisor(t *testing.T, ca *tlsca.CA, st *routeStub, fd *fakeDocker) *DockerSupervisor {
	t.Helper()
	s := newTestSupervisor(t, fd, withSignIn(ca, testSignIn(t)), func(c *DockerSupervisorConfig) {
		c.ListenAddr = st.srv.Listener.Addr().String()
	})
	s.probe = s.healthOK
	fd.containerExists, fd.containerState = true, "running"
	return s
}

// TC-1035-09: the three-way reading. 400 is built and 404 not built; 500, a
// 302 (read as returned, never followed) and a dropped connection are
// errors. Running and StartedAt come from docker inspect, whose failure is
// an error, and Rendered follows the secret file.
func TestSignInFact_TC1035_09(t *testing.T) {
	ca := testCA(t)
	for _, tc := range []struct {
		name    string
		code    int
		want    Provider
		wantErr bool
	}{
		{"400 is built", http.StatusBadRequest, ProviderBuilt, false},
		{"404 is not built", http.StatusNotFound, ProviderNotBuilt, false},
		{"500 is unknown", http.StatusInternalServerError, ProviderUnknown, true},
		{"302 is unknown and not followed", http.StatusFound, ProviderUnknown, true},
		{"a transport error is unknown", 0, ProviderUnknown, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newRouteStub(t, ca, tc.code)
			fd := newFakeDocker()
			s := probedSupervisor(t, ca, st, fd)
			fd.starts = 7
			f, err := s.SignInFact(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("SignInFact = %+v, %v; want error %t", f, err, tc.wantErr)
			}
			if err == nil && (f.Provider != tc.want || !f.Running || !f.Healthy || f.StartedAt != "2026-12-22T10:00:07.000000000Z" || f.Rendered) {
				t.Errorf("SignInFact = %+v, want %v, running, healthy, started 10:00:07, not rendered", f, tc.want)
			}
			if n := st.count("/elsewhere"); n != 0 {
				t.Errorf("the probe followed the redirect (%d requests to its target)", n)
			}
		})
	}
	t.Run("rendered follows the file", func(t *testing.T) {
		st := newRouteStub(t, ca, http.StatusBadRequest)
		fd := newFakeDocker()
		s := probedSupervisor(t, ca, st, fd)
		writeSecretFile(t, s, fixtureSecret)
		if f, err := s.SignInFact(context.Background()); err != nil || !f.Rendered {
			t.Errorf("with the file: %+v, %v; want rendered", f, err)
		}
	})
	t.Run("stopped is not running and not probed", func(t *testing.T) {
		st := newRouteStub(t, ca, http.StatusBadRequest)
		fd := newFakeDocker()
		s := probedSupervisor(t, ca, st, fd)
		fd.containerState = "exited"
		if f, err := s.SignInFact(context.Background()); err != nil || f.Running || f.Healthy || f.Provider != ProviderUnknown {
			t.Errorf("stopped: %+v, %v", f, err)
		}
		if st.count("/health")+st.count("/oidc/callback") != 0 {
			t.Error("a stopped container was probed")
		}
	})
	t.Run("an inspect failure is an error", func(t *testing.T) {
		st := newRouteStub(t, ca, http.StatusBadRequest)
		fd := newFakeDocker()
		s := probedSupervisor(t, ca, st, fd)
		fd.errOnCmd["inspect"] = errors.New("Cannot connect to the Docker daemon")
		if _, err := s.SignInFact(context.Background()); err == nil {
			t.Error("an inspect failure gave a reading")
		}
	})
}

// TC-1035-10: Observe probes once per container start. A settled reading is
// kept for its StartedAt while docker inspect runs on every call; a new
// StartedAt probes once more; an unknown reading is asked again. The reading
// is paused (rendered, healthy, 404), so the door is asked on every Observe,
// and it adds no request to Headscale.
func TestSignInWatch_TC1035_10_ProbeOncePerStart(t *testing.T) {
	ca := testCA(t)
	st := newRouteStub(t, ca, http.StatusNotFound)
	fd := newFakeDocker()
	s := probedSupervisor(t, ca, st, fd)
	writeSecretFile(t, s, fixtureSecret)
	door := &fakeDoor{}
	w, err := NewSignInWatch(SignInWatchDeps{Coordinator: s, Secrets: &fakeSecrets{}, Door: door, Now: time.Now, Log: discardLog()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	inspects := func() int {
		n := 0
		for _, c := range fd.snapshot() {
			if len(c.Args) > 0 && c.Args[0] == "inspect" {
				n++
			}
		}
		return n
	}
	for range 4 {
		w.Observe(ctx)
	}
	if h, c, i := st.count("/health"), st.count("/oidc/callback"), inspects(); h != 1 || c != 1 || i != 4 {
		t.Errorf("four checks of one start: %d /health, %d /oidc/callback, %d inspects; want 1, 1, 4", h, c, i)
	}
	if n := door.count(); n != 4 {
		t.Errorf("four checks of a paused reading asked the door %d times, want 4", n)
	}
	fd.mu.Lock()
	fd.starts++
	fd.mu.Unlock()
	w.Observe(ctx)
	w.Observe(ctx)
	if h, c := st.count("/health"), st.count("/oidc/callback"); h != 2 || c != 2 {
		t.Errorf("after a new start: %d /health, %d /oidc/callback; want 2, 2", h, c)
	}
	if n := door.count(); n != 6 {
		t.Errorf("six checks of a paused reading asked the door %d times, want 6", n)
	}
	fd.mu.Lock()
	fd.starts++
	fd.mu.Unlock()
	st.set(http.StatusInternalServerError)
	w.Observe(ctx)
	w.Observe(ctx)
	if c := st.count("/oidc/callback"); c != 4 {
		t.Errorf("an unknown reading is kept: %d /oidc/callback requests, want 4", c)
	}
	if _, _, _, err := w.Cond(ctx); err == nil {
		t.Error("Cond after an unknown reading gave no error")
	}
}
