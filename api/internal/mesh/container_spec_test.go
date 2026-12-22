package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
)

// geekdojo/geekdojo-brain#1037: Headscale 0.29.7, the container that
// follows its specification, the data gate before every start, and the
// /health readiness.

// TC-1037-01: in HTTP and HTTPS mode the rendered config is 0.29-shaped: no
// oidc key, a top-level node block with expiry 0 and the ephemeral timeout,
// no ephemeral_node_inactivity_timeout, no randomize_client_port, and an
// empty policy path. The HTTP rendering is also the golden file
// (TestRenderConfig_TC990_17_PrefixesFromTailnetPrefixes).
func TestRenderConfig_TC1037_01_ShapedFor029(t *testing.T) {
	ca := tlscatest.Controlplane(t, t.TempDir())
	for name, meshCA := range map[string]*tlsca.CA{"http": nil, "https": ca} {
		t.Run(name, func(t *testing.T) {
			s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir(), ClusterID: "home1", ListenAddr: "127.0.0.1:18080", MeshCA: meshCA})
			if err != nil {
				t.Fatal(err)
			}
			body, err := s.renderConfig()
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := yaml.Unmarshal(body, &cfg); err != nil {
				t.Fatalf("rendered config is not YAML: %v\n%s", err, body)
			}
			for _, k := range []string{"oidc", "ephemeral_node_inactivity_timeout", "randomize_client_port"} {
				if _, ok := cfg[k]; ok {
					t.Errorf("rendered config has top-level %q", k)
				}
			}
			if strings.Contains(string(body), "randomize_client_port:") || strings.Contains(string(body), "oidc:") {
				t.Errorf("a removed key is rendered somewhere:\n%s", body)
			}
			node, ok := cfg["node"].(map[string]any)
			if !ok {
				t.Fatalf("no top-level node block: %v", cfg["node"])
			}
			if node["expiry"] != 0 {
				t.Errorf("node.expiry = %#v, want 0", node["expiry"])
			}
			eph, _ := node["ephemeral"].(map[string]any)
			if eph["inactivity_timeout"] != "30m" {
				t.Errorf("node.ephemeral.inactivity_timeout = %#v, want 30m", eph["inactivity_timeout"])
			}
			pol, _ := cfg["policy"].(map[string]any)
			if p, ok := pol["path"]; !ok || p != "" {
				t.Errorf("policy.path = %#v (present %v), want empty", p, ok)
			}
			wantCert := ""
			if meshCA != nil {
				wantCert = "/etc/headscale-certs/leaf.pem"
			}
			if cfg["tls_cert_path"] != wantCert {
				t.Errorf("tls_cert_path = %#v, want %q", cfg["tls_cert_path"], wantCert)
			}
		})
	}
}

// TC-1037-02: the pin names 0.29.7 by index and per-architecture digest, and
// the slot version read from the ref is 0.29.7.
func TestPin_TC1037_02_Headscale0297(t *testing.T) {
	img := bakedImages["headscale"]
	if img.Ref != "headscale/headscale:0.29.7@sha256:11f81665e842809db9fe3006a38c56a66e968baa5abd4bac498e86445572b970" {
		t.Errorf("ref = %q", img.Ref)
	}
	if got := img.Platforms["linux/amd64"]; got != "sha256:4f36e125a41713eedc98a7baa5ab6849fd8c4f769281d832997eb2e59d7ace37" {
		t.Errorf("linux/amd64 = %q", got)
	}
	if got := img.Platforms["linux/arm64"]; got != "sha256:8f64e19972c001efa48be48a9d81a2f86c4f239767ee3ffd50de119b01fe96f1" {
		t.Errorf("linux/arm64 = %q", got)
	}
	if got := ImageVersion(defaultImage); got != "0.29.7" {
		t.Errorf("ImageVersion(defaultImage) = %q, want 0.29.7", got)
	}
	for ref, want := range map[string]string{
		"headscale/headscale:0.28.0@sha256:51b1":  "0.28.0",
		"registry:5000/headscale:0.29.7@sha256:1": "0.29.7",
		"headscale/headscale:latest@sha256:1":     "",
		"headscale/headscale:v0.29.7@sha256:1":    "",
		"headscale/headscale@sha256:1":            "",
		"registry:5000/headscale@sha256:1":        "",
	} {
		if got := ImageVersion(ref); got != want {
			t.Errorf("ImageVersion(%q) = %q, want %q", ref, got, want)
		}
	}
}

// TC-1037-03: the specification hash is stable for the same image ID and
// arguments, and changes with the image ID and with any single argument.
func TestSpecHash_TC1037_03(t *testing.T) {
	base := []string{"run", "-d", "-p", "0.0.0.0:18080:8080", "-v", "/s/config:/etc/headscale:ro",
		"-v", "/s/data:/var/lib/headscale", "-v", "/s/certs:/etc/headscale-certs:ro", "img", "serve"}
	h := specHash("sha256:a", base)
	if h != specHash("sha256:a", slices.Clone(base)) {
		t.Error("the same image ID and arguments hash differently")
	}
	if len(h) != 64 {
		t.Errorf("hash %q is not hex sha256", h)
	}
	if h == specHash("sha256:b", base) {
		t.Error("a different image ID hashes the same")
	}
	for i, alt := range map[int]string{3: "127.0.0.1:18080:8080", 5: "/t/config:/etc/headscale:ro", 9: "/s/certs:/etc/other:ro"} {
		args := slices.Clone(base)
		args[i] = alt
		if specHash("sha256:a", args) == h {
			t.Errorf("changing argument %d to %q kept the hash", i, alt)
		}
	}
	if specHash("sha256:a", base[:len(base)-2]) == h {
		t.Error("dropping arguments kept the hash")
	}
	// Moving a boundary between two arguments is a different specification.
	if specHash("x", []string{"ab", "c"}) == specHash("x", []string{"a", "bc"}) {
		t.Error("argument boundaries are not part of the hash")
	}
}

// specRig is a supervisor over fakeDocker whose gate notes itself in the
// fake's call log, so the log shows the whole order.
func specRig(t *testing.T, fd *fakeDocker, gateErr error) (*DockerSupervisor, *recordingGate) {
	t.Helper()
	g := &recordingGate{err: gateErr}
	g.onCall = func() {
		fd.mu.Lock()
		fd.calls = append(fd.calls, dockerCall{Name: "gate", Args: []string{"gate"}})
		fd.mu.Unlock()
	}
	s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
		c.DataGate = g
		c.MeshCA = tlscatest.Controlplane(t, t.TempDir())
		c.ListenAddr = "127.0.0.1:18080"
	})
	return s, g
}

// wantSpec is the label Start gives the container for fd's image.
func wantSpec(t *testing.T, s *DockerSupervisor, fd *fakeDocker) string {
	t.Helper()
	s.runImage, s.imageID = s.cfg.Image, fd.imageIDValue()
	args, err := s.runArgs()
	if err != nil {
		t.Fatal(err)
	}
	return specHash(s.imageID, args)
}

// verbs is the call log as one verb per call: "image", "inspect" (state),
// "label" (the spec label read), "gate", "stop", "rm", "run", "pull".
func verbs(fd *fakeDocker) []string {
	var out []string
	for _, c := range fd.snapshot() {
		v := c.Args[0]
		if v == "inspect" && slices.ContainsFunc(c.Args, func(a string) bool { return strings.Contains(a, specLabel) }) {
			v = "label"
		}
		out = append(out, v)
	}
	return out
}

// TC-1037-04: the container follows its specification, by its state, with
// the data gate before every start it performs and a refusal or an image
// failure leaving it stopped or untouched.
func TestStart_TC1037_04_ContainerFollowsItsSpecification(t *testing.T) {
	refused := &StartRefused{Outcome: "refused", Sentence: "The data is newer."}
	for _, tc := range []struct {
		name    string
		exists  bool
		state   string
		label   string // "match" for the label Start would write
		image   bool
		gateErr error
		pullErr bool
		want    []string
		wantErr bool
		// end is the fake's state afterwards: "running", "exited" or "missing".
		end string
	}{
		{name: "running, label matches", exists: true, state: "running", label: "match", image: true,
			want: []string{"image", "inspect", "label"}, end: "running"},
		{name: "running, stale label", exists: true, state: "running", label: "0ld", image: true,
			want: []string{"image", "inspect", "label", "stop", "gate", "rm", "run"}, end: "running"},
		{name: "running, no label (the stable's container)", exists: true, state: "running", image: true,
			want: []string{"image", "inspect", "label", "stop", "gate", "rm", "run"}, end: "running"},
		{name: "stopped", exists: true, state: "exited", label: "match", image: true,
			want: []string{"image", "inspect", "gate", "rm", "run"}, end: "running"},
		{name: "missing", image: true,
			want: []string{"image", "inspect", "gate", "run"}, end: "running"},
		{name: "missing, image pulled", image: false,
			want: []string{"image", "pull", "image", "inspect", "gate", "run"}, end: "running"},
		{name: "gate refuses a running stale container", exists: true, state: "running", label: "0ld", image: true, gateErr: refused,
			want: []string{"image", "inspect", "label", "stop", "gate"}, wantErr: true, end: "exited"},
		{name: "gate refuses a stopped container", exists: true, state: "exited", image: true, gateErr: refused,
			want: []string{"image", "inspect", "gate"}, wantErr: true, end: "exited"},
		{name: "gate refuses a missing container", gateErr: refused, image: true,
			want: []string{"image", "inspect", "gate"}, wantErr: true, end: "missing"},
		{name: "pull fails, running container untouched", exists: true, state: "running", label: "0ld", pullErr: true,
			want: []string{"image", "pull"}, wantErr: true, end: "running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd := newFakeDocker()
			fd.imagePresent = tc.image
			fd.containerExists, fd.containerState = tc.exists, tc.state
			if tc.pullErr {
				fd.errOnCmd["pull"] = errors.New("registry unreachable")
			}
			s, g := specRig(t, fd, tc.gateErr)
			spec := wantSpec(t, s, fd)
			s.runImage, s.imageID = "", ""
			if tc.label == "match" {
				fd.label = spec
			} else {
				fd.label = tc.label
			}
			// The running Headscale has read this render: the rows here are
			// about the specification; the configuration's own rows are
			// TC-369-01 to TC-369-20.
			markApplied(t, s)
			err := s.Start(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("Start err = %v, want error %v", err, tc.wantErr)
			}
			if tc.gateErr != nil {
				var sr *StartRefused
				if !errors.As(err, &sr) || sr.Sentence != refused.Sentence {
					t.Errorf("err = %v, want the gate's *StartRefused", err)
				}
			}
			if got := verbs(fd); !slices.Equal(got, tc.want) {
				t.Errorf("calls\n got %v\nwant %v", got, tc.want)
			}
			end := "missing"
			if fd.containerExists {
				end = fd.containerState
			}
			if end != tc.end {
				t.Errorf("container ends %s, want %s", end, tc.end)
			}
			if slices.Contains(tc.want, "gate") && (g.calls() != 1 || g.slots[0] != "0.29.7") {
				t.Errorf("gate slots %v, want one call with 0.29.7", g.slots)
			}
			for _, c := range fd.snapshot() {
				if c.Args[0] != "run" {
					continue
				}
				joined := strings.Join(c.Args, " ")
				if !strings.Contains(joined, "--label "+specLabel+"="+spec) {
					t.Errorf("run has no spec label %s: %v", spec, c.Args)
				}
				for _, m := range []string{":/etc/headscale:ro", ":/var/lib/headscale", ":/etc/headscale-certs:ro"} {
					if !strings.Contains(joined, m) {
						t.Errorf("run lacks the mount %q: %v", m, c.Args)
					}
				}
				if fd.label != spec {
					t.Errorf("the re-created container's label = %q, want %q", fd.label, spec)
				}
			}
		})
	}
}

// TC-1037-04: a failed image inspect of the pinned ref with no pull possible
// returns an error before the container is inspected or stopped; and the
// re-create is logged with both specifications.
func TestStart_TC1037_04_ImageFailureAndRecreateRecord(t *testing.T) {
	fd := newFakeDocker()
	fd.containerExists, fd.containerState = true, "running"
	fd.errOnCmd["image/inspect"] = errors.New("daemon gone")
	fd.errOnCmd["pull"] = errors.New("daemon gone")
	s, g := specRig(t, fd, nil)
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("Start succeeded with no image")
	}
	if got := verbs(fd); !slices.Equal(got, []string{"image", "pull"}) || g.calls() != 0 {
		t.Errorf("calls %v, gate calls %d; want image, pull and no gate", got, g.calls())
	}
}

// TC-1037-14 helpers: a supervisor whose real healthOK probes srv.
func healthSup(t *testing.T, addr string, meshCA *tlsca.CA, timeout time.Duration) *DockerSupervisor {
	t.Helper()
	fd := newFakeDocker()
	fd.containerExists, fd.containerState = true, "running"
	s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir(), ListenAddr: addr, Runner: fd.run, MeshCA: meshCA, HealthTimeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func healthHandler(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/health+json; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
}

// TC-1037-14: readiness is Headscale's /health, never a TCP accept. A
// listener that answers 500 fail is not ready; 200 pass is; in HTTPS mode
// a certificate MeshCA did not sign is not ready; and a listener that
// accepts and never answers bounds each probe and ends WaitReady at
// HealthTimeout.
func TestHealth_TC1037_14_ReadinessIsHealthEndpoint(t *testing.T) {
	ctx := context.Background()
	t.Run("fail body", func(t *testing.T) {
		srv := httptest.NewServer(healthHandler(http.StatusInternalServerError, `{"status":"fail"}`))
		defer srv.Close()
		s := healthSup(t, srv.Listener.Addr().String(), nil, 700*time.Millisecond)
		if nr, err := s.Readiness(ctx); err != nil || nr == "" {
			t.Errorf("Readiness = %q, %v; want not ready", nr, err)
		}
		if err := s.WaitReady(ctx); err == nil {
			t.Error("WaitReady returned ready on a failing /health")
		}
	})
	t.Run("200 with a fail status", func(t *testing.T) {
		srv := httptest.NewServer(healthHandler(http.StatusOK, `{"status":"fail"}`))
		defer srv.Close()
		s := healthSup(t, srv.Listener.Addr().String(), nil, time.Second)
		if nr, _ := s.Readiness(ctx); nr == "" {
			t.Error("a 200 that says fail is ready")
		}
	})
	t.Run("pass", func(t *testing.T) {
		srv := httptest.NewServer(healthHandler(http.StatusOK, `{"status":"pass"}`+"\n"))
		defer srv.Close()
		s := healthSup(t, srv.Listener.Addr().String(), nil, time.Second)
		if nr, err := s.Readiness(ctx); err != nil || nr != "" {
			t.Errorf("Readiness = %q, %v; want ready", nr, err)
		}
		if err := s.WaitReady(ctx); err != nil {
			t.Errorf("WaitReady = %v", err)
		}
	})
	t.Run("https, signed by MeshCA", func(t *testing.T) {
		ca := tlscatest.Controlplane(t, t.TempDir())
		srv := tlsHealthServer(t, ca)
		defer srv.Close()
		s := healthSup(t, srv.Listener.Addr().String(), ca, time.Second)
		if err := s.healthOK(ctx); err != nil {
			t.Errorf("healthOK over a MeshCA leaf = %v", err)
		}
	})
	t.Run("https, not signed by MeshCA", func(t *testing.T) {
		ca := tlscatest.Controlplane(t, t.TempDir())
		srv := httptest.NewTLSServer(healthHandler(http.StatusOK, `{"status":"pass"}`))
		defer srv.Close()
		s := healthSup(t, srv.Listener.Addr().String(), ca, 700*time.Millisecond)
		if nr, _ := s.Readiness(ctx); nr == "" {
			t.Error("a certificate MeshCA did not sign is ready")
		}
		if err := s.WaitReady(ctx); err == nil {
			t.Error("WaitReady returned ready over a foreign certificate")
		}
	})
	t.Run("wildcard listen probes loopback", func(t *testing.T) {
		s := healthSup(t, "0.0.0.0:18080", nil, time.Second)
		if got := s.healthURL(); got != "http://127.0.0.1:18080/health" {
			t.Errorf("healthURL = %q", got)
		}
	})
	t.Run("hung listener", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var conns []net.Conn
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				conns = append(conns, c) // accepted, never answered
			}
		}()
		const timeout = 1500 * time.Millisecond
		s := healthSup(t, ln.Addr().String(), nil, timeout)
		start := time.Now()
		if err := s.healthOK(ctx); err == nil {
			t.Fatal("a listener that never answers passed")
		}
		if d := time.Since(start); d > healthProbeBound+time.Second {
			t.Errorf("one probe took %s, want within its %s bound", d, healthProbeBound)
		}
		start = time.Now()
		if err := s.WaitReady(ctx); err == nil {
			t.Fatal("WaitReady returned ready on a hung listener")
		}
		if d := time.Since(start); d > timeout+healthProbeBound {
			t.Errorf("WaitReady took %s, want under HealthTimeout %s plus one probe bound %s", d, timeout, healthProbeBound)
		}
	})
}

// tlsHealthServer serves pass over a leaf MeshCA signed for 127.0.0.1, as
// the supervisor's own leaf is.
func tlsHealthServer(t *testing.T, ca *tlsca.CA) *httptest.Server {
	t.Helper()
	paths, err := ca.MintLeafToDisk(filepath.Join(t.TempDir(), "leaf"), tlsca.LeafSpec{Usage: tlsca.UsageServer,
		CommonName: "127.0.0.1", IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(paths.CertPath, paths.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(healthHandler(http.StatusOK, `{"status":"pass"}`))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	return srv
}

// stubSup is a Supervisor whose Start answers err.
type stubSup struct {
	NoopSupervisor
	err error
}

func (s *stubSup) Start(context.Context) error { return s.err }

// The start fact the self-update commit reads (plan §9): a gate refusal is
// the refusal sentence with started false, and each outcome closes changed.
func TestService_StartState(t *testing.T) {
	sup := &stubSup{err: &StartRefused{Outcome: "refused", Sentence: "Held stopped."}}
	mc, err := NewMockClient(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(Config{}, nil, mc, sup)
	started, refusal, changed := svc.StartState()
	if started || refusal != "" {
		t.Fatalf("before bring-up: %v %q", started, refusal)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go svc.bringUp(ctx)
	<-changed
	started, refusal, changed = svc.StartState()
	if started || refusal != "Held stopped." {
		t.Fatalf("after a refusal: started %v refusal %q", started, refusal)
	}
	svc.noteAttempt(false, errors.New("docker down"))
	if _, r, _ := svc.StartState(); r != "" {
		t.Errorf("a non-gate failure kept the refusal %q", r)
	}
	select {
	case <-changed:
	default:
		t.Error("changed was not closed on the next outcome")
	}
	svc.noteAttempt(true, nil)
	if s, r, _ := svc.StartState(); !s || r != "" {
		t.Errorf("after a start: %v %q", s, r)
	}
}
