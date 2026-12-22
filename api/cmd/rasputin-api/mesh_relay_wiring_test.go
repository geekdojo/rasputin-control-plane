package main

import (
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
)

// The composition root's half of geekdojo/geekdojo-brain#1039: the
// port-less public address, the node and loopback addresses wired apart, the
// relay only on the self-hosted appliance path, and its bounded transport.

// meshEnvClear clears the settings that select or override a mesh backend.
func meshEnvClear(t *testing.T) {
	t.Helper()
	for _, k := range []string{"RASPUTIN_HEADSCALE_URL", "RASPUTIN_HEADSCALE_API_KEY", "RASPUTIN_HEADSCALE_SUPERVISOR",
		"RASPUTIN_HEADSCALE_LISTEN_ADDR", "RASPUTIN_HEADSCALE_IMAGE", "RASPUTIN_HEADSCALE_CONTAINER", "RASPUTIN_CLUSTER_ID"} {
		t.Setenv(k, "")
	}
}

// TC-1039-19: on the appliance path the public address is port-less, nodes
// and the admin client keep Headscale's own listener, and the control plane
// and the relay reach it on loopback.
func TestMeshWiring_TC1039_19_TwoAddresses(t *testing.T) {
	meshEnvClear(t)
	t.Setenv("RASPUTIN_CLUSTER_ID", "ci")
	cp := tlscatest.Controlplane(t, filepath.Join(t.TempDir(), "trust"))
	sup, err := newDockerSupervisor(t.TempDir(), cp, testMeshDocker(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := sup.ServerURL(); got != "https://ci.local" {
		t.Errorf("server_url %q, want https://ci.local", got)
	}
	mw, err := wireSelfHostedMesh(t.TempDir(), cp, "dev@example.com", testMeshDocker(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"login":         {mw.login, "https://ci.local"},
		"nodeLogin":     {mw.nodeLogin, "https://ci.local:18080"},
		"selfLogin":     {mw.selfLogin, "https://127.0.0.1:18080"},
		"relayUpstream": {mw.relayUpstream, "https://127.0.0.1:18080"},
	} {
		if c[0] != c[1] {
			t.Errorf("meshWiring.%s %q, want %q", name, c[0], c[1])
		}
	}
	if mw.relayTLS == nil || mw.relayTLS.RootCAs == nil {
		t.Error("the relay has no trust for Headscale's leaf")
	}
	if got := selfHostedAdminClientConfig(sup, "k", sup.MintSessionAPIKey, mw.relayTLS).BaseURL; got != "https://ci.local:18080" {
		t.Errorf("the admin client's base %q, want https://ci.local:18080", got)
	}
	// /api/mesh/state serves Config().LoginServer verbatim
	// (TestHandleMeshState_*); main gives it mw.login.
	svc := mesh.NewService(mesh.Config{LoginServer: mw.login, NodeLoginServer: mw.nodeLogin, SelfLoginServer: mw.selfLogin},
		nil, mw.client, mw.sup)
	if got := svc.Config().LoginServer; got != "https://ci.local" {
		t.Errorf("the mesh state's loginServer %q", got)
	}
	relay, err := meshRelay(mw, consoleHost(), slog.New(slog.DiscardHandler))
	if err != nil || relay == nil {
		t.Fatalf("meshRelay = %v, %v; want a relay", relay, err)
	}
}

// TC-1039-20: mock, external and dev self-hosted with no cluster id mount
// no relay, :443's sites still build, and each serves one address as today.
func TestMeshWiring_TC1039_20_NoRelayOffTheAppliance(t *testing.T) {
	cp := tlscatest.Controlplane(t, filepath.Join(t.TempDir(), "trust"))
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		wire func(t *testing.T) (meshWiring, error)
		want func(mw meshWiring) string
	}{
		{"mock", func(t *testing.T) (meshWiring, error) {
			return wireMockMesh(t.TempDir(), "https://mesh.rasputin.local")
		},
			func(meshWiring) string { return "https://mesh.rasputin.local" }},
		{"external", func(t *testing.T) (meshWiring, error) {
			return wireExternalMesh(t.TempDir(), cp, "https://mesh.rasputin.local", "https://hs.example", "hskey-test", testMeshDocker(t))
		}, func(meshWiring) string { return "https://hs.example" }},
		{"dev docker", func(t *testing.T) (meshWiring, error) {
			return wireSelfHostedMesh(t.TempDir(), cp, "https://mesh.rasputin.local", testMeshDocker(t))
		}, func(mw meshWiring) string { return mw.docker.ServerURL() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meshEnvClear(t)
			t.Setenv("RASPUTIN_HEADSCALE_LISTEN_ADDR", "127.0.0.1:18080")
			mw, err := tc.wire(t)
			if err != nil {
				t.Fatal(err)
			}
			relay, err := meshRelay(mw, consoleHost(), slog.New(slog.DiscardHandler))
			if err != nil || relay != nil {
				t.Fatalf("meshRelay = %v, %v; want none", relay, err)
			}
			if _, err := doorSites(http.NotFoundHandler(), table, true, nil, nil, consoleHost(), relay, slog.New(slog.DiscardHandler)); err != nil {
				t.Errorf("doorSites refused the wiring: %v", err)
			}
			if got, want := mw.login, tc.want(mw); got != want || want == "" {
				t.Errorf("login %q, want %q", got, want)
			}
			if tc.name == "dev docker" && (mw.nodeLogin != mw.login || mw.login != "https://127.0.0.1:18080") {
				t.Errorf("dev docker serves %q and enrols nodes at %q; want one address", mw.login, mw.nodeLogin)
			}
		})
	}
}

// TC-1039-30: the relay's transport bounds each call's dial, handshake and
// response-header wait, trusts only the pool given, uses no proxy and no
// HTTP/2; the wired relay carries meshRelayCallLifetime in all three.
func TestMeshRelayTransport_TC1039_30(t *testing.T) {
	pool := x509.NewCertPool()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	check := func(t *testing.T, tr meshTransport, d time.Duration) {
		t.Helper()
		if tr.dialer == nil || tr.dialer.Timeout != d || tr.TLSHandshakeTimeout != d || tr.ResponseHeaderTimeout != d {
			t.Errorf("bounds dial %v, handshake %v, headers %v; want %v", tr.dialer, tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout, d)
		}
		if tr.DialContext == nil {
			t.Error("the transport does not dial through its dialer")
		}
		if tr.Proxy != nil || tr.ForceAttemptHTTP2 || tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs != pool {
			t.Errorf("proxy %v, h2 %v, roots %v", tr.Proxy != nil, tr.ForceAttemptHTTP2, tr.TLSClientConfig)
		}
	}
	check(t, meshRelayTransport(tlsCfg, 7*time.Second), 7*time.Second)

	cfg, ok, err := meshRelayConfig(meshWiring{relayUpstream: "https://127.0.0.1:18080", relayTLS: tlsCfg}, "ci.local", slog.New(slog.DiscardHandler))
	if err != nil || !ok {
		t.Fatalf("meshRelayConfig = %v, %v", ok, err)
	}
	tr, isMesh := cfg.Transport.(meshTransport)
	if !isMesh {
		t.Fatalf("the wired transport is %T", cfg.Transport)
	}
	check(t, tr, meshRelayCallLifetime)
	if cfg.Upstream.String() != "https://127.0.0.1:18080" || cfg.Log == nil || cfg.IDs == nil || cfg.IDs() == "" {
		t.Errorf("wired relay config %+v", cfg)
	}
	if _, _, err := meshRelayConfig(meshWiring{relayUpstream: "https://[::1", relayTLS: tlsCfg}, "ci.local", slog.New(slog.DiscardHandler)); err == nil {
		t.Error("an unparseable upstream was accepted")
	}
}
