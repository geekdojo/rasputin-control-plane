package mesh

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Headscale's server_url is the port-less console address
// (geekdojo/geekdojo-brain#1039, C30): the rendered config, the relay map,
// the two addresses the supervisor derives, and the enrol addresses.

// TC-1039-15: on an appliance (ServerURL https://ci.local, HTTPS mode) the
// config carries the port-less server_url, the automatic relay region off and
// the rendered relay file in derp.paths, and no trusted_proxies key. Every
// other line is the golden render's (testdata/headscale-config.golden), whose
// diff against origin/main is exactly the two derp lines.
func TestRenderConfig_TC1039_15_PortlessServerURL(t *testing.T) {
	ca := tlscatest.Controlplane(t, filepath.Join(t.TempDir(), "trust"))
	s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir(), ClusterID: "home1", ServerURL: "https://ci.local", MeshCA: ca})
	if err != nil {
		t.Fatal(err)
	}
	body, err := s.renderConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(body)
	for _, want := range []string{
		"server_url: https://ci.local\n",
		"    automatically_add_embedded_derp_region: false\n",
		"  paths: [/etc/headscale/derp.yaml]\n",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("the config lacks %q", want)
		}
	}
	if strings.Contains(cfg, "trusted_proxies") {
		t.Error("the config sets trusted_proxies")
	}
	golden, err := os.ReadFile("testdata/headscale-config.golden")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(
		"server_url: http://192.0.2.1:8080\n", "server_url: https://ci.local\n",
		`tls_cert_path: ""`, `tls_cert_path: "/etc/headscale-certs/leaf.pem"`,
		`tls_key_path: ""`, `tls_key_path: "/etc/headscale-certs/leaf.key"`,
	).Replace(string(golden))
	if cfg != want {
		t.Errorf("the config differs from the golden render beyond server_url and the leaf paths:\n%s", cfg)
	}
}

// derpMap mirrors tailcfg.DERPMap's fields at v1.102.4 with no yaml tags, as
// Headscale's loader decodes the file (yaml.v3, so each key is the field name
// lowercased).
type derpMap struct {
	Regions map[int]*struct {
		RegionID   int
		RegionCode string
		RegionName string
		Nodes      []*struct {
			Name     string
			RegionID int
			HostName string
			DERPPort int
			STUNPort int
		}
	}
}

// TC-1039-16: Start renders the relay map beside config.yaml at the listen
// port, and a relay file that cannot be written fails Start before any docker
// command.
func TestStart_TC1039_16_RelayFile(t *testing.T) {
	for _, tc := range []struct {
		listen string
		port   int
	}{{"0.0.0.0:18080", 18080}, {"127.0.0.1:28080", 28080}} {
		t.Run(tc.listen, func(t *testing.T) {
			fd := newFakeDocker()
			s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) {
				c.ListenAddr, c.ServerURL = tc.listen, "https://ci.local"
			})
			if err := s.Start(t.Context()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			b, err := os.ReadFile(filepath.Join(s.cfg.StateDir, "config", "derp.yaml"))
			if err != nil {
				t.Fatalf("the relay file beside config.yaml: %v", err)
			}
			var m derpMap
			if err := yaml.Unmarshal(b, &m); err != nil {
				t.Fatalf("decode the relay file: %v\n%s", err, b)
			}
			r := m.Regions[999]
			if len(m.Regions) != 1 || r == nil || r.RegionID != 999 || r.RegionCode != "rasputin" || r.RegionName != "Rasputin Embedded DERP" || len(r.Nodes) != 1 {
				t.Fatalf("relay map %s, want region 999 rasputin with one node", b)
			}
			if n := r.Nodes[0]; n.Name != "999" || n.RegionID != 999 || n.HostName != "ci.local" || n.DERPPort != tc.port || n.STUNPort != 3478 {
				t.Errorf("relay node %+v, want 999 in region 999 at ci.local, derp %d, stun 3478", *n, tc.port)
			}
		})
	}
	t.Run("unwritable", func(t *testing.T) {
		fd := newFakeDocker()
		s := newTestSupervisor(t, fd, func(c *DockerSupervisorConfig) { c.ServerURL = "https://ci.local" })
		// The relay file's path is a directory, so it can be neither read nor
		// replaced, even as root, where a read-only directory would not stop
		// the write.
		if err := os.MkdirAll(filepath.Join(s.cfg.StateDir, "config", "derp.yaml"), 0o755); err != nil {
			t.Fatal(err)
		}
		err := s.Start(t.Context())
		if err == nil || !strings.Contains(err.Error(), filepath.Join("config", "derp.yaml")) {
			t.Fatalf("Start = %v, want the relay file's write error", err)
		}
		if calls := fd.snapshot(); len(calls) != 0 {
			t.Errorf("docker ran %d commands before the failure: %v", len(calls), calls)
		}
	})
	t.Run("refused values", func(t *testing.T) {
		for _, c := range []struct {
			host       string
			derp, stun int
		}{{"", 18080, 3478}, {"ci.local", 0, 3478}, {"ci.local", 18080, 70000}} {
			if _, err := renderRelayFile(c.host, c.derp, c.stun); err == nil {
				t.Errorf("renderRelayFile(%q, %d, %d) rendered", c.host, c.derp, c.stun)
			}
		}
	})
}

// TC-1039-17: NodeURL keeps ServerURL's host at the listen port, and
// LoopbackURL is the health probe's base.
func TestAddresses_TC1039_17(t *testing.T) {
	ca := tlscatest.Controlplane(t, filepath.Join(t.TempDir(), "trust"))
	for _, tc := range []struct{ listen, node, loop string }{
		{"0.0.0.0:18080", "https://ci.local:18080", "https://127.0.0.1:18080"},
		{"127.0.0.1:18080", "https://ci.local:18080", "https://127.0.0.1:18080"},
		{"0.0.0.0:28080", "https://ci.local:28080", "https://127.0.0.1:28080"},
	} {
		s, err := newSup(DockerSupervisorConfig{StateDir: t.TempDir(), ServerURL: "https://ci.local", ListenAddr: tc.listen, MeshCA: ca})
		if err != nil {
			t.Fatal(err)
		}
		if got := s.NodeURL(); got != tc.node {
			t.Errorf("listen %s: NodeURL %q, want %q", tc.listen, got, tc.node)
		}
		if got := s.LoopbackURL(); got != tc.loop {
			t.Errorf("listen %s: LoopbackURL %q, want %q", tc.listen, got, tc.loop)
		}
		if got := s.healthURL(); got != tc.loop+"/health" {
			t.Errorf("listen %s: healthURL %q, want LoopbackURL's base", tc.listen, got)
		}
		if got := s.ServerURL(); got != "https://ci.local" {
			t.Errorf("ServerURL %q", got)
		}
	}
}

// TC-1039-18: with server_url port-less, every node but the control plane
// enrols at NodeLoginServer and the control plane at SelfLoginServer; with
// both empty the values are today's. No command carries an empty address.
func TestEnrollDispatch_TC1039_18_LoginServers(t *testing.T) {
	for _, set := range []struct {
		name               string
		login, node, self  string
		wantNode, wantSelf string
	}{
		{"port-less", "https://ci.local", "https://ci.local:18080", "https://127.0.0.1:18080", "https://ci.local:18080", "https://127.0.0.1:18080"},
		{"empty fallback", "https://ci.local:18080", "", "", "https://ci.local:18080", "https://127.0.0.1:18080"},
	} {
		for _, n := range []struct {
			id   string
			role proto.NodeRole
		}{{"cp1", proto.RoleControlPlane}, {"c01", proto.RoleCompute}, {"stor1", proto.RoleStorage}, {"fw", proto.RoleFirewall}} {
			t.Run(set.name+"/"+string(n.role), func(t *testing.T) {
				f := newRoleFixtureWith(t, func(c *Config) {
					c.LoginServer, c.NodeLoginServer, c.SelfLoginServer = set.login, set.node, set.self
				})
				f.node(t, n.id, n.role, "100.64.0.5")
				j, _ := f.enrol(t, n.id)
				if j.Status != jobs.StatusSucceeded {
					t.Fatalf("enrol %s: %s (%s)", n.id, j.Status, j.Error)
				}
				cmds := f.received(n.id)
				if len(cmds) != 1 {
					t.Fatalf("%d commands, want 1", len(cmds))
				}
				want := set.wantNode
				if n.role == proto.RoleControlPlane {
					want = set.wantSelf
				}
				if cmds[0].LoginServer == "" || cmds[0].LoginServer != want {
					t.Errorf("%s (%s) enrols at %q, want %q", n.id, n.role, cmds[0].LoginServer, want)
				}
			})
		}
	}
}
