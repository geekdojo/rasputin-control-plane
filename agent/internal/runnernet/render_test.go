package runnernet

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s: %v (run with -update to create it)", name, err)
	}
	if string(got) != string(want) {
		t.Errorf("%s differs from its golden:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func indexOf(lines []string, pred func(string) bool) int {
	for i, l := range lines {
		if pred(l) {
			return i
		}
	}
	return -1
}

// TC-1218-05: the Squid config for each mode, with and without owner entries.
func TestTC1218_05_RenderSquidConf(t *testing.T) {
	inv := fixtureInventory(t)
	owner := []string{"203.0.113.7", "198.51.100.0/24", "example.org", "*.example.net"}
	for _, mode := range []string{ModeGitHub, ModeRegistries, ModeOpen} {
		for _, withOwner := range []bool{false, true} {
			name := "squid-" + mode
			spec := Spec{EgressMode: mode}
			if withOwner {
				name += "-owner"
				spec.EgressEntries = owner
			}
			t.Run(name, func(t *testing.T) {
				out := RenderSquidConf(mustPolicy(t, spec), inv)
				golden(t, name+".conf", out)
				L := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
				at := func(s string) int { return indexOf(L, func(l string) bool { return l == s }) }
				order := []int{
					at("http_access deny manager"),
					at("http_access deny to_private"),
					at("http_access deny CONNECT !port443"),
					at("http_access deny !CONNECT !port80"),
				}
				for i, x := range order {
					if x < 0 || (i > 0 && x <= order[i-1]) {
						t.Fatalf("deny lines out of order: %v", order)
					}
				}
				firstAllow := indexOf(L, func(l string) bool { return strings.HasPrefix(l, "http_access allow") })
				if firstAllow <= order[3] {
					t.Errorf("an allow line is ahead of the denies")
				}
				if L[len(L)-1] != "http_access deny all" {
					t.Errorf("last line %q", L[len(L)-1])
				}
				text := string(out)
				for _, must := range []string{
					"acl to_private dst 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4",
					"acl to_private dst ::/128 ::1 fc00::/7 fe80::/10 ff00::/8",
					"192.168.1.22", "fd7a:115c:a1e0::22", "100.64.0.1",
					"logformat rrp %rm %>rd %>rP %Ss/%>Hs",
					"pid_filename none", "cache_log stdio:/dev/stderr", "pinger_enable off",
					"netdb_filename none", "max_filedescriptors 1024", "memory_pools off", "cache deny all",
				} {
					if !strings.Contains(text, must) {
						t.Errorf("missing %q", must)
					}
				}
				if strings.Contains(text, "::ffff:0:0/96") || strings.Contains(text, "%ru") || strings.Contains(text, "%>ru") {
					t.Errorf("a mapped range or a URL path field is present")
				}
				if mode == ModeOpen {
					if !strings.Contains(text, "http_access allow all\n") || strings.Contains(text, "allow_name") && strings.Contains(text, "http_access allow allow_name") {
						t.Errorf("open mode must allow all and nothing else")
					}
					return
				}
				if !strings.Contains(text, "acl allow_name dstdomain -n github.com api.github.com") {
					t.Errorf("no dstdomain -n allow line")
				}
				if !strings.Contains(text, `acl allow_wild dstdom_regex -n -i \.actions\.githubusercontent\.com$`) {
					t.Errorf("no dstdom_regex -n -i allow line")
				}
				if withOwner {
					for _, must := range []string{"acl allow_ip dst -n 203.0.113.7 198.51.100.0/24", " example.org", `\.example\.net$`} {
						if !strings.Contains(text, must) {
							t.Errorf("owner entry missing: %q", must)
						}
					}
				}
			})
		}
	}
}

var ruleConfigs = []struct {
	name string
	spec Spec
}{
	{"alloff", Spec{EgressMode: ModeGitHub}},
	{"home", Spec{Home: true, EgressMode: ModeGitHub}},
	{"mesh", Spec{Mesh: true, EgressMode: ModeGitHub}},
	{"console", Spec{Console: true, EgressMode: ModeGitHub}},
	{"allon", Spec{Home: true, Mesh: true, Console: true, EgressMode: ModeGitHub}},
	{"home-narrowed", Spec{Home: true, HomeEntries: []string{"192.168.1.50:8080"}, EgressMode: ModeGitHub}},
	{"mesh-narrowed", Spec{Mesh: true, MeshEntries: []string{"100.64.0.0/10:80"}, EgressMode: ModeGitHub}},
}

// TC-1218-06: the rules for seven configurations, golden and structural.
func TestTC1218_06_RenderRules(t *testing.T) {
	inv := fixtureInventory(t)
	for _, c := range ruleConfigs {
		t.Run(c.name, func(t *testing.T) {
			p := mustPolicy(t, c.spec)
			rs := RenderRules("7", p, inv)
			golden(t, "rules-"+c.name+".v4", rs.Restore4)
			golden(t, "rules-"+c.name+".v6", rs.Restore6)
			n := names("7")
			var w, e []string
			for _, r := range rs.Checks {
				switch r.Chain {
				case n.WorkerChain:
					w = append(w, strings.Join(r.Args, " "))
				case n.EgressChain:
					e = append(e, strings.Join(r.Args, " "))
				}
			}
			bridges := []string{n.Internal, n.Egress}
			if p.anySwitch() {
				bridges = append(bridges, n.Switch)
			}
			v4, v6 := string(rs.Restore4), string(rs.Restore6)
			for _, br := range bridges {
				if !strings.Contains(v4, "-I PREROUTING 1 -i "+br+" -m addrtype --dst-type LOCAL -j DROP\n") {
					t.Errorf("no host deny on %s", br)
				}
				if !strings.Contains(v6, "-I PREROUTING 1 -i "+br+" -j DROP\n") {
					t.Errorf("no ip6 mangle drop on %s", br)
				}
			}
			if !strings.Contains(v4, "-I FORWARD 1 -i "+n.Egress+" -j "+n.EgressChain+"\n") {
				t.Errorf("no egress jump")
			}
			if !strings.HasPrefix(v6, "*mangle\n") {
				t.Errorf("IPv6 rules are not in mangle")
			}
			// RRP-e<id>.
			wantE := []string{"-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"}
			for _, a := range inv.Cluster {
				wantE = append(wantE, "-d "+a.String()+"/32 -j DROP")
			}
			for _, x := range []string{"-o docker0", "-o br-+", "-o rrp+", "-d 169.254.0.0/16", "-d 127.0.0.0/8", "-d 224.0.0.0/4", "-d 0.0.0.0/8", "-d 100.100.100.100/32",
				"-d 10.0.0.0/8", "-d 172.16.0.0/12", "-d 192.168.0.0/16", "-d 100.64.0.0/10", "-o tailscale0"} {
				wantE = append(wantE, x+" -j DROP")
			}
			if strings.Join(e, "\n") != strings.Join(wantE, "\n") {
				t.Errorf("RRP-e7:\n%s\nwant\n%s", strings.Join(e, "\n"), strings.Join(wantE, "\n"))
			}

			if !p.anySwitch() {
				if strings.Contains(v4, n.Switch) || strings.Contains(v4, n.WorkerChain) || len(w) != 0 {
					t.Errorf("all off has a switch bridge or a worker chain")
				}
				return
			}
			if !strings.Contains(v4, "-I FORWARD 1 -i "+n.Switch+" -j "+n.WorkerChain+"\n") {
				t.Errorf("no worker jump")
			}
			if w[0] != "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT" {
				t.Errorf("established is not first: %q", w[0])
			}
			firstAccept := indexOf(w[1:], func(l string) bool { return strings.HasSuffix(l, "-j ACCEPT") }) + 1
			lastHard := indexOf(w, func(l string) bool { return l == "-d 100.100.100.100/32 -j DROP" })
			if lastHard < 0 || (firstAccept > 0 && firstAccept < lastHard) {
				t.Errorf("a switch accept is ahead of the hard denies")
			}
			clusterDrop := indexOf(w, func(l string) bool { return l == "-d 192.168.1.21/32 -j DROP" })
			for i, l := range w {
				if !strings.HasSuffix(l, "-j ACCEPT") || i == 0 {
					continue
				}
				isCP := strings.Contains(l, "-d 192.168.1.10/32") || strings.Contains(l, "-d 100.64.0.1/32")
				if isCP && !c.spec.Console {
					t.Errorf("control plane accept without Console: %q", l)
				}
				if strings.HasPrefix(l, "-d 192.168.1.22/32 ") && !c.spec.Home {
					t.Errorf("another node's LAN accept without Home: %q", l)
				}
				if strings.HasPrefix(l, "-d 100.64.0.22/32 ") && !c.spec.Mesh {
					t.Errorf("another node's mesh accept without Mesh: %q", l)
				}
				isNode := false
				for _, a := range inv.Cluster {
					if strings.HasPrefix(l, "-d "+a.String()+"/32 ") {
						isNode = true
					}
				}
				if isNode {
					if !strings.Contains(l, "-p tcp -m tcp --dport 443 ") {
						t.Errorf("cluster accept not tcp 443: %q", l)
					}
					if i > clusterDrop {
						t.Errorf("cluster accept after the cluster drop: %q", l)
					}
				} else if i < clusterDrop {
					t.Errorf("entry accept ahead of the cluster drop: %q", l)
				}
				if strings.Contains(l, "-d 100.64.") && !strings.Contains(l, "-o tailscale0") && !isCP {
					t.Errorf("mesh accept without -o tailscale0: %q", l)
				}
			}
			if w[len(w)-1] != "-j DROP" {
				t.Errorf("worker chain does not end with DROP: %q", w[len(w)-1])
			}
			if c.name == "home-narrowed" {
				for _, want := range []string{"-d 192.168.1.50/32 -p tcp -m tcp --dport 8080 -j ACCEPT", "-d 192.168.1.50/32 -p udp -m udp --dport 8080 -j ACCEPT"} {
					if indexOf(w, func(l string) bool { return l == want }) < 0 {
						t.Errorf("missing %q", want)
					}
				}
				if indexOf(w, func(l string) bool { return l == "-d 192.168.1.0/24 -j ACCEPT" }) >= 0 {
					t.Errorf("narrowed Home still opens the whole range")
				}
			}
			if c.name == "mesh-narrowed" {
				if indexOf(w, func(l string) bool { return l == "-d 100.64.0.0/10 -o tailscale0 -p tcp -m tcp --dport 80 -j ACCEPT" }) < 0 {
					t.Errorf("mesh narrowed entry missing")
				}
			}
			// Chains4 holds only the chain declarations and bodies.
			c4 := string(rs.Chains4)
			if strings.Contains(c4, "-I ") || strings.Contains(c4, "*raw") || !strings.Contains(c4, ":"+n.WorkerChain+" - [0:0]") {
				t.Errorf("Chains4 has more than the chains:\n%s", c4)
			}
		})
	}
}
