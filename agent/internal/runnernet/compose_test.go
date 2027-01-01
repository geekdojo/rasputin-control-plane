package runnernet

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TC-1218-10: the compose JSON: project, networks, the hardened proxy with
// its fixed container name (F-1218-14), and a runDir that stays one string.
// TC-1219-07: no switch combination declares rrps<id>; Prepare creates it.
// TC-1219-06 (i): the proxy carries exactly the scope labels and LabelUnit.
func TestTC1218_10_RenderCompose(t *testing.T) {
	wantProxyLabels := map[string]any{LabelUnit: "7"}
	for k, v := range testScopeLabels {
		wantProxyLabels[k] = v
	}
	for _, c := range []struct {
		name   string
		spec   Spec
		runDir string
	}{
		{"alloff", specAllOff, "/run"},
		{"home", specHome, "/run"},
		{"mesh", Spec{Mesh: true, EgressMode: ModeGitHub}, "/run"},
		{"console", Spec{Console: true, EgressMode: ModeGitHub}, "/run"},
		{"allon", Spec{Home: true, Mesh: true, Console: true, EgressMode: ModeGitHub}, "/run"},
		{"quoted", specAllOff, "/run/a\"b\nc"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := RenderCompose("7", mustPolicy(t, c.spec), testImage, c.runDir, testScopeLabels)
			if err != nil {
				t.Fatal(err)
			}
			if c.name == "alloff" || c.name == "home" {
				golden(t, "compose-"+c.name+".json", out)
			}
			var doc map[string]any
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("not JSON: %v", err)
			}
			if doc["name"] != "rrp-7" {
				t.Errorf("project %v", doc["name"])
			}
			nets := doc["networks"].(map[string]any)
			wantNets := []string{"rrpi7", "rrpe7"}
			if _, ok := nets["rrps7"]; ok {
				t.Errorf("the compose declares the switch network")
			}
			if len(nets) != len(wantNets) {
				t.Errorf("networks %v, want %v", nets, wantNets)
			}
			for _, name := range wantNets {
				n, ok := nets[name].(map[string]any)
				if !ok {
					t.Fatalf("no network %s", name)
				}
				if n["name"] != name || n["enable_ipv6"] != false || n["internal"] != (name == "rrpi7") {
					t.Errorf("network %s: %v", name, n)
				}
				if n["driver_opts"].(map[string]any)["com.docker.network.bridge.name"] != name {
					t.Errorf("network %s bridge name: %v", name, n["driver_opts"])
				}
				if n["labels"].(map[string]any)[LabelUnit] != "7" {
					t.Errorf("network %s label: %v", name, n["labels"])
				}
			}
			svcs := doc["services"].(map[string]any)
			if len(svcs) != 1 {
				t.Fatalf("services %v", svcs)
			}
			p := svcs["proxy"].(map[string]any)
			checks := map[string]any{
				"container_name": "rrp-7-proxy",
				"image":          testImage,
				"read_only":      true,
				"user":           "proxy",
				"mem_limit":      "96m",
				"memswap_limit":  "96m",
				"pids_limit":     float64(64),
				"pull_policy":    "missing",
				"cap_drop":       []any{"ALL"},
				"security_opt":   []any{"no-new-privileges:true"},
				"tmpfs":          []any{"/tmp:size=8m"},
				"ulimits":        map[string]any{"core": float64(0)},
				"sysctls":        map[string]any{"net.ipv6.conf.all.disable_ipv6": "1"},
				"entrypoint":     []any{"/usr/sbin/squid-gnutls", "-N", "-f", "/etc/squid/rrp.conf"},
				"networks":       map[string]any{"rrpi7": map[string]any{"aliases": []any{"rrp-proxy"}}, "rrpe7": map[string]any{}},
				"labels":         wantProxyLabels,
			}
			for k, want := range checks {
				if !reflect.DeepEqual(p[k], want) {
					t.Errorf("proxy %s = %#v, want %#v", k, p[k], want)
				}
			}
			if _, ok := p["restart"]; ok {
				t.Errorf("the proxy has a restart policy")
			}
			vols := p["volumes"].([]any)
			v := vols[0].(map[string]any)
			if len(vols) != 1 || v["type"] != "bind" || v["read_only"] != true || v["target"] != "/etc/squid/rrp.conf" ||
				v["source"] != c.runDir+"/rrp-7/squid.conf" {
				t.Errorf("volumes %v", vols)
			}
		})
	}
	if _, err := RenderCompose("Bad", mustPolicy(t, specAllOff), testImage, "/run", nil); err == nil {
		t.Errorf("an invalid unit rendered")
	}
}
