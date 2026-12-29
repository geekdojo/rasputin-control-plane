package radius

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// section is the body of the first block that opens with header in s,
// through its matching close.
func section(t *testing.T, s, header string) string {
	t.Helper()
	i := strings.Index(s, header+" {")
	if i < 0 {
		t.Fatalf("no %q block in:\n%s", header, s)
	}
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[i : j+1]
			}
		}
	}
	t.Fatalf("%q does not close", header)
	return ""
}

// uncommented is s without its comment lines.
func uncommented(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// TC-1043-27: the rendered mods/rest and the sites that call it.
func TestRender_RestModule_TC1043_27(t *testing.T) {
	g := renderSet(t, renderSets["ttls-on"])
	rest := uncommented(string(g.Files["mods/rest"]))
	outer := section(t, rest, "rest")
	inner := section(t, rest, "rest rest_inner")
	for _, mod := range []string{outer, inner} {
		pool := section(t, mod, "pool")
		for _, line := range []string{"start = 0", "min = 0", "uses = 0", "retry_delay = 0", "lifetime = 0", "idle_timeout = 0"} {
			if !strings.Contains(pool, line) {
				t.Errorf("the pool has no %q:\n%s", line, pool)
			}
		}
	}
	for _, line := range []string{"ca_info_file = ${certdir}/controlplane-ca.pem", "check_cert = yes", "check_cert_cn = yes",
		"timeout = " + strconv.Itoa(int(bridgeRequestTimeout.Seconds()))} {
		if !strings.Contains(rest, line) {
			t.Errorf("mods/rest has no %q", line)
		}
	}
	for _, absent := range []string{"ca_file", "ca_path", "connect_uri", "User-Password"} {
		if strings.Contains(rest, absent) {
			t.Errorf("mods/rest holds %q", absent)
		}
	}
	data := regexp.MustCompile(`data = "([^"]*)"`)
	expand := regexp.MustCompile(`%\{([^{}]*(\{[^{}]*\})?)\}`)
	// An attribute is quoted. A module's expansion never is: FreeRADIUS can
	// empty one nested in another, so the device is the client's shortname
	// itself, a device id Render has checked (TestRadius_DeviceIDSent
	// provokes it on the real server).
	attribute := regexp.MustCompile(`^urlquote:%\{[A-Za-z0-9-]+\}$`)
	rows := data.FindAllStringSubmatch(rest, -1)
	if len(rows) != 4 {
		t.Errorf("mods/rest has %d data lines, want 4", len(rows))
	}
	for _, m := range rows {
		if !strings.HasPrefix(m[1], "device=%{client:shortname}") {
			t.Errorf("data %q does not start with the bare client shortname", m[1])
		}
		for _, x := range expand.FindAllStringSubmatch(m[1], -1) {
			if x[1] != "client:shortname" && !attribute.MatchString(x[1]) {
				t.Errorf("data %q expands %q, which is neither the client's shortname nor one quoted attribute", m[1], x[0])
			}
		}
	}
	for _, s := range []string{section(t, outer, "authenticate"), section(t, inner, "authenticate")} {
		if !strings.Contains(s, `auth = "basic"`) {
			t.Errorf("a password section is not basic auth:\n%s", s)
		}
	}
	if !strings.Contains(inner, "inner=1") || strings.Contains(inner, "authorize {") || strings.Contains(inner, "accounting {") {
		t.Errorf("rest_inner is not authenticate only with inner=1:\n%s", inner)
	}
	sites := map[string]string{
		"default":       string(g.Files["sites/default"]),
		"inner-tunnel":  string(g.Files["sites/inner-tunnel"]),
		"check-eap-tls": string(g.Files["sites/check-eap-tls"]),
	}
	call := regexp.MustCompile(`(?m)^\s*(rest|rest_inner) \{\n([^}]*)\}`)
	for name, s := range sites {
		calls := call.FindAllStringSubmatch(s, -1)
		if len(calls) == 0 {
			t.Errorf("%s calls no bridge", name)
		}
		for _, c := range calls {
			for _, code := range []string{"ok", "updated", "reject", "userlock", "notfound", "invalid", "fail"} {
				if !regexp.MustCompile(`(?m)^\s*` + code + ` = 1$`).MatchString(c[2]) {
					t.Errorf("%s: a %s call lacks %s = 1:\n%s", name, c[1], code, c[0])
				}
			}
		}
	}
	pap := section(t, sites["default"], "Auth-Type rasputin-pap")
	ttls := section(t, sites["inner-tunnel"], "Auth-Type rasputin-ttls")
	for name, s := range map[string]string{"PAP": pap, "TTLS": ttls} {
		if !regexp.MustCompile(`if \(ok \|\| updated\) \{\s*ok\s*\}`).MatchString(s) {
			t.Errorf("the %s accept does not end the Auth-Type as ok:\n%s", name, s)
		}
	}
	if !strings.Contains(sites["check-eap-tls"], "&Auth-Type := Accept") || !strings.Contains(sites["check-eap-tls"], "rasputin_silence_outer") {
		t.Errorf("check-eap-tls:\n%s", sites["check-eap-tls"])
	}
	if !strings.Contains(ttls, "rasputin_silence_outer") {
		t.Errorf("the TTLS silence is not rasputin_silence_outer:\n%s", ttls)
	}
	if _, ok := g.Secrets["tls/bridge.key"]; !ok {
		t.Error("the bridge key is not a secret file")
	}
	if _, ok := g.Files["tls/bridge.key"]; ok {
		t.Error("the bridge key is a plain file")
	}
}

// TC-1043-28: clients named by device id, an invalid id refused, one
// --add-host, and the hash moving with each bridge fact.
func TestRender_ClientsArgsHash_TC1043_28(t *testing.T) {
	g := renderSet(t, renderSets["tls-only"])
	if !strings.Contains(string(g.Files["clients.conf"]), "client switch-1 {") {
		t.Errorf("clients.conf:\n%s", g.Files["clients.conf"])
	}
	for name, devs := range map[string][]Client{
		"an invalid id": {{Device: Device{ID: "Bad_ID"}, Addr: netip.MustParsePrefix("192.168.1.20/32"), Secret: secret.New([]byte("device-shared-secret-1"))}},
		"a duplicate id": {
			{Device: Device{ID: "a"}, Addr: netip.MustParsePrefix("192.168.1.20/32"), Secret: secret.New([]byte("device-shared-secret-1"))},
			{Device: Device{ID: "a"}, Addr: netip.MustParsePrefix("192.168.1.21/32"), Secret: secret.New([]byte("device-shared-secret-2"))},
		},
	} {
		f := renderSets["tls-only"]
		f.Devices = devs
		if _, err := Render(withBridge(RenderInput{Facts: f, ServerCert: []byte("c"), ServerKey: secret.New([]byte("k")), NetworkCA: fixedCA(t)}), zeroRand{}); err == nil {
			t.Errorf("%s rendered", name)
		}
	}
	args, err := RunArgs(runInput(false))
	if err != nil {
		t.Fatal(err)
	}
	if got := pairs(args, "--add-host"); !slices.Equal(got, []string{"home1.local:host-gateway"}) {
		t.Errorf("--add-host = %v, want one home1.local:host-gateway", got)
	}
	noHost := runInput(false)
	noHost.BridgeHost = ""
	if _, err := RunArgs(noHost); err == nil {
		t.Error("RunArgs took no bridge host")
	}
	base := Facts{Enabled: true, LANIPs: twoLAN, ImageID: "sha256:img", Devices: oneDevice,
		BridgeURL: testBridgeURL, BridgeKeySPKI: "spki", ControlplaneCAFingerprint: "cp"}
	h0 := specHash("sha256:img", base, "tmpl", args)
	for name, f := range map[string]func(*Facts){
		"BridgeKeySPKI":             func(f *Facts) { f.BridgeKeySPKI = "spki2" },
		"BridgeURL":                 func(f *Facts) { f.BridgeURL = "https://home2.local:8443" },
		"ControlplaneCAFingerprint": func(f *Facts) { f.ControlplaneCAFingerprint = "cp2" },
	} {
		c := base
		f(&c)
		if specHash("sha256:img", c, "tmpl", args) == h0 {
			t.Errorf("changing %s kept the hash", name)
		}
	}
}
