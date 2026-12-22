package meshstable

import (
	"slices"
	"strings"
	"testing"
)

// Config rewrites the stable's server_url, and with tls its leaf paths, and
// nothing else.
func TestConfig(t *testing.T) {
	plain := string(Config("https://ci.local:18080", false))
	if !strings.HasPrefix(plain, "server_url: https://ci.local:18080\n") || !strings.Contains(plain, `tls_cert_path: ""`) {
		t.Errorf("HTTP mode:\n%s", plain)
	}
	if strings.Replace(plain, "server_url: https://ci.local:18080", goldenServerURL, 1) != stableConfig {
		t.Error("HTTP mode changed more than server_url")
	}
	tls := string(Config("https://ci.local:18080", true))
	for _, want := range []string{`tls_cert_path: "/etc/headscale-certs/leaf.pem"`, `tls_key_path: "/etc/headscale-certs/leaf.key"`} {
		if !strings.Contains(tls, want) {
			t.Errorf("HTTPS mode lacks %s", want)
		}
	}
	if strings.Count(tls, "\n") != strings.Count(stableConfig, "\n") {
		t.Error("HTTPS mode changed the line count")
	}
	// The stable's shape: the automatic relay region, no relay file.
	if !strings.Contains(tls, "automatically_add_embedded_derp_region: true") || !strings.Contains(tls, "  paths: []") {
		t.Error("the stable's config lost its relay settings")
	}
}

// RunArgs are the stable's arguments: no label, the certs mount only in
// HTTPS mode, STUN on the listener's host, the image and serve last.
func TestRunArgs(t *testing.T) {
	got := RunArgs("hs", "127.0.0.1:18080", "/s/config", "/s/data", "/s/certs", Ref028, true)
	want := []string{"run", "-d", "--name", "hs", "--restart", "unless-stopped",
		"-p", "127.0.0.1:18080:8080", "-p", "127.0.0.1:3478:3478/udp",
		"-v", "/s/config:/etc/headscale:ro", "-v", "/s/data:/var/lib/headscale",
		"-v", "/s/certs:/etc/headscale-certs:ro", Ref028, "serve"}
	if !slices.Equal(got, want) {
		t.Errorf("RunArgs =\n%q\nwant\n%q", got, want)
	}
	plain := RunArgs("hs", "127.0.0.1:18080", "/s/config", "/s/data", "", Ref028, false)
	if slices.Contains(plain, "--restart") || slices.Contains(plain, "/s/certs:/etc/headscale-certs:ro") || slices.Contains(plain, "--label") {
		t.Errorf("HTTP mode, no restart: %q", plain)
	}
}
