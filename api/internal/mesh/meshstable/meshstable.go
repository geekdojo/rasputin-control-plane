// Package meshstable is the newest stable's (v2026.12.0) private network
// coordinator, as that release lays it out: its Headscale pin, the config it
// renders and the `docker run` arguments it starts the container with. Tests
// lay a control plane out as the stable left it with it, so an update from
// the stable is proved on the stable's own state (geekdojo/geekdojo-brain#1037,
// #1039). No production code imports it.
package meshstable

import (
	_ "embed"
	"strings"
)

// Ref028 is the newest stable's (v2026.12.0) Headscale pin.
const Ref028 = "headscale/headscale:0.28.0@sha256:51b1b9182bb6219e97374fa89af6b9320d6f87ecc739e328d5357ea4fa7a5ce3"

// stableConfig is the config v2026.12.0 renders in HTTP mode with cluster id
// home1, at server_url http://192.0.2.1:8080.
//
//go:embed headscale-config-v2026.12.0.golden
var stableConfig string

// The lines Config rewrites, as v2026.12.0's template renders them.
const (
	goldenServerURL = "server_url: http://192.0.2.1:8080"
	goldenCertPath  = `tls_cert_path: ""`
	goldenKeyPath   = `tls_key_path: ""`
)

// Config is the config v2026.12.0 renders at serverURL. With tls it is the
// HTTPS-mode rendering, whose leaf paths are the certs mount's
// (v2026.12.0 supervisor_docker.go renderConfig).
func Config(serverURL string, tls bool) []byte {
	cfg := strings.Replace(stableConfig, goldenServerURL, "server_url: "+serverURL, 1)
	if tls {
		cfg = strings.Replace(cfg, goldenCertPath, `tls_cert_path: "/etc/headscale-certs/leaf.pem"`, 1)
		cfg = strings.Replace(cfg, goldenKeyPath, `tls_key_path: "/etc/headscale-certs/leaf.key"`, 1)
	}
	return []byte(cfg)
}

// RunArgs are v2026.12.0's `docker run` arguments (createAndStart): no
// specification label, restart unless-stopped when restart is set, the HTTP
// listener published at listen and STUN at the same host, the config and
// data mounts, and the certs mount when certsDir is not empty (HTTPS mode).
func RunArgs(name, listen, confDir, dataDir, certsDir, image string, restart bool) []string {
	args := []string{"run", "-d", "--name", name}
	if restart {
		args = append(args, "--restart", "unless-stopped")
	}
	host := listen
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		host = listen[:i]
	}
	args = append(args, "-p", listen+":8080", "-p", host+":3478:3478/udp",
		"-v", confDir+":/etc/headscale:ro", "-v", dataDir+":/var/lib/headscale")
	if certsDir != "" {
		args = append(args, "-v", certsDir+":/etc/headscale-certs:ro")
	}
	return append(args, image, "serve")
}
