package main

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
)

// meshRelayCallLifetime bounds each call the api's :443 relay makes to the
// private network coordinator on loopback (geekdojo/geekdojo-brain#1039,
// F-1039-08): the dial, the TLS handshake and the wait for the response's
// headers, each separately. It is an I/O bound and decides no state; an
// upgraded control connection is never bounded. 30 s is far outside a
// loopback call's normal time, Headscale's sign-in callback included.
const meshRelayCallLifetime = 30 * time.Second

// meshTransport is the relay's connection pool to Headscale, with the dialer
// it dials through, so the bound on the dial can be read back.
type meshTransport struct {
	*http.Transport
	dialer *net.Dialer
}

// meshRelayTransport is the relay's own connection pool to Headscale: TLS
// verified by tlsCfg (the controlplane CA), no proxy, HTTP/1.1 only so a
// control connection's upgrade can be hijacked, and bound on each call's
// dial, handshake and response-header wait.
func meshRelayTransport(tlsCfg *tls.Config, bound time.Duration) meshTransport {
	d := &net.Dialer{Timeout: bound}
	return meshTransport{Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   bound,
		ResponseHeaderTimeout: bound,
		ForceAttemptHTTP2:     false,
	}, dialer: d}
}

// meshRelay is the coordinator's :443 relay, or nil where there is none: on
// every path but the self-hosted appliance (mock, external, unavailable), and
// on a box with no cluster id, where the console has no name to serve it at.
func meshRelay(mw meshWiring, consoleHost string, log *slog.Logger) (*apipkg.MeshRelay, error) {
	cfg, ok, err := meshRelayConfig(mw, consoleHost, log)
	if err != nil || !ok {
		return nil, err
	}
	return apipkg.NewMeshRelay(cfg)
}

// meshRelayConfig is the relay's collaborators, and whether there is one.
func meshRelayConfig(mw meshWiring, consoleHost string, log *slog.Logger) (apipkg.MeshRelayConfig, bool, error) {
	if mw.relayUpstream == "" || consoleHost == "" {
		return apipkg.MeshRelayConfig{}, false, nil
	}
	up, err := url.Parse(mw.relayUpstream)
	if err != nil {
		return apipkg.MeshRelayConfig{}, false, fmt.Errorf("mesh relay upstream: %w", err)
	}
	return apipkg.MeshRelayConfig{
		Upstream:  up,
		Transport: meshRelayTransport(mw.relayTLS, meshRelayCallLifetime),
		Log:       log,
		IDs:       cryptorand.Text,
	}, true, nil
}

// selfHostedAdminClientConfig is the api's Headscale admin client on the
// self-hosted path: Headscale's own listener at the node address
// (NodeURL, https://<cid>.local:18080), never the port-less public one.
func selfHostedAdminClientConfig(sup *mesh.DockerSupervisor, key string, refresh func(context.Context) (string, error), tlsCfg *tls.Config) mesh.RealClientConfig {
	return mesh.RealClientConfig{BaseURL: sup.NodeURL(), APIKey: key, RefreshAPIKey: refresh, TLSConfig: tlsCfg}
}
