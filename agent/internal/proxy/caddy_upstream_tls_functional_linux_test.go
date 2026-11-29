//go:build linux

package proxy

// Functional test for geekdojo/geekdojo-brain#1153 against a REAL Caddy
// binary: an app whose web port is declared HTTPS (AppLeafCmd.UpstreamTLS) is
// reached over TLS on loopback without verifying its self-signed certificate,
// and an app so declared that answers in plain HTTP gets a 502 from Caddy,
// never a cleartext fallback, while the agent's probe puts the reason in the
// leaf ack.
//
// The leaves go over NATS through the agent's own delivery path
// (RegisterHandlers → handleLeaf → LeafStore.Write → Reconcile → /load) with
// the real ProbeUpstreamTLS, and Caddy runs under the agent's supervisor.
//
// What it does not prove: a particular app's HTTPS front door, or the
// tailnet listener (no tailnet address here, as in the renewal test).
//
// How to run it: as the other real-Caddy tests, root and RASPUTIN_CADDY_BIN;
// CI's proxy job runs the package with RASPUTIN_CADDY_FUNCTIONAL=required.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1153-19: Caddy reaches a declared-HTTPS upstream on loopback over TLS,
// and never falls back to plain HTTP for one that answers without TLS.
func TestCaddyUpstreamTLS_RealCaddy(t *testing.T) {
	caddyBin := requireFunctional(t)

	base, err := os.MkdirTemp("", "cutls")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "xdg-data"))

	ca := newTestCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)

	const marker = "tc-1153-19 self-signed https upstream"
	tlsUp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(tlsUp.Close)
	var plainHits atomic.Int64
	plainUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plainHits.Add(1)
		_, _ = io.WriteString(w, "plain upstream reached in cleartext")
	}))
	t.Cleanup(plainUp.Close)

	secure := testApp{id: "ae2", lan: "ae2.lan.bench.internal", tailnet: "ae2.bench.internal",
		port: mustAtoi(t, tlsUp.URL[strings.LastIndexByte(tlsUp.URL, ':')+1:])}
	plain := testApp{id: "plainapp", lan: "plainapp.lan.bench.internal", tailnet: "plainapp.bench.internal",
		port: mustAtoi(t, plainUp.URL[strings.LastIndexByte(plainUp.URL, ':')+1:])}

	const nodeID = "node-1153"
	store := NewLeafStore(filepath.Join(base, "leaves"))
	sock := filepath.Join(base, "caddy", "admin.sock")
	r := NewReconciler(store, sock, func() string { return "" }, func() string { return "127.0.0.1" })
	r.legacyAdmin = ""

	nc := startNATS(t)
	sub, err := RegisterHandlers(nc, nodeID, store, r.Reconcile, ProbeUpstreamTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })

	leaves := map[string]testLeaf{}
	acks := map[string]proto.AppLeafAck{}
	for _, app := range []testApp{secure, plain} {
		leaf := ca.leaf(t, app.lan)
		leaves[app.id] = leaf
		ack := requestLeaf(t, nc, nodeID, proto.AppLeafCmd{
			AppID: app.id, Name: app.id, CertPEM: leaf.certPEM, KeyPEM: leaf.keyPEM,
			TailnetFQDN: app.tailnet, LANFQDN: app.lan, UpstreamPort: app.port, UpstreamTLS: true,
		})
		if !ack.OK {
			t.Fatalf("deliver %s: agent refused: %s", app.id, ack.Detail)
		}
		acks[app.id] = ack
	}
	if d := acks[secure.id].UpstreamDetail; d != "" {
		t.Errorf("ack for the TLS upstream carries UpstreamDetail %q, want empty", d)
	}
	if d := acks[plain.id].UpstreamDetail; d != UpstreamPlainHTTPDetail {
		t.Errorf("ack for the plain-HTTP upstream carries UpstreamDetail %q, want the reason sentence %q", d, UpstreamPlainHTTPDetail)
	}

	stop := superviseCaddy(t, r, caddyBin)
	defer stop()
	for _, app := range []testApp{secure, plain} {
		want := leaves[app.id].serial
		waitFor(t, convergeWithin, "caddy serving "+app.lan+"'s leaf on 127.0.0.1:443", func() bool {
			serial, err := servedSerial(roots, app.lan)
			return err == nil && serial == want
		})
	}

	d := &net.Dialer{Timeout: 2 * time.Second}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(certPort))
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
	get := func(host string) (int, string) {
		t.Helper()
		resp, err := client.Get("https://" + host + "/")
		if err != nil {
			t.Fatalf("GET https://%s/ via caddy: %v", host, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, string(b)
	}

	if code, body := get(secure.lan); code != http.StatusOK || body != marker {
		t.Errorf("TLS upstream via caddy: %d %q, want 200 %q", code, body, marker)
	}
	if code, body := get(plain.lan); code != http.StatusBadGateway {
		t.Errorf("plain-HTTP upstream declared HTTPS via caddy: %d %q, want 502 (no cleartext fallback)", code, body)
	}
	if n := plainHits.Load(); n != 0 {
		t.Errorf("plain-HTTP upstream's handler saw %d requests, want 0: neither caddy nor the probe may reach it in cleartext", n)
	}
}
