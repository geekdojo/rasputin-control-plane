//go:build unix

package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

func listenerPort(t *testing.T, addr net.Addr) int {
	t.Helper()
	return addr.(*net.TCPAddr).Port
}

// TC-1153-16: the probe names a plain-HTTP answer and nothing else, never
// reaches the app's handler, and is bounded on a silent peer.
func TestProbeUpstreamTLS_Classification(t *testing.T) {
	t.Run("plain HTTP gives the reason, handler never called", func(t *testing.T) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		defer srv.Close()
		if got := ProbeUpstreamTLS(context.Background(), listenerPort(t, srv.Listener.Addr())); got != UpstreamPlainHTTPDetail {
			t.Errorf("probe = %q, want the plain-HTTP reason", got)
		}
		if n := hits.Load(); n != 0 {
			t.Errorf("plain server handler called %d times, want 0", n)
		}
	})
	t.Run("self-signed TLS gives empty", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()
		if got := ProbeUpstreamTLS(context.Background(), listenerPort(t, srv.Listener.Addr())); got != "" {
			t.Errorf("probe = %q, want empty for a TLS peer", got)
		}
	})
	t.Run("closed port gives empty", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listenerPort(t, ln.Addr())
		_ = ln.Close()
		if got := ProbeUpstreamTLS(context.Background(), port); got != "" {
			t.Errorf("probe = %q, want empty for a closed port", got)
		}
	})
	t.Run("accept then close gives empty", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		if got := ProbeUpstreamTLS(context.Background(), listenerPort(t, ln.Addr())); got != "" {
			t.Errorf("probe = %q, want empty for an accept-close peer", got)
		}
	})
	t.Run("silent peer gives empty within the bound", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var mu sync.Mutex
		var held []net.Conn
		defer func() {
			mu.Lock()
			defer mu.Unlock()
			for _, c := range held {
				_ = c.Close()
			}
		}()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				held = append(held, c)
				mu.Unlock()
			}
		}()
		start := time.Now()
		got := ProbeUpstreamTLS(context.Background(), listenerPort(t, ln.Addr()))
		elapsed := time.Since(start)
		if got != "" {
			t.Errorf("probe = %q, want empty for a silent peer", got)
		}
		if elapsed > upstreamProbeWithin+time.Second {
			t.Errorf("probe on a silent peer took %s, want it bounded by %s", elapsed, upstreamProbeWithin)
		}
	})
}

// TC-1153-16: the probe trusts nothing: an empty root pool, TLS 1.2 at
// least, and verification never skipped.
func TestProbeTLSConfig_TrustsNothing(t *testing.T) {
	cfg := probeTLSConfig()
	if cfg.InsecureSkipVerify {
		t.Error("probe config skips verification")
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %x, want TLS 1.2", cfg.MinVersion)
	}
	if cfg.RootCAs == nil || !cfg.RootCAs.Equal(x509.NewCertPool()) {
		t.Error("RootCAs is not an empty pool")
	}
}

type fakeProbe struct {
	mu    sync.Mutex
	ports []int
	out   string
}

func (f *fakeProbe) probe(_ context.Context, port int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ports = append(f.ports, port)
	return f.out
}

func (f *fakeProbe) calls() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.ports...)
}

// rawLeafAck sends cmd over the bus and returns the ack's raw JSON.
func rawLeafAck(t *testing.T, nc *nats.Conn, nodeID string, cmd proto.AppLeafCmd) []byte {
	t.Helper()
	payload, _ := json.Marshal(cmd)
	msg, err := nc.Request(proto.AppLeafSubject(nodeID), payload, 5*time.Second)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	return msg.Data
}

// TC-1153-17: the agent probes only a written route declared HTTPS, and the
// ack carries the probe's answer; otherwise the ack has no upstreamDetail.
func TestHandleLeaf_ProbesOnlyTLSRoutes(t *testing.T) {
	const nodeID = "node-1153"
	tlsCmd := proto.AppLeafCmd{AppID: "app-tls", CertPEM: []byte("C"), KeyPEM: []byte("K"),
		TailnetFQDN: "a.example.internal", UpstreamPort: 8443, UpstreamTLS: true}

	t.Run("TLS route is probed once and the ack carries the answer", func(t *testing.T) {
		nc := startNATS(t)
		fp := &fakeProbe{out: UpstreamPlainHTTPDetail}
		sub, err := RegisterHandlers(nc, nodeID, NewLeafStore(t.TempDir()), nil, fp.probe)
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Unsubscribe()
		var ack proto.AppLeafAck
		if err := json.Unmarshal(rawLeafAck(t, nc, nodeID, tlsCmd), &ack); err != nil {
			t.Fatal(err)
		}
		if !ack.OK || ack.UpstreamDetail != UpstreamPlainHTTPDetail {
			t.Errorf("ack = %+v, want OK with the probe's detail", ack)
		}
		if got := fp.calls(); len(got) != 1 || got[0] != 8443 {
			t.Errorf("probe calls = %v, want exactly [8443]", got)
		}
	})

	plainCmd := tlsCmd
	plainCmd.UpstreamTLS = false
	removeCmd := proto.AppLeafCmd{AppID: "app-tls", Remove: true, UpstreamTLS: true, UpstreamPort: 8443}
	badWrite := tlsCmd
	badWrite.KeyPEM = nil
	for _, tc := range []struct {
		name     string
		cmd      proto.AppLeafCmd
		nilProbe bool
		wantOK   bool
	}{
		{"plain route", plainCmd, false, true},
		{"remove", removeCmd, false, true},
		{"failed write", badWrite, false, false},
		{"nil probe", tlsCmd, true, true},
	} {
		t.Run(tc.name+" is never probed", func(t *testing.T) {
			nc := startNATS(t)
			fp := &fakeProbe{out: UpstreamPlainHTTPDetail}
			var probe UpstreamProbe = fp.probe
			if tc.nilProbe {
				probe = nil
			}
			sub, err := RegisterHandlers(nc, nodeID, NewLeafStore(t.TempDir()), nil, probe)
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Unsubscribe()
			raw := rawLeafAck(t, nc, nodeID, tc.cmd)
			var keys map[string]any
			if err := json.Unmarshal(raw, &keys); err != nil {
				t.Fatal(err)
			}
			if _, ok := keys["upstreamDetail"]; ok {
				t.Errorf("ack %s has an upstreamDetail key, want none", raw)
			}
			if ok, _ := keys["ok"].(bool); ok != tc.wantOK {
				t.Errorf("ack %s ok = %v, want %v", raw, ok, tc.wantOK)
			}
			if n := len(fp.calls()); n != 0 {
				t.Errorf("probe called %d times, want 0", n)
			}
		})
	}
}

// TC-1153-17: a NodeProxyConfig's Probe reaches the app.leaf handler through
// StartNodeProxy.
func TestStartNodeProxy_PassesProbe(t *testing.T) {
	dir := t.TempDir()
	logger, _ := logkittest.New()
	subs := &subscribeRecorder{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := startTestConfig(dir, "", logger, subs)
	fp := &fakeProbe{out: "from the configured probe"}
	cfg.Probe = fp.probe

	if r := StartNodeProxy(ctx, proto.RoleCompute, cfg); r == nil {
		t.Fatal("StartNodeProxy on compute returned nil, want a reconciler")
	}
	fns := subs.registered()
	if len(fns) != 1 {
		t.Fatalf("Subscribe called %d times, want 1", len(fns))
	}
	nc := startNATS(t)
	if err := fns[0](nc); err != nil {
		t.Fatal(err)
	}
	ack := requestLeaf(t, nc, cfg.NodeID, proto.AppLeafCmd{AppID: "app-1", CertPEM: []byte("C"), KeyPEM: []byte("K"),
		TailnetFQDN: "a.example.internal", UpstreamPort: 9443, UpstreamTLS: true})
	if ack.UpstreamDetail != "from the configured probe" {
		t.Errorf("ack detail = %q, want the configured probe's answer", ack.UpstreamDetail)
	}
	if got := fp.calls(); len(got) != 1 || got[0] != 9443 {
		t.Errorf("probe calls = %v, want [9443]", got)
	}
}
