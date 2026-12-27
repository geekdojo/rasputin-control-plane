package mesh

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

const doorTestIssuer = "https://sso-ci.local/realms/rasputin"

// doorRequest is what the stub door saw of one request.
type doorRequest struct {
	path, host, sni, auth, cookie string
}

// doorStub is an https server with a leaf for sso-ci.local under ca. answer
// writes the response; every request is logged.
type doorStub struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []doorRequest
	answer func(http.ResponseWriter)
}

func newDoorStub(t *testing.T, ca *tlsca.CA, answer func(http.ResponseWriter)) *doorStub {
	t.Helper()
	certPEM, key, err := ca.MintLeaf(tlsca.LeafSpec{Usage: tlsca.UsageServer, CommonName: "sso-ci.local", DNSNames: []string{"sso-ci.local"}})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	cert, err := tls.X509KeyPair(certPEM, key.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	d := &doorStub{answer: answer}
	d.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.reqs = append(d.reqs, doorRequest{path: r.URL.Path, host: r.Host, sni: r.TLS.ServerName,
			auth: r.Header.Get("Authorization"), cookie: r.Header.Get("Cookie")})
		d.mu.Unlock()
		d.answer(w)
	}))
	d.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	d.srv.StartTLS()
	t.Cleanup(d.srv.Close)
	return d
}

func (d *doorStub) requests() []doorRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]doorRequest(nil), d.reqs...)
}

func discovery(issuer string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + issuer + `","authorization_endpoint":"` + issuer + `/protocol/openid-connect/auth"}`))
	}
}

func status(code int) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.WriteHeader(code) }
}

func newTestProbe(t *testing.T, addr string, ca *tlsca.CA) *IssuerProbe {
	t.Helper()
	p, err := NewIssuerProbe(doorTestIssuer, addr, ca.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TC-1035-35: IssuerProbe reads the discovery document as Headscale does. A
// 200 with the configured issuer answers; another issuer, a body that is not
// JSON, 404, 502, a redirect (not followed), a refused connection, a server
// that never answers (bounded) and a leaf from another CA are errors. The
// request goes to the issuer's discovery path under its own name, with no
// credential. The constructor refuses an empty issuer and a PEM with no
// certificate.
func TestIssuerProbe_TC1035_35(t *testing.T) {
	ctx := context.Background()
	ca := testCA(t)

	t.Run("200 with the issuer answers, under its own name, with no credential", func(t *testing.T) {
		d := newDoorStub(t, ca, discovery(doorTestIssuer))
		if err := newTestProbe(t, d.srv.Listener.Addr().String(), ca).Answers(ctx); err != nil {
			t.Fatalf("Answers: %v", err)
		}
		reqs := d.requests()
		want := doorRequest{path: "/realms/rasputin/.well-known/openid-configuration", host: "sso-ci.local", sni: "sso-ci.local"}
		if len(reqs) != 1 || reqs[0] != want {
			t.Errorf("requests %+v, want one %+v", reqs, want)
		}
	})
	for _, tc := range []struct {
		name, want string
		answer     func(http.ResponseWriter)
	}{
		{"another issuer", "names issuer", discovery("https://sso-other.local/realms/rasputin")},
		{"not JSON", "not a discovery document", func(w http.ResponseWriter) { _, _ = w.Write([]byte("<html>sign in</html>")) }},
		{"404", "answered 404", status(http.StatusNotFound)},
		{"502", "answered 502", status(http.StatusBadGateway)},
	} {
		t.Run(tc.name+" is an error", func(t *testing.T) {
			d := newDoorStub(t, ca, tc.answer)
			if err := newTestProbe(t, d.srv.Listener.Addr().String(), ca).Answers(ctx); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Answers: %v, want an error naming %q", err, tc.want)
			}
		})
	}
	t.Run("a redirect is an error and is not followed", func(t *testing.T) {
		d := newDoorStub(t, ca, func(w http.ResponseWriter) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusFound)
		})
		if err := newTestProbe(t, d.srv.Listener.Addr().String(), ca).Answers(ctx); err == nil || !strings.Contains(err.Error(), "answered 302") {
			t.Errorf("Answers: %v, want an error naming the 302", err)
		}
		for _, r := range d.requests() {
			if r.path == "/elsewhere" {
				t.Error("the redirect was followed")
			}
		}
	})
	t.Run("a refused connection is an error", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		if err := newTestProbe(t, addr, ca).Answers(ctx); err == nil {
			t.Error("Answers is nil")
		}
	})
	t.Run("a server that never answers is an error within the bound", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		var held []net.Conn
		var mu sync.Mutex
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
		t.Cleanup(func() {
			mu.Lock()
			defer mu.Unlock()
			for _, c := range held {
				_ = c.Close()
			}
		})
		start := time.Now()
		if err := newTestProbe(t, ln.Addr().String(), ca).Answers(ctx); err == nil {
			t.Error("Answers is nil")
		}
		if d := time.Since(start); d > healthProbeBound+time.Second {
			t.Errorf("the probe took %s, want within %s plus one second", d, healthProbeBound)
		}
	})
	t.Run("a leaf from another CA is an error", func(t *testing.T) {
		d := newDoorStub(t, testCA(t), discovery(doorTestIssuer))
		if err := newTestProbe(t, d.srv.Listener.Addr().String(), ca).Answers(ctx); err == nil {
			t.Error("Answers is nil")
		}
	})
	t.Run("the constructor refuses an empty issuer and a PEM with no certificate", func(t *testing.T) {
		if p, err := NewIssuerProbe("", "127.0.0.1:443", ca.CertPEM); err == nil || p != nil {
			t.Errorf("empty issuer: %v, %v", p, err)
		}
		if p, err := NewIssuerProbe(doorTestIssuer, "127.0.0.1:443", []byte("not a certificate")); err == nil || p != nil ||
			!strings.Contains(err.Error(), "no certificate") {
			t.Errorf("no certificate: %v, %v", p, err)
		}
	})
}
