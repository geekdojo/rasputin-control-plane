package ghclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// testCA is a throwaway CA for the relay socket's server certificate.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test relay CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf is a server certificate for name under c.
func (c *testCA) leaf(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// writeCA writes c's certificate where the coordinator would find it.
func (c *testCA) writeCA(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(p, c.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// shortDir is a directory whose socket path fits sun_path.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "gh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// serveSocket serves h over TLS on a Unix socket in dir, with cert and at
// most maxVersion.
func serveSocket(t *testing.T, dir string, cert tls.Certificate, maxVersion uint16, h http.Handler) string {
	t.Helper()
	sock := filepath.Join(dir, "relay.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: maxVersion}))
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// fakeSource is a TokenSource that mints a distinct token per call, or
// fails from call failAt on, calling onFail first.
type fakeSource struct {
	mu             sync.Mutex
	n              int
	installationID int64
	failAt         int
	onFail         func()
	issued         []string
}

func (f *fakeSource) Token(context.Context) (InstallationToken, error) {
	f.mu.Lock()
	f.n++
	fail := f.failAt > 0 && f.n >= f.failAt
	tok := fmt.Sprintf("ghs_installationtoken%04dneedle", f.n)
	if !fail {
		f.issued = append(f.issued, tok)
	}
	onFail := f.onFail
	f.mu.Unlock()
	if fail {
		if onFail != nil {
			onFail()
		}
		return InstallationToken{}, fmt.Errorf("ghclient: the relay refused the token: status 503, code %q, correlation id %q", "unavailable", "CID9")
	}
	return InstallationToken{Token: secret.New([]byte(tok)), ExpiresAt: time.Now().Add(time.Hour), InstallationID: f.installationID, Generation: 1}, nil
}

func (f *fakeSource) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func (f *fakeSource) tokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.issued...)
}

// hits reports which distinct needles occur in hay.
func hits(hay string, needles []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range needles {
		if n != "" && !seen[n] && strings.Contains(hay, n) {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}
