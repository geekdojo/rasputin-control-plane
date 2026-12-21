package signingkey

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit"
)

func parseCert(t *testing.T, m Material) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode([]byte(m.CertPEM))
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatalf("CertPEM is not a certificate PEM: %q", m.CertPEM)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func parseKey(t *testing.T, pemText []byte) *rsa.PrivateKey {
	t.Helper()
	blk, _ := pem.Decode(pemText)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		t.Fatal("the key is not a PKCS#8 PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("the key is %T", k)
	}
	return rk
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// TC-1033-01: the key is RSA-2048; the certificate is self-signed and
// verifies against its own key; CN is the realm, notBefore the clock,
// notAfter exactly 9999-12-31T23:59:59Z, encoded as GeneralizedTime
// 99991231235959Z; the serial is positive and at most 128 bits. Failing
// randomness fails the mint.
func TestMint_TC1033_01_KeyAndCertificate(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1033)
	now := time.Date(2026, 12, 20, 12, 30, 45, 0, time.UTC)
	m, err := Mint(rand.Reader, now, "rasputin")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Destroy()
	c := parseCert(t, m)
	key := parseKey(t, m.Key.Reveal())
	if key.N.BitLen() != 2048 {
		t.Errorf("key is %d bits", key.N.BitLen())
	}
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		t.Errorf("the certificate does not verify against itself: %v", err)
	}
	pub, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		t.Error("the certificate's key is not the minted key")
	}
	if c.Subject.CommonName != "rasputin" || c.Issuer.CommonName != "rasputin" {
		t.Errorf("subject %q issuer %q", c.Subject.CommonName, c.Issuer.CommonName)
	}
	if !c.NotBefore.Equal(now) {
		t.Errorf("notBefore %v, want %v", c.NotBefore, now)
	}
	if !c.NotAfter.Equal(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)) {
		t.Errorf("notAfter %v", c.NotAfter)
	}
	// GeneralizedTime is tag 0x18, length 15.
	if !bytes.Contains(c.Raw, append([]byte{0x18, 15}, "99991231235959Z"...)) {
		t.Error("the DER does not encode notAfter as GeneralizedTime 99991231235959Z")
	}
	if c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > 128 {
		t.Errorf("serial %v", c.SerialNumber)
	}
	if _, err := Mint(failingReader{}, now, "rasputin"); err == nil {
		t.Error("Mint passed with failing randomness")
	}
	if _, err := Mint(nil, now, "rasputin"); err == nil {
		t.Error("Mint passed with no randomness")
	}
}

// TC-1033-02: the kid is "rasputin-" and the first 32 hex characters of the
// SPKI's sha256; CertSHA256 is the certificate DER's sha256; two mints give
// two kids.
func TestMint_TC1033_02_KidAndHash(t *testing.T) {
	m, n := mint(t), mint(t)
	c := parseCert(t, m)
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	if want := "rasputin-" + hex.EncodeToString(spki[:])[:32]; m.Kid != want {
		t.Errorf("kid %q, want %q", m.Kid, want)
	}
	der := sha256.Sum256(c.Raw)
	if want := hex.EncodeToString(der[:]); m.CertSHA256 != want {
		t.Errorf("CertSHA256 %q, want %q", m.CertSHA256, want)
	}
	if m.Kid == n.Kid {
		t.Error("two mints gave one kid")
	}
}

// TC-1033-03: the component body.
func TestMint_TC1033_03_Component(t *testing.T) {
	m := mint(t)
	b, err := json.Marshal(m.Component("realm-uuid-1"))
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Name         string              `json:"name"`
		ProviderID   string              `json:"providerId"`
		ProviderType string              `json:"providerType"`
		ParentID     string              `json:"parentId"`
		Config       map[string][]string `json:"config"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("the body is not JSON: %v", err)
	}
	if rep.Name != "rasputin-signing" || rep.ProviderID != "rsa" || rep.ProviderType != "org.keycloak.keys.KeyProvider" || rep.ParentID != "realm-uuid-1" {
		t.Errorf("component %+v", rep)
	}
	want := map[string]string{"priority": "100", "enabled": "true", "active": "true", "algorithm": "RS256", "keyUse": "sig",
		"kid": m.Kid, "certificate": m.CertPEM}
	for k, v := range want {
		if got := rep.Config[k]; len(got) != 1 || got[0] != v {
			t.Errorf("config %s = %q, want %q", k, got, v)
		}
	}
	if len(rep.Config) != len(want)+1 {
		t.Errorf("config holds %d keys: %v", len(rep.Config), rep.Config)
	}
	pk := rep.Config["privateKey"]
	if len(pk) != 1 {
		t.Fatalf("privateKey %v", pk)
	}
	if got, want := parseKey(t, []byte(pk[0])), parseKey(t, m.Key.Reveal()); !got.Equal(want) {
		t.Error("the body's privateKey is not the minted key")
	}
	m.Destroy()
	if _, err := json.Marshal(m.Component("realm-uuid-1")); err == nil {
		t.Error("a destroyed key still marshals")
	}
}

// TC-1033-04: no rendering of the Material carries the private key: %v,
// %+v, the repo's redacting slog handler, json.Marshal.
func TestMint_TC1033_04_KeyNeverRendered(t *testing.T) {
	m := mint(t)
	lines := strings.Split(strings.TrimSpace(string(m.Key.Reveal())), "\n")
	body := lines[1 : len(lines)-1]
	var logged bytes.Buffer
	log := logkit.New(&logged, logkit.RedactSecrets())
	log.LogAttrs(t.Context(), slog.LevelInfo, "minted", slog.Any("material", m))
	j, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"%v": fmt.Sprintf("%v", m), "%+v": fmt.Sprintf("%+v", m), "slog": logged.String(), "json": string(j)} {
		if strings.Contains(out, "PRIVATE KEY") {
			t.Errorf("%s renders the key's PEM: %s", name, out)
		}
		for _, l := range body {
			if strings.Contains(out, l) {
				t.Errorf("%s renders a line of the key", name)
				break
			}
		}
	}
}
