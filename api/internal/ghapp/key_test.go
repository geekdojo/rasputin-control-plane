package ghapp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TC-1223-04: the two RSA-2048 forms are accepted; every other PEM is
// refused github_app_key_invalid through Bind, before any GitHub call.
func TestParseKey_TC1223_04(t *testing.T) {
	k := testKey(t, 0)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	// A legacy RFC 1423 encrypted key, as OpenSSL writes one: its headers
	// mark it, and its bytes are ciphertext.
	enc := &pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED",
		"DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: x509.MarshalPKCS1PrivateKey(k)}
	bad := map[string][]byte{
		"EC P-256":         pkcs8(t, ec),
		"RSA-1024":         pkcs1(small),
		"encrypted":        pem.EncodeToMemory(enc),
		"encrypted PKCS#8": pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"two blocks":       append(pkcs1(k), pkcs1(k)...),
		"trailing bytes":   append(pkcs1(k), []byte("trailing")...),
		"empty":            {},
		"not PEM":          []byte("not a key at all"),
		"public key":       pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&k.PublicKey)}),
		"PKCS#1 garbage":   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"PKCS#8 garbage":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
	}
	for name, b := range map[string][]byte{"PKCS#1": pkcs1(k), "PKCS#8": pkcs8(t, k), "PKCS#1 with a newline after": append(pkcs1(k), '\n')} {
		if got, err := parseKey(b); err != nil || got.N.Cmp(k.N) != 0 {
			t.Errorf("%s: %v, want the key", name, err)
		}
	}
	for name, b := range bad {
		gh := newFakeGitHub(t, &k.PublicKey).installed(accountOrganization, ScopeRepository)
		r := newRig(t, gh)
		rq := req(ScopeRepository, nil, 11)
		if len(b) > 0 {
			rq = req(ScopeRepository, b, 11)
		}
		_, err := r.bind(rq)
		if !errors.Is(err, ErrKeyInvalid) {
			t.Errorf("%s: Bind = %v, want ErrKeyInvalid", name, err)
		}
		if n := len(gh.callLog()); n != 0 {
			t.Errorf("%s: GitHub was called %d times", name, n)
		}
		if _, ok := r.store.raw(appA); ok {
			t.Errorf("%s: an entry was stored", name)
		}
		if strings.Contains(err.Error(), string(b)) && len(b) > 0 {
			t.Errorf("%s: the error quotes the key", name)
		}
	}
}

// TC-1223-05: sign sets alg RS256, iss the client ID, iat T−60 s and exp
// iat+9 min, no other claim, and verifies under the fixture public key.
func TestSign_TC1223_05(t *testing.T) {
	k := testKey(t, 0)
	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	v, err := sign(clientID, k, at)
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(string(v.Reveal()), claims, func(*jwt.Token) (any, error) { return &k.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithTimeFunc(func() time.Time { return at }))
	if err != nil {
		t.Fatalf("the JWT does not verify: %v", err)
	}
	if tok.Header["alg"] != "RS256" {
		t.Errorf("alg = %v", tok.Header["alg"])
	}
	want := map[string]any{"iss": clientID, "iat": float64(at.Add(-60 * time.Second).Unix()), "exp": float64(at.Add(-60*time.Second + 9*time.Minute).Unix())}
	if len(claims) != len(want) {
		t.Errorf("claims = %v, want exactly iss, iat and exp", claims)
	}
	for k, w := range want {
		if claims[k] != w {
			t.Errorf("%s = %v, want %v", k, claims[k], w)
		}
	}
	if _, err := jwt.Parse(string(v.Reveal()), func(*jwt.Token) (any, error) { return &testKey(t, 1).PublicKey, nil },
		jwt.WithTimeFunc(func() time.Time { return at })); err == nil {
		t.Error("the JWT verified under another key")
	}
}
