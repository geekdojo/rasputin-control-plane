// Package signingkey is the realm's one signing key for SAML responses and
// tokens (geekdojo/geekdojo-brain#1033, Identity 7.9; app-sso.md §10).
//
// The api mints one RSA-2048 key with a self-signed certificate that never
// expires (notAfter 99991231235959Z), installs it once as the realm's
// rasputin-signing key provider (migration m0001), and never re-mints it:
// some SAML service providers pin the certificate's bytes, so any routine
// change would break their sign-in. The Keeper checks the realm against its
// record in rasputin.db on every converge, and raises a critical alert on any
// difference. The key changes only through the compromise Job
// identity.rotate_signing_key.
package signingkey

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

const (
	// ComponentName is the key provider's name in the realm.
	ComponentName = "rasputin-signing"
	// ProviderID is Keycloak's imported-RSA key provider.
	ProviderID = "rsa"
	// KeyProviderType is the component type of every key provider.
	KeyProviderType = "org.keycloak.keys.KeyProvider"
	// KidPrefix starts every kid the api mints.
	KidPrefix = "rasputin-"
	// Algorithm is the signing algorithm.
	Algorithm = "RS256"
	// priority is the key provider's priority, the baseline's own.
	priority = "100"
	keyBits  = 2048
)

// NotAfter is the certificate's notAfter: the last second GeneralizedTime
// can hold, so the certificate never expires.
var NotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// Material is one minted key. Key is the PKCS#8 PEM of the private key; the
// rest is public.
type Material struct {
	Kid        string
	CertPEM    string
	CertSHA256 string
	Key        secret.Value
}

// Destroy zeroes the private key.
func (m Material) Destroy() { m.Key.Destroy() }

// Mint makes an RSA-2048 key and a self-signed certificate for it, with
// subject CN subject, notBefore now and notAfter NotAfter. rnd supplies the
// certificate's 128-bit serial. rsa.GenerateKey is given rnd too, but since
// Go 1.26 it draws from crypto/rand whatever reader it is given (F-1033-06).
func Mint(rnd io.Reader, now time.Time, subject string) (Material, error) {
	if rnd == nil {
		return Material{}, errors.New("signingkey: no randomness")
	}
	key, err := rsa.GenerateKey(rnd, keyBits)
	if err != nil {
		return Material{}, fmt.Errorf("signingkey: generate the key: %w", err)
	}
	raw := make([]byte, 16)
	if _, err := io.ReadFull(rnd, raw); err != nil {
		return Material{}, fmt.Errorf("signingkey: read the serial: %w", err)
	}
	serial := new(big.Int).SetBytes(raw)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: subject},
		NotBefore:    now.UTC(),
		NotAfter:     NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rnd, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return Material{}, fmt.Errorf("signingkey: make the certificate: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return Material{}, fmt.Errorf("signingkey: encode the public key: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Material{}, fmt.Errorf("signingkey: encode the private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	m := Material{
		Kid:        Kid(spki),
		CertPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CertSHA256: CertHash(der),
		Key:        secret.New(keyPEM),
	}
	clear(keyPEM)
	clear(pkcs8)
	return m, nil
}

// Kid is the kid of the key whose SubjectPublicKeyInfo DER is spki:
// "rasputin-" and the first 32 hex characters of its sha256.
func Kid(spki []byte) string {
	sum := sha256.Sum256(spki)
	return KidPrefix + hex.EncodeToString(sum[:])[:32]
}

// CertHash is the hex sha256 of a certificate's DER.
func CertHash(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// Component is the key provider's create body, a child of the realm whose
// internal id is parentID.
func (m Material) Component(parentID string) any {
	return componentBody{parentID: parentID, m: m}
}

// componentBody is the component-create request body. It marshals itself
// so the private key's PEM goes only into the request body, which the
// identity client zeroes once the call returns.
type componentBody struct {
	parentID string
	m        Material
}

// config is the component's config without the private key.
func (c componentBody) config() map[string][]string {
	return map[string][]string{
		"priority": {priority}, "enabled": {"true"}, "active": {"true"},
		"algorithm": {Algorithm}, "keyUse": {"sig"}, "kid": {c.m.Kid}, "certificate": {c.m.CertPEM},
	}
}

// MarshalJSON writes the component with its config, the private key's PEM
// last, JSON-escaped byte by byte.
func (c componentBody) MarshalJSON() ([]byte, error) {
	head, err := json.Marshal(struct {
		Name         string              `json:"name"`
		ProviderID   string              `json:"providerId"`
		ProviderType string              `json:"providerType"`
		ParentID     string              `json:"parentId,omitempty"`
		Config       map[string][]string `json:"config"`
	}{ComponentName, ProviderID, KeyProviderType, c.parentID, c.config()})
	if err != nil {
		return nil, err
	}
	// head ends "}}": the config's close, then the component's.
	head = append(head[:len(head)-2], `,"privateKey":["`...)
	const tail = `"]}}`
	b := c.m.Key.Reveal()
	if len(b) == 0 {
		return nil, errors.New("signingkey: the private key is gone")
	}
	// out grows from head, which json.Marshal returned as a buffer of our own:
	// no capacity is computed from the key's length.
	out := head
	for _, ch := range b {
		switch {
		case ch == '"' || ch == '\\':
			out = append(out, '\\', ch)
		case ch == '\n':
			out = append(out, '\\', 'n')
		case ch < 0x20 || ch >= 0x7f:
			out = append(out, fmt.Sprintf(`\u%04x`, ch)...)
		default:
			out = append(out, ch)
		}
	}
	return append(out, tail...), nil
}
