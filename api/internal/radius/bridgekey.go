package radius

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The bridge key's files in its directory, <data>/tls/radius-bridge.
const (
	bridgeKeyFile  = "key.pem"
	bridgeCertFile = "cert.pem"
)

// certNotBefore and certNotAfter bracket the bridge key's self-signed
// wrapper. Nothing verifies them: the node listener admits the key by its
// SPKI hash and reads nothing else of the certificate, so the dates are as
// wide as RFC 5280 allows, as the agent's node keys' are.
var (
	certNotBefore = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	certNotAfter  = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
)

// BridgeKey is the key FreeRADIUS presents to the api's RADIUS routes,
// registered under proto.NodeKeyRadius for the control plane's own node.
type BridgeKey struct {
	// CertPEM is the key's self-signed clientAuth wrapper.
	CertPEM []byte
	// Key is the private key as PEM.
	Key secret.Value
	// SPKI is the key's hash, as the node listener admits it.
	SPKI string
}

// EnsureBridgeKey returns the bridge key kept in dir, generating it the
// first time: ECDSA P-256 from rand, written 0600 through atrest. A key file
// that exists but does not parse is an error and is never replaced, so a
// registered key is never silently swapped for another. The wrapper is
// rewritten whenever it does not wrap the key.
func EnsureBridgeKey(dir string, rand io.Reader) (BridgeKey, error) {
	if err := atrest.EnsureSecretDir(dir); err != nil {
		return BridgeKey{}, fmt.Errorf("radius: the bridge key directory: %w", err)
	}
	// The reads go through a root on dir, so neither can leave the bridge
	// key's own directory, whatever a link in it points at (gosec G304).
	root, err := os.OpenRoot(dir)
	if err != nil {
		return BridgeKey{}, fmt.Errorf("radius: open the bridge key directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	keyPath := filepath.Join(dir, bridgeKeyFile)
	key, signer, err := readBridgeKey(root, keyPath)
	if errors.Is(err, fs.ErrNotExist) {
		key, signer, err = newBridgeKey(keyPath, rand)
	}
	if err != nil {
		return BridgeKey{}, err
	}
	certPEM, spkiDER, err := ensureBridgeCert(root, filepath.Join(dir, bridgeCertFile), signer, rand)
	if err != nil {
		key.Destroy()
		return BridgeKey{}, err
	}
	return BridgeKey{CertPEM: certPEM, Key: key, SPKI: proto.NodeKeySPKIHashForDER(spkiDER)}, nil
}

// readBridgeKey reads bridgeKeyFile in root; path names it in errors.
func readBridgeKey(root *os.Root, path string) (secret.Value, *ecdsa.PrivateKey, error) {
	b, err := root.ReadFile(bridgeKeyFile)
	if err != nil {
		return secret.Value{}, nil, err
	}
	key := secret.New(b)
	clear(b)
	signer, err := parseBridgeKey(key)
	if err != nil {
		key.Destroy()
		return secret.Value{}, nil, fmt.Errorf("radius: the bridge key %s does not parse; it is not replaced: %w", path, err)
	}
	return key, signer, nil
}

func parseBridgeKey(key secret.Value) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(key.Reveal())
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("no PEM PRIVATE KEY block")
	}
	defer clear(block.Bytes)
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 key")
	}
	return ec, nil
}

func newBridgeKey(path string, rand io.Reader) (secret.Value, *ecdsa.PrivateKey, error) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand)
	if err != nil {
		return secret.Value{}, nil, fmt.Errorf("radius: generate the bridge key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return secret.Value{}, nil, fmt.Errorf("radius: encode the bridge key: %w", err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	clear(der)
	defer clear(b)
	// Exclusive: two converges racing a first start must not each write a
	// different key.
	if err := atrest.CreateSecretFile(path, b); err != nil {
		return secret.Value{}, nil, fmt.Errorf("radius: write the bridge key: %w", err)
	}
	return secret.New(b), signer, nil
}

// ensureBridgeCert returns the wrapper, bridgeCertFile in root, when it wraps
// signer's key, and otherwise writes a new one at path.
func ensureBridgeCert(root *os.Root, path string, signer *ecdsa.PrivateKey, rand io.Reader) ([]byte, []byte, error) {
	want, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, nil, fmt.Errorf("radius: the bridge key's public half: %w", err)
	}
	if b, err := root.ReadFile(bridgeCertFile); err == nil {
		if block, _ := pem.Decode(b); block != nil && block.Type == "CERTIFICATE" {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil && bytes.Equal(cert.RawSubjectPublicKeyInfo, want) {
				return b, want, nil
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("radius: read the bridge key's certificate: %w", err)
	}
	serial, err := randSerial(rand)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "rasputin-radius-bridge"},
		NotBefore:             certNotBefore,
		NotAfter:              certNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return nil, nil, fmt.Errorf("radius: self-sign the bridge key: %w", err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := atrest.WritePublicFile(path, b); err != nil {
		return nil, nil, fmt.Errorf("radius: write the bridge key's certificate: %w", err)
	}
	return b, want, nil
}

func randSerial(rand io.Reader) (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand, b); err != nil {
		return nil, fmt.Errorf("radius: draw a serial: %w", err)
	}
	b[0] = b[0]&0x7f | 0x40
	return new(big.Int).SetBytes(b), nil
}
