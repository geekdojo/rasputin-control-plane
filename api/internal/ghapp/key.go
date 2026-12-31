package ghapp

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

// minKeyBits is the smallest RSA key accepted. GitHub generates 2048-bit
// keys; a smaller one is not a key GitHub issued.
const minKeyBits = 2048

// parseKey parses a GitHub App private key: exactly one PEM block, PKCS#1
// ("RSA PRIVATE KEY") or PKCS#8 ("PRIVATE KEY"), RSA of at least minKeyBits,
// not encrypted, with no headers and nothing but white space after it. A
// refusal is ErrKeyInvalid with the reason, never the key's bytes.
func parseKey(b []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(b)
	switch {
	case block == nil:
		return nil, fmt.Errorf("%w: it is not one PEM block", ErrKeyInvalid)
	case len(bytes.TrimSpace(rest)) != 0:
		return nil, fmt.Errorf("%w: there is more after the PEM block", ErrKeyInvalid)
	case len(block.Headers) != 0 || block.Type == "ENCRYPTED PRIVATE KEY":
		return nil, fmt.Errorf("%w: it is encrypted", ErrKeyInvalid)
	}
	defer clear(block.Bytes)
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: the PKCS#1 key does not parse", ErrKeyInvalid)
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: the PKCS#8 key does not parse", ErrKeyInvalid)
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: it is not an RSA key", ErrKeyInvalid)
		}
		key = rk
	default:
		return nil, fmt.Errorf("%w: the PEM block is not a private key", ErrKeyInvalid)
	}
	if key.N.BitLen() < minKeyBits {
		return nil, fmt.Errorf("%w: the RSA key is shorter than %d bits", ErrKeyInvalid, minKeyBits)
	}
	return key, nil
}
