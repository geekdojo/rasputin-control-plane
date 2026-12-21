package radius

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The one Argon2id parameter set a verifier may use: m=64 MiB, t=3, p=1, the
// parameters Rasputin already runs for the backup passphrase (radius.md
// §5.2), a 16-byte salt and a 32-byte hash.
const (
	argonMemoryKiB = 64 * 1024
	argonTime      = 3
	argonThreads   = 1
	argonSaltLen   = 16
	argonHashLen   = 32
)

// phcPrefix is everything before the salt in a verifier this release
// accepts: the PHC string format with exactly those parameters.
var phcPrefix = []byte(fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$", argon2.Version, argonMemoryKiB, argonTime, argonThreads))

// Verifier is a parsed network-password verifier: its salt, and its hash as
// a secret.
type Verifier struct {
	salt []byte
	hash secret.Value
}

var errVerifier = errors.New("radius: the verifier is not an Argon2id PHC string with this release's parameters")

// ParseVerifier reads v, a PHC string
// $argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash> in unpadded standard base64.
// Any other algorithm, version or parameter, bad base64 or another salt or
// hash length is refused; the error never carries v's bytes.
func ParseVerifier(v secret.Value) (Verifier, error) {
	b := v.Reveal()
	rest, ok := bytes.CutPrefix(b, phcPrefix)
	if !ok {
		return Verifier{}, errVerifier
	}
	saltB64, hashB64, ok := bytes.Cut(rest, []byte("$"))
	if !ok {
		return Verifier{}, errVerifier
	}
	salt, err := decodeExact(saltB64, argonSaltLen)
	if err != nil {
		return Verifier{}, errVerifier
	}
	hash, err := decodeExact(hashB64, argonHashLen)
	if err != nil {
		return Verifier{}, errVerifier
	}
	h := secret.New(hash)
	clear(hash)
	return Verifier{salt: salt, hash: h}, nil
}

// decodeExact decodes unpadded standard base64 that must hold exactly n
// bytes.
func decodeExact(src []byte, n int) ([]byte, error) {
	enc := base64.RawStdEncoding.Strict()
	if enc.DecodedLen(len(src)) != n {
		return nil, errVerifier
	}
	out := make([]byte, n)
	if got, err := enc.Decode(out, src); err != nil || got != n {
		clear(out)
		return nil, errVerifier
	}
	return out, nil
}

// NewVerifier makes a verifier for pw with a salt drawn from rand: the one
// place the verifier's format is written, for the CI rig now and Identity
// 9.3's credential issuing later.
func NewVerifier(pw secret.Value, rand io.Reader) (secret.Value, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rand, salt); err != nil {
		return secret.Value{}, fmt.Errorf("radius: draw a verifier's salt: %w", err)
	}
	hash := argon2.IDKey(pw.Reveal(), salt, argonTime, argonMemoryKiB, argonThreads, argonHashLen)
	enc := base64.RawStdEncoding
	out := make([]byte, 0, len(phcPrefix)+enc.EncodedLen(argonSaltLen)+1+enc.EncodedLen(argonHashLen))
	out = append(out, phcPrefix...)
	out = enc.AppendEncode(out, salt)
	out = append(out, '$')
	out = enc.AppendEncode(out, hash)
	clear(hash)
	v := secret.New(out)
	clear(out)
	return v, nil
}

// verifierSum identifies a verifier in the failure store without holding
// it: a changed password restarts the count. The verifier already holds a
// salted hash, so its digest reveals nothing about the password.
func verifierSum(v secret.Value) string {
	sum := sha256.Sum256(v.Reveal())
	return hex.EncodeToString(sum[:])
}

// Argon2Checker is the production checker: argon2.IDKey and a constant-time
// compare (SEC-CRYPTO).
type Argon2Checker struct{}

// Check reports whether pw matches v.
func (Argon2Checker) Check(v Verifier, pw secret.Value) bool {
	got := argon2.IDKey(pw.Reveal(), v.salt, argonTime, argonMemoryKiB, argonThreads, argonHashLen)
	defer clear(got)
	return subtle.ConstantTimeCompare(got, v.hash.Reveal()) == 1
}

// Dummy costs what Check costs and decides nothing: it is run for every
// refusal that has no verifier to check, so every refusal takes one
// Argon2id check's time.
func (a Argon2Checker) Dummy(v Verifier, pw secret.Value) { _ = a.Check(v, pw) }

// dummyVerifier is a verifier no password matches in practice: a random salt
// and hash, drawn once at construction.
func dummyVerifier(rand io.Reader) (Verifier, error) {
	b := make([]byte, argonSaltLen+argonHashLen)
	if _, err := io.ReadFull(rand, b); err != nil {
		return Verifier{}, fmt.Errorf("radius: draw the dummy verifier: %w", err)
	}
	v := Verifier{salt: append([]byte(nil), b[:argonSaltLen]...), hash: secret.New(b[argonSaltLen:])}
	clear(b)
	return v, nil
}
