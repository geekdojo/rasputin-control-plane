package ghapp

import (
	"crypto/rsa"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// jwtLifetime is how long an App JWT the service signs is valid: GitHub
// refuses one valid for more than 10 minutes, and this is the scale set
// client's own value. The service signs a fresh JWT for each issuance and
// keeps none, so the lifetime bounds only a JWT copied out of the api.
const jwtLifetime = 9 * time.Minute

// jwtBackdate is how far before now iat is set, so a GitHub clock a little
// behind the api's still accepts the JWT (GitHub's documented allowance).
const jwtBackdate = 60 * time.Second

// sign is the App JWT for clientID at now: RS256 over iss (the client ID),
// iat (now − jwtBackdate) and exp (iat + jwtLifetime), and no other claim.
// Only the service builds the claims; no caller supplies any.
func sign(clientID string, key *rsa.PrivateKey, now time.Time) (secret.Value, error) {
	iat := now.Add(-jwtBackdate)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:    clientID,
		IssuedAt:  jwt.NewNumericDate(iat),
		ExpiresAt: jwt.NewNumericDate(iat.Add(jwtLifetime)),
	})
	s, err := tok.SignedString(key)
	if err != nil {
		return secret.Value{}, fmt.Errorf("ghapp: sign the App JWT: %w", err)
	}
	return secret.New([]byte(s)), nil
}
