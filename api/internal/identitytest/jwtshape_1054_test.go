package identitytest

import "testing"

// F-1054-26: TC-989-35's JWT check finds a token's shape, whole or cut where
// SQLite moves a long row onto an overflow page, and never a Keycloak 26
// session id, which may hold the bare "eyJ" by chance. It needs no identity
// service.
func TestJWTShape_F1054_26(t *testing.T) {
	const header, payload = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIiwic2lkIjoiYWJjIn0"
	for _, c := range []struct {
		name string
		raw  string
		want bool
	}{
		{"a whole token among other bytes", "\x00\x17" + header + "." + payload + ".c2lnbmF0dXJl\x01", true},
		{"a token cut inside its payload", header + "." + payload[:12], true},
		{"a session id holding eyJ, beside the next field", "Q3xeyJk9_pLm-2aZcVbN8wRt" + `["admin"]`, false},
		{"a session id ending in eyJ, beside a dot", "Q3xk9_pLm-2aZcVbN8wReyJ" + ".eyJ", false},
	} {
		if got := jwtShape.MatchString(c.raw); got != c.want {
			t.Errorf("%s: jwtShape matched %v, want %v", c.name, got, c.want)
		}
	}
}
