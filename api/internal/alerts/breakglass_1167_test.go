package alerts

import (
	"strings"
	"testing"
)

// TC-1167-44 (the break-glass alert): the account's roles come back once it
// has signed in, chosen a new password and saved new recovery codes, and its
// require-a-second-step setting is turned off; no passkey, security key or
// authenticator app is named as needed. It is a sentence.
func TestBreakGlassResetDetail_TC1167_44(t *testing.T) {
	const want = "A repair session removed this account's second steps, recovery codes and roles and set a temporary password. " +
		"Its roles come back once it has signed in, chosen a new password and saved new recovery codes, and its require-a-second-step " +
		"setting is turned off. If nobody here asked for this, treat the control plane as compromised."
	if breakGlassResetDetail != want {
		t.Errorf("breakGlassResetDetail = %q", breakGlassResetDetail)
	}
	for _, never := range []string{"passkey", "security key", "authenticator app"} {
		if strings.Contains(breakGlassResetDetail, never) {
			t.Errorf("it names %s", never)
		}
	}
}
