package alerts

import (
	"strings"
	"testing"
)

// TC-1167-44 (the break-glass alert): the account keeps its roles
// (geekdojo/geekdojo-brain#1287), its require-a-second-step setting is turned
// off, and its owner signs in, chooses a new password and saves new recovery
// codes before using the console; no passkey, security key or
// authenticator app is named as needed. It is a sentence.
func TestBreakGlassResetDetail_TC1167_44(t *testing.T) {
	const want = "A repair session removed this account's second steps and recovery codes and set a temporary password. " +
		"The account keeps its roles, and its require-a-second-step setting is turned off. " +
		"Its owner must sign in with that password, choose a new one and save new recovery codes before they can use the console. " +
		"If nobody here asked for this, treat the control plane as compromised."
	if breakGlassResetDetail != want {
		t.Errorf("breakGlassResetDetail = %q", breakGlassResetDetail)
	}
	for _, never := range []string{"passkey", "security key", "authenticator app"} {
		if strings.Contains(breakGlassResetDetail, never) {
			t.Errorf("it names %s", never)
		}
	}
}
