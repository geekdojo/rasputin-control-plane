package pwpolicy

import "testing"

// TC-1021-12: the summary is the parsed policy, so the SIGN-IN POLICY tab
// reads the rules Check enforces: the realm's policy is 15 to 128
// characters, not the username, not the email, and not on the deny list.
func TestSummary_TC1021_12_RealmPolicy(t *testing.T) {
	c, _ := checker(t, "x")
	want := Summary{Min: 15, Max: 128, NotUsername: true, NotEmail: true, DenyList: true}
	if got := c.Summary(); got != want {
		t.Errorf("Summary() = %+v, want %+v", got, want)
	}
	bare, err := New("", "length(16)")
	if err != nil {
		t.Fatal(err)
	}
	if got := bare.Summary(); got != (Summary{Min: 16}) {
		t.Errorf("a length-only policy: %+v", got)
	}
}
