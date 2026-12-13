package identitytest

// The codes-running-low state's input on real data
// (geekdojo/geekdojo-brain#330): TC-330-16 on the rules rig, inside
// TestSignInRules_AgainstPinnedKeycloak. accounts.CodesLow keys the state,
// the Profile banner and the warning alert on the account listing's
// "require MFA" setting, so the listing the Accounts page and the alert
// read must carry it from the identity service's own representation.

import (
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// TC-330-16: Users.Directory reads the setting per account, on and off,
// and reads it again after it is turned off.
func (r *rulesRig) tc330requireMFA(t *testing.T) {
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: r.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	on := r.account(t, "tc330-on", map[string][]string{flows.AttrRequireMFA: {"true"}})
	off := r.account(t, "tc330-off", nil)
	listed := func(when string) map[string]bool {
		t.Helper()
		all, err := users.Directory(t.Context())
		if err != nil {
			t.Fatalf("%s: the account listing: %v", when, err)
		}
		out := map[string]bool{}
		for _, l := range all {
			if l.ID == on.id || l.ID == off.id {
				out[l.ID] = l.RequireMFA
			}
		}
		if len(out) != 2 {
			t.Fatalf("%s: the listing holds %d of the two accounts", when, len(out))
		}
		return out
	}
	got := listed("set on one")
	if !got[on.id] || got[off.id] {
		t.Errorf("set on one: on reads %v, off reads %v; want true and false", got[on.id], got[off.id])
	}
	// Turned off as accounts.set_require_mfa turns it off: the attribute
	// removed.
	if err := users.SetRequireMFA(t.Context(), on.id, false); err != nil {
		t.Fatalf("turn the setting off: %v", err)
	}
	if got := listed("turned off"); got[on.id] {
		t.Error("after the setting was turned off the listing still reads it on")
	}
}
