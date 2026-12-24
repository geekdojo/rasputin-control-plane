package identitytest

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/sessions"
)

// TC-1289-39 (geekdojo/geekdojo-brain#1289, register row T397): a role
// edit's saml_sessions step ends its holders' SAML sessions through the
// real sessions.Ender, which the identity service honours: the holder's
// session at the SAML device is gone, and another account's session
// survives. The step's own reading of the change step's accounts is
// TC-1289-27's.
func (o *outsideRig) tc1289SAML(t *testing.T, entityID, acsURL string) {
	auth := o.samlAuthURL(t, entityID, acsURL)
	holder := o.account(t, "tc1289-saml-holder", map[string][]string{"rasputin_network": {"gear-read"}})
	other := o.account(t, "tc1289-saml-other", map[string][]string{"rasputin_network": {"gear-read"}})
	for _, a := range []account{holder, other} {
		if resp, ans := o.samlSignIn(t, auth, a); resp == "" {
			t.Fatalf("%s's SAML sign-in returned no response: %d", a.name, ans.status)
		}
	}
	sessionsOf := func(id string) []string {
		t.Helper()
		_, out := o.admin(t).must(http.StatusOK, http.MethodGet, "/users/"+id+"/sessions", nil)
		var ss []struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(out, &ss); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, s := range ss {
			ids = append(ids, s.ID)
		}
		return ids
	}
	otherBefore := sessionsOf(other.id)
	if len(sessionsOf(holder.id)) == 0 || len(otherBefore) == 0 {
		t.Fatal("a sign-in left no session")
	}
	n, err := sessions.Ender{Admin: o.session}.EndSAML(t.Context(), holder.id)
	if err != nil || n == 0 {
		t.Fatalf("EndSAML = %d, %v", n, err)
	}
	if got := sessionsOf(holder.id); len(got) != 0 {
		t.Errorf("the holder still has sessions %v", got)
	}
	if got := sessionsOf(other.id); !slices.Equal(got, otherBefore) {
		t.Errorf("the other account's sessions %v, want %v", got, otherBefore)
	}
}
