package profile

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// recordRequests records each request and answers ans.
type recordRequests struct {
	ins  []accounts.RequestInput
	by   []string
	sids []string
	ans  accounts.Answer
}

func (r *recordRequests) Request(_ context.Context, by authz.Submitter, sid string, in accounts.RequestInput) (accounts.Answer, error) {
	r.ins = append(r.ins, in)
	r.by = append(r.by, by.CreatedBy())
	r.sids = append(r.sids, sid)
	return r.ans, nil
}

// Changes asks for the caller's own account only, from the caller's own
// identity session, and sends a fresh sign-in back to Profile (TC-319-36's
// profile.Changes leg); a credential the caller does not hold is
// ErrNotYours with nothing asked (TC-319-09's service leg); a failed
// credential read wraps accounts.ErrIdentityUnavailable.
func TestChanges_OwnAccountAndReturn(t *testing.T) {
	u := &fakeUsers{creds: map[string][]accounts.Credential{"A": {cred("mine", "otp")}, "B": {cred("theirs", "otp")}}}
	rq := &recordRequests{ans: accounts.Answer{Fresh: &accounts.FreshPayload{}}}
	c, err := NewChanges(ChangesDeps{Requests: rq, Credentials: u})
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{Sub: "A", Session: auth.SessionRef{SID: "sid1"}}
	ans, err := c.RemoveCredential(t.Context(), p, "mine", "tok")
	if err != nil || ans.Fresh == nil || ans.Fresh.Return != auth.ConsoleProfilePath {
		t.Fatalf("RemoveCredential = %+v, %v; want a fresh sign-in returning to Profile", ans, err)
	}
	var s map[string]any
	if err := json.Unmarshal(rq.ins[0].Spec, &s); err != nil || s["accountId"] != "A" || s["credentialId"] != "mine" ||
		rq.ins[0].StateToken != "tok" || rq.by[0] != "A" || rq.sids[0] != "sid1" {
		t.Errorf("asked %s %+v by %s from %s", rq.ins[0].Spec, rq.ins[0], rq.by[0], rq.sids[0])
	}
	for _, id := range []string{"theirs", "nothing", ""} {
		if _, err := c.RemoveCredential(t.Context(), p, id, ""); !errors.Is(err, ErrNotYours) {
			t.Errorf("remove %q: %v, want ErrNotYours", id, err)
		}
		if _, err := c.RenameCredential(t.Context(), p, id, secret.New([]byte("x"))); !errors.Is(err, ErrNotYours) {
			t.Errorf("rename %q: %v, want ErrNotYours", id, err)
		}
	}
	if len(rq.ins) != 1 {
		t.Errorf("%d requests, want only the one for A's own credential", len(rq.ins))
	}
	u.listErr = errors.New("down")
	if _, err := c.RemoveCredential(t.Context(), p, "mine", ""); !errors.Is(err, accounts.ErrIdentityUnavailable) {
		t.Errorf("a failed read: %v", err)
	}
	if _, err := NewChanges(ChangesDeps{}); err == nil {
		t.Error("NewChanges accepted no collaborators")
	}
}
