package accounts

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// TC-319-36 (PR 1's part): a fresh action whose payload names a Return
// lands there after submitting; one without lands on its first job's Tasks
// page. An administrator's drawer change, on their own account too, is
// decided by Requests, which never sets Return, so it still lands on
// /tasks?id=; and Return cannot arrive in a request's spec.
func TestFreshAction_TC319_36_Return(t *testing.T) {
	var kinds []string
	runner := submitterFunc(func(_ context.Context, _ authz.Submitter, kind string, _ any, prepare func(string) error) (*jobs.Job, error) {
		kinds = append(kinds, kind)
		if err := prepare("job-9"); err != nil {
			return nil, err
		}
		return &jobs.Job{ID: "job-9"}, nil
	})
	action, err := NewFreshAction(runner, NewFresh())
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{Sub: "self"}
	change := FreshChange{Kind: KindRemoveCredential, Spec: CredentialSpec{AccountID: "self", CredentialID: "c1"}}
	if next, err := action.Run(t.Context(), p, &FreshPayload{Changes: []FreshChange{change}, Return: auth.ConsoleProfilePath}); err != nil ||
		next != auth.ConsoleProfilePath {
		t.Errorf("with Return: %q, %v; want %s", next, err, auth.ConsoleProfilePath)
	}
	if next, err := action.Run(t.Context(), p, &FreshPayload{Changes: []FreshChange{change}}); err != nil || next != "/tasks?id=job-9" {
		t.Errorf("without Return: %q, %v; want /tasks?id=job-9", next, err)
	}
	if len(kinds) != 2 {
		t.Errorf("submitted %v, want the change twice", kinds)
	}

	// The drawer: an administrator removes a credential on their own
	// account through Requests.
	h := newChangeHarness(t)
	h.kc.add(person{sub: "self", name: "self", email: "s@example.invalid", enabled: true, actions: []any{},
		creds: []string{"password", "otp", "webauthn"}, sessions: []string{"S1"}})
	admin := auth.Principal{Sub: "self", Roles: []string{"admin"}, Session: auth.SessionRef{SID: "S1"}}
	spec := json.RawMessage(`{"accountId":"self","credentialId":"id-otp-1"}`)
	ack, err := h.requests.Request(t.Context(), admin.Submitter(), "S1", RequestInput{Kind: KindRemoveCredential, Spec: spec})
	if err != nil || ack.Confirm == nil {
		t.Fatalf("the drawer's first request: %+v, %v", ack, err)
	}
	ans, err := h.requests.Request(t.Context(), admin.Submitter(), "S1", RequestInput{Kind: KindRemoveCredential, Spec: spec,
		StateToken: ack.Confirm.Token})
	if err != nil || ans.Fresh == nil || ans.Fresh.Return != "" {
		t.Fatalf("the drawer's confirmed request: %+v, %v; want a fresh sign-in with no Return", ans, err)
	}
	if _, err := h.requests.Request(t.Context(), admin.Submitter(), "S1", RequestInput{Kind: KindRemoveCredential,
		Spec: json.RawMessage(`{"accountId":"self","credentialId":"id-otp-1","return":"/elsewhere"}`)}); err == nil {
		t.Error("a spec carrying return was accepted")
	}
}
