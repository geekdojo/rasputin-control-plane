package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

func change(kind, spec string) RequestInput {
	return RequestInput{Kind: kind, Spec: json.RawMessage(spec)}
}

// jobCount is how many jobs the harness's ledger holds.
func (c *changeHarness) jobCount(t *testing.T) int {
	t.Helper()
	c.runner.Wait()
	js, err := c.jobs.ListJobs(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(js)
}

// TC-1020-11 (the batch's part): a drawer batch holding a lowering change
// and no token answers one Confirm, its sentences joined and one batch
// token, and submits nothing; resent with that token it proceeds; resent
// after the target's role changed, a new token is asked for.
func TestRequestAll_TC1020_11_BatchConfirm(t *testing.T) {
	h := newChangeHarness(t)
	acct := `{"accountId":"` + target + `"}`
	batch := func() []RequestInput {
		return []RequestInput{change(KindSetRoles, `{"accountId":"`+target+`","roles":[]}`), change(KindRevokeAccess, acct)}
	}
	ans, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", batch(), "")
	if err != nil || ans.Confirm == nil || ans.Fresh != nil || len(ans.Jobs) != 0 {
		t.Fatalf("no token: %+v, %v", ans, err)
	}
	if !strings.Contains(ans.Confirm.Sentence, sentenceLowerRole) || !strings.Contains(ans.Confirm.Sentence, sentenceRevokeAccess) ||
		len(ans.Confirm.Token) != 64 {
		t.Errorf("the batch's confirmation: %+v", ans.Confirm)
	}
	if n := h.jobCount(t); n != 0 {
		t.Fatalf("%d jobs submitted before the confirmation", n)
	}
	single, _ := h.requests.Request(t.Context(), adminSubmitter, "sid", change(KindRevokeAccess, acct))
	if single.Confirm == nil || single.Confirm.Token == ans.Confirm.Token {
		t.Error("the batch token is one change's token")
	}
	if bad, _ := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", batch(), single.Confirm.Token); bad.Confirm == nil {
		t.Error("one change's token passed for the batch")
	}
	// The target's role changes: the old token no longer passes.
	h.kc.mu.Lock()
	h.kc.users[target].console = []string{"operator"}
	h.kc.mu.Unlock()
	again, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", batch(), ans.Confirm.Token)
	if err != nil || again.Confirm == nil || again.Confirm.Token == ans.Confirm.Token || len(again.Jobs) != 0 {
		t.Fatalf("after the role changed: %+v, %v", again, err)
	}
	ok, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", batch(), again.Confirm.Token)
	if err != nil || ok.Confirm != nil || len(ok.Jobs) != 2 || ok.Jobs[0].Kind != KindSetRoles || ok.Jobs[1].Kind != KindRevokeAccess {
		t.Fatalf("with the token: %+v, %v", ok, err)
	}
}

// TC-1020-12 (Requests and RequestAll): with the facts read failing, a
// set_roles or grant_access with no token, alone or in a batch, is an error
// wrapping ErrIdentityUnavailable, and nothing is submitted or prepared.
func TestRequests_TC1020_12_FailsClosed(t *testing.T) {
	h := newChangeHarness(t)
	h.factsC.err = errors.New("identity down")
	for _, in := range []RequestInput{
		change(KindSetRoles, `{"accountId":"`+target+`","roles":["viewer"]}`),
		change(KindGrantAccess, `{"accountId":"`+target+`","level":"user"}`),
	} {
		ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in)
		if !errors.Is(err, ErrIdentityUnavailable) || ans.Fresh != nil || ans.Job != nil || ans.Confirm != nil {
			t.Errorf("%s: %+v, %v", in.Kind, ans, err)
		}
		ans, err = h.requests.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{change(KindConfirmEmail, `{"accountId":"`+target+`"}`), in}, "")
		if !errors.Is(err, ErrIdentityUnavailable) || ans.Fresh != nil || len(ans.Jobs) != 0 || ans.Confirm != nil {
			t.Errorf("a batch with %s: %+v, %v", in.Kind, ans, err)
		}
	}
	if n := h.jobCount(t); n != 0 {
		t.Errorf("%d jobs submitted", n)
	}
}

// recSubmit records each submission and marks it with its job id.
type recSubmit struct {
	kinds []string
	specs []any
	fail  int
}

func (r *recSubmit) SubmitFor(_ context.Context, _ authz.Submitter, kind string, spec any, prepare func(string) error) (*jobs.Job, error) {
	if r.fail > 0 && len(r.kinds)+1 == r.fail {
		return nil, errors.New("refused")
	}
	r.kinds, r.specs = append(r.kinds, kind), append(r.specs, spec)
	id := fmt.Sprintf("j%d", len(r.kinds))
	if prepare != nil {
		if err := prepare(id); err != nil {
			return nil, err
		}
	}
	return &jobs.Job{ID: id, Kind: kind}, nil
}

// TC-1020-13: GIVE ACCESS with role Admin, apps Administrator and a ticked
// email is one fresh sign-in for all three changes, under the first fresh
// kind's key; at the callback each is submitted in order, only the fresh
// kinds marked, and the browser goes to the first job. A value kind in a
// batch is refused.
func TestRequestAll_TC1020_13_OneFreshSignIn(t *testing.T) {
	h := newChangeHarness(t)
	ins := []RequestInput{
		change(KindSetRoles, `{"accountId":"`+target+`","roles":["admin"]}`),
		change(KindGrantAccess, `{"accountId":"`+target+`","level":"admin"}`),
		change(KindConfirmEmail, `{"accountId":"`+target+`"}`),
	}
	ans, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", ins, "")
	if err != nil || ans.Fresh == nil || ans.Confirm != nil || len(ans.Jobs) != 0 {
		t.Fatalf("RequestAll: %+v, %v", ans, err)
	}
	var kinds []string
	for _, c := range ans.Fresh.Changes {
		kinds = append(kinds, c.Kind)
	}
	if !slices.Equal(kinds, []string{KindSetRoles, KindGrantAccess, KindConfirmEmail}) || ans.Fresh.Key() != KindSetRoles {
		t.Errorf("the pending action holds %v under %q", kinds, ans.Fresh.Key())
	}
	if n := h.jobCount(t); n != 0 {
		t.Fatalf("%d jobs before the fresh sign-in", n)
	}
	rec, fresh := &recSubmit{}, NewFresh()
	action, err := NewFreshAction(rec, fresh)
	if err != nil {
		t.Fatal(err)
	}
	next, err := action.Run(t.Context(), auth.Principal{Sub: adminA, Roles: []string{"admin"}}, ans.Fresh)
	if err != nil || next != "/tasks?id=j1" || !slices.Equal(rec.kinds, kinds) {
		t.Fatalf("Run: %q, %v, submitted %v", next, err, rec.kinds)
	}
	if rs, ok := rec.specs[0].(RoleSpec); !ok || rs.AccountID != target || !slices.Equal(rs.Roles, []string{"admin"}) {
		t.Errorf("the first spec %+v", rec.specs[0])
	}
	if !fresh.Take("j1") || !fresh.Take("j2") || fresh.Take("j3") {
		t.Error("the marks are not the fresh kinds' alone")
	}
	// A submission that fails returns its error; the jobs before it stand.
	failing := &recSubmit{fail: 2}
	action2, _ := NewFreshAction(failing, NewFresh())
	if _, err := action2.Run(t.Context(), auth.Principal{Sub: adminA}, ans.Fresh); err == nil || len(failing.kinds) != 1 {
		t.Errorf("a failing submission: %v, submitted %v", err, failing.kinds)
	}
	// A payload with no fresh kind, or an unknown kind, runs nothing.
	for _, pl := range []*FreshPayload{{}, {Changes: []FreshChange{{Kind: KindSetRoles, Spec: RoleSpec{}}, {Kind: "accounts.nope", Spec: AccountSpec{}}}}} {
		r := &recSubmit{}
		a, _ := NewFreshAction(r, NewFresh())
		if _, err := a.Run(t.Context(), auth.Principal{Sub: adminA}, pl); err == nil || len(r.kinds) != 0 {
			t.Errorf("payload %+v ran: %v %v", pl, err, r.kinds)
		}
	}
	// A value kind in a batch, and an empty batch.
	v := RequestInput{Kind: KindSetEmail, Spec: json.RawMessage(`{"accountId":"` + target + `"}`), Value: secret.New([]byte("a@example.test")), HasValue: true}
	_, err = h.requests.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{ins[0], v}, "")
	var bad *InvalidRequest
	if !errors.As(err, &bad) || bad.Cause != "batch_kind" || v.Value.Len() != 0 {
		t.Errorf("a value kind in a batch: %v", err)
	}
	if _, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{change(KindSetRequireMFA, `{"accountId":"`+target+`","on":true}`)}, ""); !errors.As(err, &bad) || bad.Cause != "batch_kind" {
		t.Errorf("require a second step in a batch: %v", err)
	}
	if _, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", nil, ""); !errors.As(err, &bad) || bad.Cause != "batch_empty" {
		t.Errorf("an empty batch: %v", err)
	}
	if _, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{change("accounts.nope", `{}`)}, ""); !errors.Is(err, ErrUnknownRequest) {
		t.Errorf("an unknown kind in a batch: %v", err)
	}
	if n := h.jobCount(t); n != 0 {
		t.Errorf("%d jobs after refused batches", n)
	}
}

// TC-1020-14: a batch with no raising change (role Viewer, apps User, on
// an account waiting for access) submits each change at once, its own job.
func TestRequestAll_TC1020_14_NoRaise(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.add(person{sub: "w", name: "w", email: "w@example.invalid", enabled: true, actions: []any{}})
	ans, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{
		change(KindSetRoles, `{"accountId":"w","roles":["viewer"]}`),
		change(KindGrantAccess, `{"accountId":"w","level":"user"}`),
	}, "")
	if err != nil || ans.Fresh != nil || ans.Confirm != nil || len(ans.Jobs) != 2 || ans.Jobs[0].ID == ans.Jobs[1].ID {
		t.Fatalf("RequestAll: %+v, %v", ans, err)
	}
	if n := h.jobCount(t); n != 2 {
		t.Errorf("%d jobs, want 2", n)
	}
}
