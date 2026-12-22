package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1044-19: clear_network_password for another person asks for a fresh
// sign-in and submits nothing, and for one's own account is the kind
// table's own_account; revoke_device_certificate asks for a fresh sign-in
// for another person's device and submits at once for one's own; a revoke
// with no deviceId, or an empty one, is refused before anything runs.
func TestRequests_NetworkCredentials_TC1044_19(t *testing.T) {
	h := newChangeHarness(t)
	// The workflows are package radius's; a stand-in records the submit.
	for _, k := range []string{KindClearNetworkPassword, KindRevokeDeviceCertificate} {
		h.runner.Register(jobs.Workflow{Kind: k, Steps: []jobs.WorkflowStep{{Name: "apply",
			Do: func(*jobs.StepCtx) (json.RawMessage, error) { return json.RawMessage(`{}`), nil }}}})
	}
	in := func(kind, spec string) RequestInput { return RequestInput{Kind: kind, Spec: json.RawMessage(spec)} }
	other := `{"accountId":"` + target + `"}`
	device := `{"accountId":"` + target + `","deviceId":"0123456789abcdef"}`
	ownDevice := `{"accountId":"` + adminA + `","deviceId":"0123456789abcdef"}`

	for _, tc := range []struct{ name, kind, spec string }{
		{"clear another's", KindClearNetworkPassword, other},
		{"revoke another's", KindRevokeDeviceCertificate, device},
	} {
		ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(tc.kind, tc.spec))
		if err != nil || ans.Fresh == nil || ans.Job != nil || ans.Fresh.Key() != tc.kind {
			t.Errorf("%s: %+v, %v, want Fresh", tc.name, ans, err)
		}
	}
	_, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(KindClearNetworkPassword, `{"accountId":"`+adminA+`"}`))
	var kr *authz.KindRefusal
	if !errors.As(err, &kr) || kr.Code != authz.CodeOwnAccount {
		t.Errorf("clear own: %v, want own_account", err)
	}
	h.runner.Wait()
	if js, _ := h.jobs.ListJobs(t.Context(), 100); len(js) != 0 {
		t.Fatalf("%d jobs before the own revoke", len(js))
	}
	ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(KindRevokeDeviceCertificate, ownDevice))
	if err != nil || ans.Job == nil || ans.Fresh != nil {
		t.Fatalf("revoke own: %+v, %v, want a job", ans, err)
	}
	var spec DeviceSpec
	if json.Unmarshal(ans.Job.Spec, &spec) != nil || spec != (DeviceSpec{AccountID: adminA, DeviceID: "0123456789abcdef"}) {
		t.Errorf("spec %s", ans.Job.Spec)
	}
	for _, bad := range []struct{ spec, cause string }{
		{other, "spec_field"},
		{`{"accountId":"` + target + `","deviceId":""}`, "spec_target"},
	} {
		_, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(KindRevokeDeviceCertificate, bad.spec))
		var ir *InvalidRequest
		if !errors.As(err, &ir) || ir.Cause != bad.cause {
			t.Errorf("%s: %v, want %s", bad.spec, err, bad.cause)
		}
	}
	h.runner.Wait()
	if js, _ := h.jobs.ListJobs(t.Context(), 100); len(js) != 1 {
		t.Errorf("%d jobs, want the own revoke alone", len(js))
	}
	if !slices.Contains(FreshKinds, KindClearNetworkPassword) || !slices.Contains(FreshKinds, KindRevokeDeviceCertificate) {
		t.Error("the fresh-gated network kinds are not in FreshKinds")
	}
}

// stateAdmin is an identity service holding one account: a PUT replaces it,
// unless keep is false, and a GET reads it.
type stateAdmin struct {
	rep  map[string]any
	keep bool
	puts int
}

func (a *stateAdmin) Admin(_ context.Context, method, _ string, in, out any) (idclient.Response, error) {
	if method == http.MethodPut {
		a.puts++
		if a.keep {
			b, _ := json.Marshal(in)
			a.rep = nil
			_ = json.Unmarshal(b, &a.rep)
			a.rep["id"] = "u1"
		}
		return idclient.Response{Status: http.StatusNoContent}, nil
	}
	b, _ := json.Marshal(a.rep)
	return idclient.Response{Status: http.StatusOK}, json.Unmarshal(b, out)
}

func newStateAdmin(t *testing.T, keep bool) *stateAdmin {
	t.Helper()
	var rep map[string]any
	if err := json.Unmarshal([]byte(`{"id":"u1","username":"alice","enabled":true,"attributes":{
		"rasputin_network":["join"],"rasputin_network_devices":["aaaaaaaaaaaaaaaa:01:linux:1:one"],"pet":["cat"]}}`), &rep); err != nil {
		t.Fatal(err)
	}
	return &stateAdmin{rep: rep, keep: keep}
}

func attrs(a *stateAdmin) map[string]any { return a.rep["attributes"].(map[string]any) }

// The writers TC-1044-10, -11, -16 and -18 rely on: SetNetworkVerifier and
// EditNetworkDevices write only their attribute, read it back, and are
// ErrNotKept when the identity service did not keep it; an empty edit
// removes the attribute.
func TestUsers_NetworkWriters_TC1044_16(t *testing.T) {
	adm := newStateAdmin(t, true)
	u, err := NewUsers(UsersDeps{Admin: adm, Realm: realm, ConsoleClient: consoleClient})
	if err != nil {
		t.Fatal(err)
	}
	const phc = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA"
	if err := u.SetNetworkVerifier(t.Context(), "u1", secret.New([]byte(phc))); err != nil {
		t.Fatal(err)
	}
	if got := attrs(adm)[flows.AttrNetworkVerifier]; !flows.SameJSON(got, []any{phc}) ||
		!flows.SameJSON(attrs(adm)["pet"], []any{"cat"}) || !flows.SameJSON(attrs(adm)["rasputin_network"], []any{"join"}) {
		t.Errorf("attributes %v", attrs(adm))
	}
	add := func(have []string) []string { return append(have, "bbbbbbbbbbbbbbbb:02:apple:2:two") }
	if err := u.EditNetworkDevices(t.Context(), "u1", add); err != nil {
		t.Fatal(err)
	}
	if got := attrs(adm)[flows.AttrNetworkDevices]; !flows.SameJSON(got, []any{"aaaaaaaaaaaaaaaa:01:linux:1:one", "bbbbbbbbbbbbbbbb:02:apple:2:two"}) {
		t.Errorf("devices %v", got)
	}
	if err := u.EditNetworkDevices(t.Context(), "u1", func([]string) []string { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, has := attrs(adm)[flows.AttrNetworkDevices]; has || !flows.SameJSON(attrs(adm)["pet"], []any{"cat"}) {
		t.Errorf("after an empty edit %v", attrs(adm))
	}

	lost := newStateAdmin(t, false)
	u, _ = NewUsers(UsersDeps{Admin: lost, Realm: realm, ConsoleClient: consoleClient})
	if err := u.SetNetworkVerifier(t.Context(), "u1", secret.New([]byte(phc))); !errors.Is(err, ErrNotKept) {
		t.Errorf("verifier not kept: %v", err)
	}
	if err := u.EditNetworkDevices(t.Context(), "u1", add); !errors.Is(err, ErrNotKept) {
		t.Errorf("devices not kept: %v", err)
	}
	if lost.puts != 2 {
		t.Errorf("%d PUTs", lost.puts)
	}
}
