package accounts

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// TC-1036-17 (the kind's rules): a removal needs its one device and nothing
// else, answers the sentence and a token before any Job, asks again when one
// device's token comes with another's id, and never asks for a fresh
// sign-in, for one's own account or another's.
func TestRequests_RemoveMeshDevice_TC1036_17(t *testing.T) {
	h := newChangeHarness(t)
	// The workflow is package mesh's; a stand-in records the submit.
	h.runner.Register(jobs.Workflow{Kind: KindRemoveMeshDevice, Steps: []jobs.WorkflowStep{{Name: "remove",
		Do: func(*jobs.StepCtx) (json.RawMessage, error) { return json.RawMessage(`{}`), nil }}}})
	ask := func(spec, token string) (Answer, error) {
		return h.requests.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindRemoveMeshDevice, Spec: json.RawMessage(spec), StateToken: token})
	}
	count := func() int {
		h.runner.Wait()
		js, err := h.jobs.ListJobs(t.Context(), 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(js)
	}
	for _, bad := range []struct{ spec, cause string }{
		{`{"accountId":"` + target + `"}`, "spec_field"},
		{`{"accountId":"` + target + `","deviceId":""}`, "spec_target"},
		{`{"accountId":"` + target + `","deviceId":"7","extra":1}`, "spec_not_json"},
		{`{"accountId":"` + target + `","deviceId":"7","credentialId":"c"}`, "spec_field"},
	} {
		_, err := ask(bad.spec, "")
		var ir *InvalidRequest
		if !errors.As(err, &ir) || ir.Cause != bad.cause {
			t.Errorf("%s: %v, want %s", bad.spec, err, bad.cause)
		}
	}
	jobsWant := 0
	for _, sub := range []string{target, adminA} {
		spec := func(id string) string { return `{"accountId":"` + sub + `","deviceId":"` + id + `"}` }
		ans, err := ask(spec("7"), "")
		if err != nil || ans.Confirm == nil || ans.Job != nil || ans.Fresh != nil || ans.Confirm.Token == "" ||
			ans.Confirm.Sentence != "This removes the device from the private network. To use it there again, sign in on it again." {
			t.Fatalf("%s, no token: %+v, %v", sub, ans, err)
		}
		again, err := ask(spec("8"), ans.Confirm.Token)
		if err != nil || again.Confirm == nil || again.Job != nil || again.Confirm.Token == ans.Confirm.Token {
			t.Errorf("%s, device 7's token for 8: %+v, %v", sub, again, err)
		}
		if n := count(); n != jobsWant {
			t.Fatalf("%d jobs before the token, want %d", n, jobsWant)
		}
		ok, err := ask(spec("7"), ans.Confirm.Token)
		if err != nil || ok.Job == nil || ok.Fresh != nil || ok.Confirm != nil {
			t.Fatalf("%s, with the token: %+v, %v", sub, ok, err)
		}
		var got DeviceSpec
		if json.Unmarshal(ok.Job.Spec, &got) != nil || got != (DeviceSpec{AccountID: sub, DeviceID: "7"}) {
			t.Errorf("spec %s", ok.Job.Spec)
		}
		jobsWant++
	}
	if n := count(); n != jobsWant {
		t.Errorf("%d jobs, want %d", n, jobsWant)
	}
	if !Acknowledged(KindRemoveMeshDevice) || slices.Contains(FreshKinds, KindRemoveMeshDevice) {
		t.Error("the kind is not acknowledged, or it is fresh-gated")
	}
}

// recordedTokens are the tokens Acks.Confirm gave at 510a7bda, the commit
// before geekdojo/geekdojo-brain#1036, for every kind that takes one from
// the account's facts, with and without a credential id.
var recordedTokens = []struct{ kind, credentialID, token string }{
	{"accounts.revoke_access", "", "e6e531aee9df14d4a733135075d2a21efbbd6774698a93097dfc2f22a88c1acd"},
	{"accounts.revoke_access", "cred-1036", "63eb70f2ef99e42a07a766493eed79a33409320f91d8cfd9856f04f32846bb14"},
	{"accounts.disable", "", "2f39b9864e446d163e84e19fa7356948cdb2579282d57d9cd8b35d68b01684be"},
	{"accounts.disable", "cred-1036", "d1ccfc4669cae7fcf04e4b228da7d03f2a99c7b8d2e5ebe9e3ae19d9cf3a2059"},
	{"accounts.delete", "", "43485b2a53323c0a7afca5cda0020b61f1bb87eda3981861dca4e9f258ef9c8d"},
	{"accounts.delete", "cred-1036", "e4e68c446577d7b780d0735a5f3d9038fb623b6f05e17a5b1091d4ceedd144dd"},
	{"accounts.decline", "", "6242fe07ca4f613418c8ec87ac340997f126e659c1ad051cbc53d88a02ca7fa5"},
	{"accounts.decline", "cred-1036", "e7d3ab8ebefbf59423d9faac38f50dd915715eef4fd8354504747cf57949262b"},
	{"accounts.set_email", "", "acc63fd53ddb18431d8c8f0ddac16b22f30f8d928d4bfd3e605ae20d2d3d26d8"},
	{"accounts.set_email", "cred-1036", "b541c701a0f813a3285929ccf2b00f3c4fcbc4f88719b7e78ae31ae81d68a831"},
	{"accounts.remove_second_steps", "", "d8765c695ae29a9a0d8a30dae8e8e8861806193c30205aa970f25234b576c4bc"},
	{"accounts.remove_second_steps", "cred-1036", "007d4939507c347ef01cca526527b94cb1a4f92d3fbe7204bace22a43ce46f62"},
	{"accounts.reset_password", "", "d114097803a7c729c3569a95fdef8ac05a3f4e617da07e4c5418cdc265174df0"},
	{"accounts.reset_password", "cred-1036", "7ebd6a5314eb25d31d9687c20493946f59b3e54b564086e16a9bccffd683ccbb"},
	{"accounts.remove_credential", "", "a2430703b848b25b0eac11e96a0bdec6cff8e9a1cc8b876788f33fec3e312657"},
	{"accounts.remove_credential", "cred-1036", "08460080835f8239ce101fd23d921bbb1417899aa39161c20d601f6fe6b76570"},
	{"accounts.set_roles", "", "afb3d0ae27e1fcc52f005cc36e01f27ebd7ae82f79c91ac766516a6450963143"},
	{"accounts.set_roles", "cred-1036", "76cbe90cc2d52a8c3555535a31c17e5a44bb2d2cee09f733ecfb9078bc821aa0"},
	{"accounts.grant_access", "", "bda27ca4bcf2397471cd66f66d3eaa402d7e20ea4da2abb51b7dbce2ae4c6142"},
	{"accounts.grant_access", "cred-1036", "fe47ba94bcb860d0fc454966c3cf05c14c63654d6e53bdd4c4303dbcc2c18808"},
}

// TC-1036-17 (unchanged tokens): every other kind's token is the recorded
// one, and a stray deviceId in its spec does not change it.
func TestAcks_TokensUnchanged_TC1036_17(t *testing.T) {
	const sub = "sub-tok-1036"
	a := newAcksFor(t, &mapFacts{m: map[string]authz.AccountFacts{sub: {Sub: sub, Username: "tok-name", Enabled: true,
		Roles: []string{"viewer", "admin"}, AppRole: "admin"}}}, NoAppSignIns{})
	seen := map[string]bool{}
	for _, tc := range recordedTokens {
		seen[tc.kind] = true
		for _, device := range []string{"", "7"} {
			spec := map[string]any{"accountId": sub, "roles": []string{"viewer"}, "level": "user"}
			if tc.credentialID != "" {
				spec["credentialId"] = tc.credentialID
			}
			if device != "" {
				spec["deviceId"] = device
			}
			raw, err := json.Marshal(spec)
			if err != nil {
				t.Fatal(err)
			}
			c, err := a.Confirm(t.Context(), tc.kind, raw, "")
			if err != nil || c == nil || c.Token != tc.token {
				t.Errorf("%s, credential %q, device %q: %+v, %v, want %s", tc.kind, tc.credentialID, device, c, err, tc.token)
			}
		}
	}
	// Every fact-token kind is recorded: the rest of the acknowledged kinds
	// take a group's token.
	for _, k := range slices.Concat(acknowledgedKinds, loweringKinds) {
		if !seen[k] && k != KindRemoveMeshDevice && k != KindDeleteGroup && k != KindSetGroupApps {
			t.Errorf("%s has no recorded token", k)
		}
	}
}

// TC-1036-12 (the accounts half): a devices step that is pending is an
// outcome, so the whole revoke-access and delete Jobs run on: the app and
// network steps and the designation's withdrawal.
func TestRevoke_DevicesPending_TC1036_12(t *testing.T) {
	for _, kind := range []string{KindRevokeAccess, KindDelete} {
		t.Run(kind, func(t *testing.T) {
			h := newChangeHarness(t)
			h.hooks[StepDevices].out = Outcome{Outcome: "pending", Targets: []TargetResult{{Target: "7", Result: Unreachable}, {Target: "8", Result: Delivered}}}
			r := h.run(t, adminSubmitter, kind, map[string]string{"accountId": target}, false, "")
			if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepDevices) != "pending" {
				t.Errorf("job %s %q, devices %q", r.job.Status, r.job.Error, r.outcome(t, StepDevices))
			}
			for _, step := range []string{StepApps, StepNetwork, StepWithdraw} {
				if s := r.step(step); s == nil || s.Status != jobs.StepSucceeded {
					t.Errorf("%s did not run after a pending devices step: %+v", step, s)
				}
			}
		})
	}
}

// TC-1036-15 (the accounts half): a devices hook that errors fails its step
// with the step's sentence.
func TestRevoke_DevicesError_TC1036_15(t *testing.T) {
	h := newChangeHarness(t)
	h.hooks[StepDevices].err = errors.New("mesh: record an owed expiry: read-only")
	r := h.run(t, adminSubmitter, KindDisable, map[string]string{"accountId": target}, false, "")
	if s := r.step(StepDevices); r.job.Status != jobs.StatusFailed || s == nil || s.Status != jobs.StepFailed || s.Error != hookSentence[StepDevices] {
		t.Errorf("job %s, step %+v", r.job.Status, s)
	}
}
