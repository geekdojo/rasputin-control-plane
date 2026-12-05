package accounts

import (
	"errors"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// No role waits for a second step, and no grant ends a session
// (geekdojo/geekdojo-brain#1167): the cases the record names beside the
// revised ones.

// doneWithoutSecondStep sets sub's setup complete with a password and
// recovery codes only: no passkey, security key or authenticator app.
func (h *harness) doneWithoutSecondStep(sub string) {
	h.kc.mu.Lock()
	defer h.kc.mu.Unlock()
	u := h.kc.users[sub]
	u.creds, u.credIDs = []string{"password", "recovery-authn-codes"}, []string{"id-password", "id-codes"}
	u.rep["requiredActions"] = []any{}
}

// TC-1167-32 (grant_waiting): granting a complete waiting entry of a
// password-only account applies with no marker call and no session ended.
func TestGrantWaiting_TC1167_32_NoMarkerNoSessionEnd(t *testing.T) {
	c := newChangeHarness(t)
	c.addWaiting(t, "w1")
	c.doneWithoutSecondStep("w1")
	r := c.grantWaiting(t, "w1", true)
	if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeApplied {
		t.Fatalf("job %s %q", r.job.Status, r.job.Error)
	}
	change := c.log.all()[:index(c.log.all(), "console-refresh")]
	if index(change, "before-require") >= 0 || index(change, "logout") >= 0 || index(change, "offline-delete") >= 0 {
		t.Errorf("the change wrote markers or ended sessions: %v", change)
	}
	if !slices.Contains(c.consoleOf("w1"), "admin") || c.attr("w1", AttrAppRole) != "admin" {
		t.Errorf("console %v, app %q", c.consoleOf("w1"), c.attr("w1", AttrAppRole))
	}
}

// TC-1167-41: another administrator's remove_second_steps on an
// administrator that requires a second step, failing before its last write,
// leaves the setting on, and a re-run completes; on one's own account it is
// refused.
func TestRemoveSecondSteps_TC1167_41(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.add(person{sub: "adm", name: "adm", email: "adm@example.invalid", enabled: true, console: []string{"admin"}, directAdmin: true,
		actions: []any{}, requireMFA: true, creds: []string{"password", "otp", "webauthn", "recovery-authn-codes"}})
	h.kc.fail = failOn("PUT", "/users/adm", errDown)
	r := h.run(t, adminSubmitter, KindRemoveSecondSteps, AccountSpec{AccountID: "adm"}, true, "")
	if r.job.Status != jobs.StatusFailed || h.attr("adm", flows.AttrRequireMFA) != "true" {
		t.Errorf("a failure: job %s, setting %q", r.job.Status, h.attr("adm", flows.AttrRequireMFA))
	}
	h.kc.fail = nil
	r = h.run(t, adminSubmitter, KindRemoveSecondSteps, AccountSpec{AccountID: "adm"}, true, "")
	if r.job.Status != jobs.StatusSucceeded || h.attr("adm", flows.AttrRequireMFA) != "" || !slices.Contains(h.consoleOf("adm"), "admin") {
		t.Errorf("the re-run: job %s %q, setting %q, console %v", r.job.Status, r.job.Error, h.attr("adm", flows.AttrRequireMFA), h.consoleOf("adm"))
	}
	if _, found := h.designation(t, "adm"); found {
		t.Error("a designation was written")
	}
	// One's own account: the kind table refuses it before any job runs
	// (and the guard's own_second_steps refusal, roleguard.go, stands
	// behind it; authz's TC-994-07 covers it).
	if _, err := h.runner.SubmitFor(t.Context(), who(adminA, "admin"), KindRemoveSecondSteps, AccountSpec{AccountID: adminA}, nil); err == nil {
		t.Error("one's own second steps: submitted")
	}
}

// TC-1167-42: an administrator whose password another reset (reason reset,
// console admin set aside, UPDATE_PASSWORD pending, no second step): the
// Granter ends waiting while the action is pending, and gives admin back and
// clears the designation once the password is replaced.
func TestResetSetAside_TC1167_42(t *testing.T) {
	c := newChangeHarness(t)
	c.kc.add(person{sub: "r", name: "r", email: "r@example.invalid", enabled: true, creds: []string{"password", "recovery-authn-codes"},
		actions: []any{"UPDATE_PASSWORD"}})
	if err := c.designations.Designate(t.Context(), Designation{Sub: "r", ConsoleRole: "admin", Reason: ReasonReset}); err != nil {
		t.Fatal(err)
	}
	if g := c.grant(t, "r"); g.job.Status != jobs.StatusSucceeded || g.outcome(t, StepCheck) != outcomeWaiting || len(c.consoleOf("r")) != 0 {
		t.Errorf("pending: %s %q, console %v", g.job.Status, g.outcome(t, StepCheck), c.consoleOf("r"))
	}
	c.doneWithoutSecondStep("r")
	if g := c.grant(t, "r"); g.job.Status != jobs.StatusSucceeded || g.outcome(t, StepGrantRole) != outcomeGranted || !slices.Contains(c.consoleOf("r"), "admin") {
		t.Errorf("done: %s %q, console %v", g.job.Status, g.outcome(t, StepGrantRole), c.consoleOf("r"))
	}
	if _, found := c.designation(t, "r"); found {
		t.Error("the designation outlived the grant")
	}
}

// TC-1167-43: the repair reset of an administrator that requires a second
// step deletes its second steps and codes, adds the codes action, and turns
// the setting off as clear_second_steps' last write; the Granter waits while
// either action is pending, and once both are done with codes and no second
// step, the levels come back and the designation clears.
func TestRepairReset_TC1167_43(t *testing.T) {
	h := newRepairHarness(t)
	h.kc.mu.Lock()
	h.kc.users[repairSub].rep["attributes"].(map[string]any)[flows.AttrRequireMFA] = []any{"true"}
	h.kc.mu.Unlock()
	r := h.reset(t, repairSub, repairPw)
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("job %s %q", r.job.Status, r.job.Error)
	}
	calls := h.log.all()
	set := index(calls, "set-rasputin_require_mfa:")
	clearEnd := index(calls, "reset-password")
	if set < 0 || set > clearEnd || index(calls[set+1:clearEnd], "set-") >= 0 || index(calls[set+1:clearEnd], "remove-") >= 0 {
		t.Errorf("the setting's removal is not clear_second_steps' last write: %v", calls)
	}
	if h.attr(repairSub, flows.AttrRequireMFA) != "" {
		t.Error("the setting is still on")
	}
	if g := h.grant(t, repairSub); g.outcome(t, StepCheck) != outcomeWaiting {
		t.Errorf("actions pending: check %q", g.outcome(t, StepCheck))
	}
	h.doneWithoutSecondStep(repairSub)
	if g := h.grant(t, repairSub); g.outcome(t, StepGrantRole) != outcomeGranted || !slices.Contains(h.consoleOf(repairSub), "admin") ||
		h.attr(repairSub, AttrAppRole) != "admin" {
		t.Errorf("done: grant %q, console %v, app %q", g.outcome(t, StepGrantRole), h.consoleOf(repairSub), h.attr(repairSub, AttrAppRole))
	}
	if _, found := h.designation(t, repairSub); found {
		t.Error("the designation outlived the grant")
	}
}

var errDown = errors.New("down")
