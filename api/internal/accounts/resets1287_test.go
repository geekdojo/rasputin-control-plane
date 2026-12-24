package accounts

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// geekdojo/geekdojo-brain#1287: a password reset and a break-glass repair
// reset change credentials only.

// TC-1287-01: the reset's steps are set_temporary and the revoker's sign_out
// steps, and ResetDeps has no re-designation collaborator.
func TestResetPassword_TC1287_01_Steps(t *testing.T) {
	h := newResetHarness(t)
	want := []string{StepSetTemporary}
	for _, s := range h.rev.Steps(SignOut) {
		want = append(want, s.Name)
	}
	var got []string
	for _, s := range h.wf.Steps {
		got = append(got, s.Name)
	}
	if !slices.Equal(got, want) || slices.Contains(got, "redesignate") {
		t.Errorf("steps %v, want %v", got, want)
	}
	deps := reflect.TypeFor[ResetDeps]()
	for i := range deps.NumField() {
		if f := deps.Field(i); strings.Contains(strings.ToLower(f.Name), "designat") {
			t.Errorf("ResetDeps has %s", f.Name)
		}
	}
}

// TC-1287-02: resetting the only enabled administrator, who also holds app
// admin and gear-admin, writes the temporary password and nothing else: no
// console role, app level or network write, and no designation. The role
// guard can't be consulted: the workflow is built with none (TC-1287-01).
func TestResetPassword_TC1287_02_CredentialsOnly(t *testing.T) {
	h := newResetHarness(t)
	h.kc.mu.Lock()
	delete(h.kc.users, resetAdmin)
	h.kc.mu.Unlock()
	h.kc.add(person{sub: resetTarget + "-admin", name: "solo", email: "solo@example.org", enabled: true, console: []string{"admin"},
		directAdmin: true, appRole: "admin", network: []string{"join", "gear-admin"}})
	r := h.runResetOf(t, resetTarget+"-admin", goodPw)
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("job %s %q", r.job.Status, r.job.Error)
	}
	if got := h.writes(); len(got) != 0 {
		t.Errorf("identity writes %v, want none", got)
	}
	if h.resets() != 1 {
		t.Errorf("%d temporary passwords set", h.resets())
	}
	sub := resetTarget + "-admin"
	if !slices.Equal(h.consoleOf(sub), []string{"admin"}) || h.attr(sub, AttrAppRole) != "admin" || h.attr(sub, AttrNetwork) != "join,gear-admin" {
		t.Errorf("levels: console %v, app %q, network %q", h.consoleOf(sub), h.attr(sub, AttrAppRole), h.attr(sub, AttrNetwork))
	}
	if x, ok := h.designation(t, sub); ok {
		t.Errorf("a designation was written: %+v", x)
	}
}

// TC-1287-04: every clear_second_steps part maps to its sentence (spec to
// nothing removed, the rest to part way), and no repair or reset sentence
// mentions a role.
func TestRepairReset_TC1287_04_Sentences(t *testing.T) {
	h := newChangeHarness(t)
	for part, want := range map[string]string{
		clearSpec:           sentenceRepairNotStarted,
		clearCredentials:    sentenceRepairStopped,
		clearMarkers:        sentenceRepairStopped,
		clearRequiredAction: sentenceRepairStopped,
		clearRequireMFA:     sentenceRepairStopped,
	} {
		err := h.changes.clearFailed(&jobs.StepCtx{Ctx: t.Context(), JobID: "j"}, part, errors.New("x"))
		var se *StepError
		if !errors.As(err, &se) || se.Sentence != want || se.Step != StepClearSecondSteps {
			t.Errorf("%s: %+v, want %q", part, err, want)
		}
	}
	for _, s := range []string{sentenceRepairNotStarted, sentenceRepairStopped, sentenceRepairNotSet, sentenceRepairRefusedHead,
		sentenceRepairRefusedTail, sentenceRepairSessions, sentenceSetFailed, sentenceNotHeld} {
		if strings.Contains(s, "role") {
			t.Errorf("a sentence mentions a role: %q", s)
		}
	}
}

// TC-1287-44 (the accounts part): with the start sweep failed, a password
// reset and a break-glass repair reset run to success, and the sweep is
// still failed: neither passes through the gate. A reset's set_temporary
// waits while a sweep pass holds the accounts lock and completes once it is
// released.
func TestResets_TC1287_44_WhateverTheSweep(t *testing.T) {
	sw := newSweepRig(t)
	sw.console.ok = false
	sw.sweep.PassEnded(t.Context(), 1)
	if _, failed, _ := sw.sweep.state(); failed == "" {
		t.Fatal("the sweep did not fail")
	}

	h := newResetHarness(t)
	h.lock.Lock() // a sweep pass holds the accounts lock
	done := make(chan result, 1)
	go func() { done <- h.runResetOf(t, resetTarget, goodPw) }()
	waitFor(t, "set_temporary waiting on the lock", func() bool { return h.lock.waiting.Load() > 0 })
	if h.resets() != 0 {
		t.Error("the password was set while the lock was held")
	}
	h.lock.Unlock()
	if r := <-done; r.job.Status != jobs.StatusSucceeded || h.resets() != 1 {
		t.Errorf("reset: job %s %q, %d set", r.job.Status, r.job.Error, h.resets())
	}

	rh := newRepairHarness(t)
	if r := rh.reset(t, repairSub, repairPw); r.job.Status != jobs.StatusSucceeded ||
		!slices.Equal(r.names()[:2], []string{StepClearSecondSteps, StepSetTemporary}) {
		t.Errorf("repair: job %s %q, steps %v", r.job.Status, r.job.Error, r.names())
	}
	if done, failed, _ := sw.sweep.state(); done || failed == "" {
		t.Errorf("the sweep changed: done %v failed %q", done, failed)
	}
	if err := sw.sweep.Gate(t.Context()); !errors.Is(err, ErrAccountsUpdateFailed) {
		t.Errorf("the gate: %v", err)
	}
}

// runResetOf is runReset for sub.
func (h *resetHarness) runResetOf(t *testing.T, sub, pw string) result {
	t.Helper()
	pl := &ResetPayload{Target: sub, Password: secret.New([]byte(pw))}
	next, err := h.action.Run(t.Context(), admin(), pl)
	pl.Destroy()
	if err != nil || !strings.HasPrefix(next, "/tasks?id=") {
		t.Errorf("Run = %q, %v", next, err)
		return result{job: &jobs.Job{}}
	}
	h.runner.Wait()
	return h.result(t, strings.TrimPrefix(next, "/tasks?id="))
}
