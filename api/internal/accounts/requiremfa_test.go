package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// The "require a second step" setting (geekdojo/geekdojo-brain#1167).

// TC-1167-47: what turning the setting on still needs, for each credential
// set, with the clock fact true and false. Recovery codes never count as a
// second step, and an authenticator app is offered only while the clock is
// set.
func TestSetupNeeded_TC1167_47(t *testing.T) {
	steps := func(clock bool) []string {
		if clock {
			return []string{"passkey", "security_key", "authenticator_app"}
		}
		return []string{"passkey", "security_key"}
	}
	for _, clock := range []bool{true, false} {
		for _, c := range []struct {
			name    string
			types   []string
			needs   string
			methods []string
		}{
			{"none", []string{"password"}, auth.NeedsSecondStep, steps(clock)},
			{"codes only", []string{"password", "recovery-authn-codes"}, auth.NeedsSecondStep, steps(clock)},
			{"a second step only", []string{"password", "webauthn-passwordless"}, auth.NeedsRecoveryCodes, []string{"recovery_codes"}},
			{"both", []string{"password", "webauthn", "recovery-authn-codes"}, "", nil},
			{"an authenticator app and codes", []string{"otp", "recovery-authn-codes"}, "", nil},
		} {
			got := SetupNeeded(c.types, clock)
			if got.Needs != c.needs || !slices.Equal(got.Methods, c.methods) || got.Met() != (c.needs == "") {
				t.Errorf("clock %v, %s: %+v, want %s %v", clock, c.name, got, c.needs, c.methods)
			}
		}
	}
	if (auth.Setup{Needs: auth.NeedsSecondStep}).Sentence() != "Add a passkey, security key or authenticator app to turn this on." ||
		(auth.Setup{Needs: auth.NeedsRecoveryCodes}).Sentence() != "Save your recovery codes to turn this on." {
		t.Error("a setup sentence differs from the record's")
	}
}

// fakeCreds answers credential types, or err, counting its reads.
type fakeCreds struct {
	types []string
	err   error
	reads int
}

func (f *fakeCreds) Credentials(context.Context, string) ([]string, error) {
	f.reads++
	return f.types, f.err
}

// fixedClock is the clock-sync fact.
type fixedClock bool

func (c fixedClock) Synced(context.Context) bool { return bool(c) }

// TC-1167-48: Requests for set_require_mfa over a fake Credentials and an
// injected clock fact. A missing second step answers Setup (no
// authenticator app while the clock is unset); missing codes answer
// recovery_codes; both met answers Fresh; on:false answers Fresh; a read
// error is an error and neither. Nothing is ever submitted or held; the
// kind is in FreshKinds; both collaborators are required.
func TestRequests_TC1167_48(t *testing.T) {
	kp, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	me := who("self")
	request := func(creds *fakeCreds, clock bool, on bool) (Answer, int, error) {
		runner := &countingSubmit{}
		rq, err := NewRequests(RequestsDeps{Authorizer: kp, Runner: runner, Held: NewHeld(), Facts: gFacts{&grantRig{}},
			Credentials: creds, Clock: fixedClock(clock), Acks: acksOver(t, gFacts{&grantRig{}}), Log: discard()})
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := json.Marshal(map[string]any{"accountId": "self", "on": on})
		ans, err := rq.Request(t.Context(), me, "sid", RequestInput{Kind: KindSetRequireMFA, Spec: spec})
		return ans, runner.n, err
	}
	for _, clock := range []bool{true, false} {
		ans, n, err := request(&fakeCreds{types: []string{"password"}}, clock, true)
		if err != nil || ans.Setup == nil || ans.Setup.Needs != auth.NeedsSecondStep || ans.Fresh != nil || ans.Job != nil || n != 0 ||
			slices.Contains(ans.Setup.Methods, "authenticator_app") == !clock {
			t.Errorf("clock %v, no second step: %+v %v %d", clock, ans, err, n)
		}
	}
	if ans, _, err := request(&fakeCreds{types: []string{"password", "otp"}}, true, true); err != nil || ans.Setup == nil ||
		ans.Setup.Needs != auth.NeedsRecoveryCodes {
		t.Errorf("no codes: %+v %v", ans, err)
	}
	ans, n, err := request(&fakeCreds{types: []string{"otp", "recovery-authn-codes"}}, true, true)
	if err != nil || ans.Fresh == nil || ans.Fresh.Key() != KindSetRequireMFA || len(ans.Fresh.Changes) != 1 || ans.Setup != nil || n != 0 {
		t.Errorf("both met: %+v %v %d", ans, err, n)
	} else if s, ok := ans.Fresh.Changes[0].Spec.(RequireMFASpec); !ok || s != (RequireMFASpec{AccountID: "self", On: true}) {
		t.Errorf("the fresh spec %+v", ans.Fresh.Changes[0].Spec)
	}
	off := &fakeCreds{}
	if ans, n, err := request(off, true, false); err != nil || ans.Fresh == nil || ans.Setup != nil || n != 0 || off.reads != 0 {
		t.Errorf("off: %+v %v %d reads %d", ans, err, n, off.reads)
	}
	if ans, n, err := request(&fakeCreds{err: errors.New("down")}, true, true); err == nil || ans.Setup != nil || ans.Fresh != nil || n != 0 {
		t.Errorf("a read error: %+v %v", ans, err)
	}
	if !slices.Contains(FreshKinds, KindSetRequireMFA) {
		t.Error("the kind is not fresh-gated")
	}
	for _, d := range []RequestsDeps{
		{Authorizer: kp, Runner: &countingSubmit{}, Held: NewHeld(), Facts: gFacts{&grantRig{}}, Clock: fixedClock(true), Acks: acksOver(t, gFacts{&grantRig{}}), Log: discard()},
		{Authorizer: kp, Runner: &countingSubmit{}, Held: NewHeld(), Facts: gFacts{&grantRig{}}, Credentials: &fakeCreds{}, Acks: acksOver(t, gFacts{&grantRig{}}), Log: discard()},
	} {
		if _, err := NewRequests(d); err == nil {
			t.Error("NewRequests accepted a missing Credentials or Clock")
		}
	}
	// Another person's account is refused by the kind table first.
	runner := &countingSubmit{}
	rq, _ := NewRequests(RequestsDeps{Authorizer: kp, Runner: runner, Held: NewHeld(), Facts: gFacts{&grantRig{}},
		Credentials: &fakeCreds{}, Clock: fixedClock(true), Acks: acksOver(t, gFacts{&grantRig{}}), Log: discard()})
	if _, err := rq.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindSetRequireMFA,
		Spec: json.RawMessage(`{"accountId":"self","on":true}`)}); err == nil {
		t.Error("an administrator turned it on for another account")
	}
	for _, bad := range []string{`{"accountId":"self"}`, `{"accountId":"self","on":"yes"}`, `{"accountId":"self","on":true,"role":"x"}`} {
		if _, err := rq.Request(t.Context(), me, "sid", RequestInput{Kind: KindSetRequireMFA, Spec: json.RawMessage(bad)}); err == nil {
			t.Errorf("spec %s accepted", bad)
		}
	}
}

// countingSubmit counts submissions.
type countingSubmit struct{ n int }

func (c *countingSubmit) SubmitFor(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
	c.n++
	return &jobs.Job{ID: "j"}, nil
}

// requireMFA runs set_require_mfa for "self" as itself.
func (c *changeHarness) requireMFA(t *testing.T, on, fresh bool) result {
	t.Helper()
	return c.run(t, who("self"), KindSetRequireMFA, RequireMFASpec{AccountID: "self", On: on}, fresh, "")
}

// TC-1167-49 and -50 (the job): no fresh mark is refused; a requirement
// missing ends setup_incomplete with nothing written and a sentence naming
// it; both held write the setting and then the markers and log INFO
// accounts.require_mfa.set on=true; already on changes nothing; a
// BeforeRequire failure fails the job and a re-run completes; on:false
// removes it and recomputes the markers; a removal queued behind a turn-on
// is refused, and one ahead of it ends the turn-on setup_incomplete.
func TestRequireMFAJob_TC1167_49(t *testing.T) {
	add := func(h *changeHarness, creds []string, on bool) {
		h.kc.add(person{sub: "self", name: "self", email: "s@example.invalid", enabled: true, actions: []any{}, creds: creds, requireMFA: on})
	}
	t.Run("no fresh mark", func(t *testing.T) {
		h := newChangeHarness(t)
		add(h, []string{"password", "otp", "recovery-authn-codes"}, false)
		r := h.requireMFA(t, true, false)
		if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceFresh || len(h.writes()) != 0 {
			t.Errorf("job %s %q, writes %v", r.job.Status, r.job.Error, h.writes())
		}
	})
	for _, c := range []struct {
		name     string
		creds    []string
		sentence string
	}{
		{"no second step", []string{"password", "recovery-authn-codes"}, sentenceSetupNoSecondStep},
		{"no codes", []string{"password", "webauthn"}, sentenceSetupNoCodes},
	} {
		t.Run("setup incomplete: "+c.name, func(t *testing.T) {
			h := newChangeHarness(t)
			add(h, c.creds, false)
			r := h.requireMFA(t, true, true)
			if r.job.Status != jobs.StatusFailed || r.job.Error != c.sentence || len(h.writes()) != 0 || h.attr("self", flows.AttrRequireMFA) != "" {
				t.Errorf("job %s %q, writes %v", r.job.Status, r.job.Error, h.writes())
			}
		})
	}
	t.Run("both held", func(t *testing.T) {
		h := newChangeHarness(t)
		add(h, []string{"password", "otp", "recovery-authn-codes"}, false)
		r := h.requireMFA(t, true, true)
		calls := h.log.all()
		set, markers := index(calls, "set-rasputin_require_mfa:true"), index(calls, "before-require")
		if r.job.Status != jobs.StatusSucceeded || h.attr("self", flows.AttrRequireMFA) != "true" || set < 0 || markers < set {
			t.Errorf("job %s %q, calls %v", r.job.Status, r.job.Error, calls)
		}
		if recs := h.clog.Matching(0, "require a second step: changed"); len(recs) != 1 {
			t.Errorf("log %s", h.clog.Text())
		}
		// Already on: nothing written.
		before := len(h.writes())
		if r := h.requireMFA(t, true, true); r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeUnchanged || len(h.writes()) != before {
			t.Errorf("already on: job %s %q, writes %v", r.job.Status, r.job.Error, h.writes())
		}
		// Off: removed, then the markers recomputed.
		r = h.requireMFA(t, false, true)
		calls = h.log.all()
		if r.job.Status != jobs.StatusSucceeded || h.attr("self", flows.AttrRequireMFA) != "" ||
			index(calls[set+1:], "set-rasputin_require_mfa:") < 0 || slices.Index(calls, "after-removal") < 0 {
			t.Errorf("off: job %s %q, calls %v", r.job.Status, r.job.Error, calls)
		}
	})
	t.Run("a marker failure, then a re-run", func(t *testing.T) {
		h := newChangeHarness(t)
		add(h, []string{"password", "otp", "recovery-authn-codes"}, false)
		puts := 0
		h.kc.fail = func(method, path string) error {
			if method == "PUT" && path == "/users/self" {
				puts++
				if puts == 2 { // the setting's write passes; the markers' fails
					return errors.New("down")
				}
			}
			return nil
		}
		if r := h.requireMFA(t, true, true); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceMarkers {
			t.Fatalf("job %s %q", r.job.Status, r.job.Error)
		}
		h.kc.fail = nil
		if r := h.requireMFA(t, true, true); r.job.Status != jobs.StatusSucceeded || h.attr("self", flows.MarkerSecondStepAny) != "true" {
			t.Errorf("re-run: job %s %q", r.job.Status, r.job.Error)
		}
	})
	t.Run("a removal behind a turn-on is refused; ahead of it, the turn-on ends incomplete", func(t *testing.T) {
		h := newChangeHarness(t)
		add(h, []string{"password", "otp", "recovery-authn-codes"}, false)
		h.requireMFA(t, true, true)
		r := h.run(t, who("self"), KindRemoveCredential, CredentialSpec{AccountID: "self", CredentialID: "id-otp-1"}, true, "")
		if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceKeepLast {
			t.Errorf("behind: job %s %q", r.job.Status, r.job.Error)
		}
		h = newChangeHarness(t)
		add(h, []string{"password", "otp", "recovery-authn-codes"}, false)
		h.run(t, who("self"), KindRemoveCredential, CredentialSpec{AccountID: "self", CredentialID: "id-otp-1"}, true, "")
		if r := h.requireMFA(t, true, true); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceSetupNoSecondStep {
			t.Errorf("ahead: job %s %q", r.job.Status, r.job.Error)
		}
	})
}

// fakeCodesUsers is CodesSetup's account calls, with the lock checked.
type fakeCodesUsers struct {
	lock    *lockCount
	types   []string
	pending []string
	err     error
	added   []string
	removed []string
}

func (f *fakeCodesUsers) Read(context.Context, string) (Person, error) {
	return Person{RequiredActions: f.pending}, nil
}
func (f *fakeCodesUsers) Credentials(context.Context, string) ([]string, error) { return f.types, nil }
func (f *fakeCodesUsers) AddRequiredAction(_ context.Context, _, a string) error {
	if f.lock.mu.TryLock() {
		f.lock.mu.Unlock()
		return errors.New("written without the lock")
	}
	f.added = append(f.added, a)
	return f.err
}
func (f *fakeCodesUsers) RemoveRequiredAction(_ context.Context, _, a string) error {
	if f.lock.mu.TryLock() {
		f.lock.mu.Unlock()
		return errors.New("written without the lock")
	}
	f.removed = append(f.removed, a)
	return f.err
}

// TC-1167-53 (CodesSetup): Ensure takes the accounts lock and adds the
// recovery-codes action, reporting added; already pending, or codes held,
// adds nothing and reports false; an add error is returned. Remove takes
// the lock and removes it.
func TestCodesSetup_TC1167_53(t *testing.T) {
	mk := func(types, pending []string) (*CodesSetup, *fakeCodesUsers, *lockCount) {
		l := &lockCount{}
		u := &fakeCodesUsers{lock: l, types: types, pending: pending}
		c, err := NewCodesSetup(u, l)
		if err != nil {
			t.Fatal(err)
		}
		return c, u, l
	}
	c, u, l := mk([]string{"password"}, nil)
	if added, err := c.Ensure(t.Context(), "s"); !added || err != nil || !slices.Equal(u.added, []string{flows.ActionRecoveryCodes}) || l.n.Load() != 1 {
		t.Errorf("none held: %v %v, added %v, locks %d", added, err, u.added, l.n.Load())
	}
	c, u, _ = mk([]string{"password"}, []string{flows.ActionRecoveryCodes})
	if added, err := c.Ensure(t.Context(), "s"); added || err != nil || len(u.added) != 0 {
		t.Errorf("already pending: %v %v %v", added, err, u.added)
	}
	c, u, _ = mk([]string{"password", "recovery-authn-codes"}, nil)
	if added, err := c.Ensure(t.Context(), "s"); added || err != nil || len(u.added) != 0 {
		t.Errorf("codes held: %v %v %v", added, err, u.added)
	}
	c, u, _ = mk([]string{"password"}, nil)
	u.err = errors.New("down")
	if added, err := c.Ensure(t.Context(), "s"); added || err == nil {
		t.Errorf("an add error: %v %v", added, err)
	}
	c, u, l = mk(nil, nil)
	if err := c.Remove(t.Context(), "s"); err != nil || !slices.Equal(u.removed, []string{flows.ActionRecoveryCodes}) || l.n.Load() != 1 {
		t.Errorf("Remove: %v %v locks %d", err, u.removed, l.n.Load())
	}
	if _, err := NewCodesSetup(nil, &lockCount{}); err == nil {
		t.Error("NewCodesSetup accepted nil users")
	}
}

// TC-1167-54 (Enable): Enable submits set_require_mfa {on:true} for the
// person's own account, as the person, through FreshAction.Run: marked
// fresh under the job id, and the browser sent to Profile (revised on
// purpose by TC-319-36: auth.ConsoleProfilePath, not /tasks?id=<job>). A
// submission error is returned.
func TestRequireMFA_TC1167_54_Enable(t *testing.T) {
	var (
		gotBy   authz.Submitter
		gotKind string
		gotSpec any
	)
	fresh := NewFresh()
	runner := submitterFunc(func(_ context.Context, by authz.Submitter, kind string, spec any, prepare func(string) error) (*jobs.Job, error) {
		gotBy, gotKind, gotSpec = by, kind, spec
		if err := prepare("job-7"); err != nil {
			return nil, err
		}
		return &jobs.Job{ID: "job-7"}, nil
	})
	action, err := NewFreshAction(runner, fresh)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := NewRequireMFA(action)
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{Sub: "self", Roles: []string{"viewer"}}
	next, err := rm.Enable(t.Context(), p)
	if err != nil || next != auth.ConsoleProfilePath {
		t.Fatalf("Enable = %q, %v", next, err)
	}
	if gotKind != KindSetRequireMFA || gotSpec != (RequireMFASpec{AccountID: "self", On: true}) || gotBy.CreatedBy() != "self" {
		t.Errorf("submitted %s %+v as %q", gotKind, gotSpec, gotBy.CreatedBy())
	}
	if !fresh.Take("job-7") {
		t.Error("the job was not marked fresh")
	}
	failing, _ := NewFreshAction(submitterFunc(func(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
		return nil, errors.New("refused")
	}), NewFresh())
	rm, _ = NewRequireMFA(failing)
	if _, err := rm.Enable(t.Context(), p); err == nil {
		t.Error("a submission error was not returned")
	}
	if _, err := NewRequireMFA(nil); err == nil {
		t.Error("NewRequireMFA accepted nil")
	}
}

// TC-1167-52 (the checker): MFASetup reads the credentials and the clock
// fact through SetupNeeded; a read error is an error.
func TestMFASetup_TC1167_52(t *testing.T) {
	m, err := NewMFASetup(&fakeCreds{types: []string{"password", "recovery-authn-codes"}}, fixedClock(false))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := m.Check(t.Context(), "s"); err != nil || s.Needs != auth.NeedsSecondStep || slices.Contains(s.Methods, "authenticator_app") {
		t.Errorf("Check = %+v %v", s, err)
	}
	m, _ = NewMFASetup(&fakeCreds{err: errors.New("down")}, fixedClock(true))
	if _, err := m.Check(t.Context(), "s"); err == nil {
		t.Error("a read error was not an error")
	}
	if _, err := NewMFASetup(nil, fixedClock(true)); err == nil {
		t.Error("NewMFASetup accepted nil")
	}
}

// discard is a logger that writes nowhere.
func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }
