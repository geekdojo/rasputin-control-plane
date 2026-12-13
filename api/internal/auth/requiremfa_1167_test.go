package auth

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The launcher's part of turning on "require a second step"
// (geekdojo/geekdojo-brain#1167): PrepareMethod with requireMFA, and its
// return.

// prepareMFA runs PrepareMethod for sub with requireMFA, and returns next,
// the pending cookie and the error.
func (r *signinRig) prepareMFA(sub string, m Method) (string, *http.Cookie, error) {
	w := recorder()
	next, err := r.si.PrepareMethod(w, methodRequest(sub, "/api/me/sign-in-methods"), m, true)
	for _, c := range w.Result().Cookies() {
		if c.Name == pendingCookieName && c.Value != "" {
			return next, c, err
		}
	}
	return next, nil, err
}

// startMFA prepares m with requireMFA for rigSub and starts its sign-in.
func (r *signinRig) startMFA(t *testing.T, m Method) begun {
	t.Helper()
	next, pending, err := r.prepareMFA(rigSub, m)
	if err != nil || pending == nil {
		t.Fatalf("PrepareMethod(%s, requireMFA) = %q, %v", m, next, err)
	}
	w := recorder()
	r.si.StartAction(w, methodRequest(rigSub, next, pending), methods[m].kind)
	loc, _ := url.Parse(w.Header().Get("Location"))
	b := begun{q: loc.Query(), loc: loc}
	for _, c := range w.Result().Cookies() {
		if c.Name == pendingCookieName {
			b.pending = c
		}
	}
	return b
}

// TC-1167-53 (the launcher's part): a second-step method with requireMFA
// asks CodesSetup.Ensure and keeps what it answered as addedCodes; without
// requireMFA nothing is asked and the record has requireMFA false; an
// Ensure error holds nothing and is returned.
func TestPrepareMethod_TC1167_53_CodesSetup(t *testing.T) {
	for _, added := range []bool{true, false} {
		r := newSigninRig(t)
		r.codes.added = added
		_, c, err := r.prepareMFA(rigSub, MethodPasskey)
		if err != nil || c == nil {
			t.Fatalf("added %v: %v", added, err)
		}
		rec := r.record(c)
		if !rec.action.requireMFA || rec.action.addedCodes != added || !slices.Equal(r.codes.ensured, []string{rigSub}) {
			t.Errorf("added %v: record %+v, ensured %v", added, rec.action, r.codes.ensured)
		}
	}
	r := newSigninRig(t)
	_, c, err := r.prepareMethod(rigSub, MethodSecurityKey)
	if err != nil || r.record(c).action.requireMFA || len(r.codes.ensured) != 0 {
		t.Errorf("without requireMFA: %v, %+v, ensured %v", err, r.record(c).action, r.codes.ensured)
	}
	r = newSigninRig(t)
	r.codes.ensureErr = errTest
	before := r.si.pending.size()
	if _, c, err := r.prepareMFA(rigSub, MethodPasskey); err == nil || c != nil || r.si.pending.size() != before {
		t.Errorf("an Ensure error: %v, cookie %v", err, c)
	}
	// No principal asks nothing; a refused prepare after Ensure added the
	// action (the pending cookie twice) takes it back.
	r = newSigninRig(t)
	r.codes.added = true
	if _, _, err := r.prepareMFA("", MethodPasskey); !errors.Is(err, ErrNoAction) || len(r.codes.ensured) != 0 {
		t.Errorf("no principal: %v, ensured %v", err, r.codes.ensured)
	}
	req := methodRequest(rigSub, "/api/me/sign-in-methods",
		&http.Cookie{Name: pendingCookieName, Value: "one"}, &http.Cookie{Name: pendingCookieName, Value: "two"})
	if _, err := r.si.PrepareMethod(recorder(), req, MethodPasskey, true); !errors.Is(err, ErrNoAction) ||
		!slices.Equal(r.codes.removed, []string{rigSub}) {
		t.Errorf("a refused prepare: %v, removed %v", err, r.codes.removed)
	}
}

// TC-1167-52 (the launcher's part): recovery codes with requireMFA from an
// account holding no second step are refused with a SetupNeededError naming
// second_step, decided through the auth-side SetupChecker, and nothing is
// held; with a second step held they are prepared; an authenticator app
// while the clock fact is false is still ErrClockNotSet.
func TestPrepareMethod_TC1167_52_SetupCheck(t *testing.T) {
	r := newSigninRig(t)
	r.setup.setup = Setup{Needs: NeedsSecondStep, Methods: []string{"passkey", "security_key"}}
	before := r.si.pending.size()
	_, c, err := r.prepareMFA(rigSub, MethodRecoveryCodes)
	sn, ok := IsSetupNeeded(err)
	if !ok || sn.Setup.Needs != NeedsSecondStep || c != nil || r.si.pending.size() != before || len(r.codes.ensured) != 0 {
		t.Errorf("no second step: %v, cookie %v", err, c)
	}
	r.setup.setup = Setup{Needs: NeedsRecoveryCodes, Methods: []string{"recovery_codes"}}
	if _, c, err := r.prepareMFA(rigSub, MethodRecoveryCodes); err != nil || c == nil || !r.record(c).action.requireMFA {
		t.Errorf("a second step held: %v", err)
	}
	r.setup.err = errTest
	if _, _, err := r.prepareMFA(rigSub, MethodRecoveryCodes); err == nil {
		t.Error("a setup read error was not returned")
	}
	r.clock.synced.Store(false)
	if _, _, err := r.prepareMFA(rigSub, MethodAuthenticatorApp); !errors.Is(err, ErrClockNotSet) {
		t.Errorf("authenticator app, clock unset: %v", err)
	}
}

// TC-1167-54: methodReturn with requireMFA. A success calls Enable once as
// the person and goes to the job's Tasks page, the return record carrying
// require_mfa=true; a success without requireMFA never calls Enable; a
// cancelled or error return with addedCodes takes the codes action back
// (WARN require_mfa.codes_action_left when that fails) and never calls
// Enable, and without addedCodes removes nothing; an Enable error is ERROR
// require_mfa.enable_failed with sub and kind, and the action-failed
// sentence; another person's return, or one with auth_time before the
// begin, never reaches Enable.
func TestMethodReturn_TC1167_54(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		r := newSigninRig(t)
		b := r.startMFA(t, MethodPasskey)
		w := r.methodCallback(t, b, rigSub, url.Values{"kc_action_status": {"success"}})
		if w.Header().Get("Location") != "/tasks?id=job-1" || len(r.require.ps) != 1 || r.require.ps[0].Sub != rigSub {
			t.Errorf("Location %s, Enable %v", w.Header().Get("Location"), r.require.ps)
		}
		recs := r.events("signin.method_returned")
		if v, _ := logkittest.Attr(recs[len(recs)-1], "require_mfa"); v != "true" {
			t.Errorf("require_mfa %q", v)
		}
	})
	t.Run("success without requireMFA", func(t *testing.T) {
		r := newSigninRig(t)
		b := r.startMethod(t, rigSub, MethodPasskey)
		w := r.methodCallback(t, b, rigSub, url.Values{"kc_action_status": {"success"}})
		if w.Header().Get("Location") != "/profile" || len(r.require.ps) != 0 {
			t.Errorf("Location %s, Enable %v", w.Header().Get("Location"), r.require.ps)
		}
		if v, ok := logkittest.Attr(r.events("signin.method_returned")[0], "require_mfa"); ok {
			t.Errorf("require_mfa %q without the setting", v)
		}
	})
	for _, status := range []string{"cancelled", "error"} {
		t.Run(status+" with addedCodes", func(t *testing.T) {
			r := newSigninRig(t)
			r.codes.added = true
			b := r.startMFA(t, MethodPasskey)
			r.methodCallback(t, b, rigSub, url.Values{"kc_action_status": {status}})
			if !slices.Equal(r.codes.removed, []string{rigSub}) || len(r.require.ps) != 0 {
				t.Errorf("removed %v, Enable %v", r.codes.removed, r.require.ps)
			}
		})
	}
	t.Run("cancelled, removal fails", func(t *testing.T) {
		r := newSigninRig(t)
		r.codes.added, r.codes.removeErr = true, errTest
		b := r.startMFA(t, MethodPasskey)
		r.methodCallback(t, b, rigSub, url.Values{"kc_action_status": {"cancelled"}})
		if recs := r.events("require_mfa.codes_action_left"); len(recs) != 1 || recs[0].Level != slog.LevelWarn {
			t.Errorf("codes_action_left %v", recs)
		}
	})
	t.Run("cancelled without addedCodes", func(t *testing.T) {
		r := newSigninRig(t)
		b := r.startMFA(t, MethodPasskey)
		r.methodCallback(t, b, rigSub, url.Values{"kc_action_status": {"cancelled"}})
		if len(r.codes.removed) != 0 {
			t.Errorf("removed %v", r.codes.removed)
		}
	})
	t.Run("Enable error", func(t *testing.T) {
		r := newSigninRig(t)
		r.require.err = unreachable()
		b := r.startMFA(t, MethodPasskey)
		w := r.methodCallback(t, b, rigSub, url.Values{"kc_action_status": {"success"}})
		// TC-319-36: Profile's failure sentence, where the setup started.
		if w.Header().Get("Location") != "/profile?signin=action-failed" {
			t.Errorf("Location %s", w.Header().Get("Location"))
		}
		recs := r.events("require_mfa.enable_failed")
		if len(recs) != 1 || recs[0].Level != slog.LevelError {
			t.Fatalf("enable_failed %v", recs)
		}
		for k, want := range map[string]string{"sub": rigSub, "kind": "unreachable"} {
			if v, _ := logkittest.Attr(recs[0], k); v != want {
				t.Errorf("%s = %q", k, v)
			}
		}
	})
	t.Run("another person", func(t *testing.T) {
		r := newSigninRig(t)
		b := r.startMFA(t, MethodPasskey)
		r.methodCallback(t, b, bobSub, url.Values{"kc_action_status": {"success"}})
		if len(r.require.ps) != 0 {
			t.Errorf("Enable %v", r.require.ps)
		}
	})
	t.Run("auth_time before the begin", func(t *testing.T) {
		r := newSigninRig(t)
		b := r.startMFA(t, MethodPasskey)
		c := r.idClaims(b)
		c["auth_time"] = r.f.clock.Now().Add(-time.Hour).Unix()
		r.ex.set(r.is.sign(t, c), nil)
		q := r.callbackQuery(b, "c")
		q.Set("kc_action_status", "success")
		r.callback(q, b.pending)
		if len(r.require.ps) != 0 {
			t.Errorf("Enable %v", r.require.ps)
		}
	})
}
