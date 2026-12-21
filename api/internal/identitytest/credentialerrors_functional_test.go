package identitytest

// A failed credential change is kept on the cluster
// (geekdojo/geekdojo-brain#1191; TC-1191-01 to TC-1191-03): the realm
// converge holds stores UPDATE_CREDENTIAL_ERROR, which the pinned identity
// service raises for a failed password change and a failed passkey
// registration, and not the deprecated copies of the same failure. Run by
// TestSignInRules_AgainstPinnedKeycloak on its rig.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// storedEvent is a stored user event's outcome and details.
type storedEvent struct {
	Error   string            `json:"error"`
	Details map[string]string `json:"details"`
}

// userEvents are the account's stored events of the type.
func (r *rulesRig) userEvents(t *testing.T, a account, typ string) []storedEvent {
	t.Helper()
	q := url.Values{"user": {a.id}, "type": {typ}, "max": {"100"}}
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/events?"+q.Encode(), nil)
	var evs []storedEvent
	if err := json.Unmarshal(out, &evs); err != nil {
		t.Fatal(err)
	}
	return evs
}

// oneCredentialError is the account's one stored UPDATE_CREDENTIAL_ERROR,
// which must carry the error and credential type.
func (r *rulesRig) oneCredentialError(t *testing.T, a account, wantError, wantCred string) storedEvent {
	t.Helper()
	evs := r.userEvents(t, a, "UPDATE_CREDENTIAL_ERROR")
	if len(evs) != 1 {
		t.Fatalf("%d UPDATE_CREDENTIAL_ERROR events stored, want 1", len(evs))
	}
	e := evs[0]
	if e.Error != wantError || e.Details["credential_type"] != wantCred {
		t.Errorf("the stored event has error %q, credential_type %q, want %q, %q", e.Error, e.Details["credential_type"], wantError, wantCred)
	}
	return e
}

// noneStored fails unless the account has no stored event of the type.
func (r *rulesRig) noneStored(t *testing.T, a account, typ string) {
	t.Helper()
	if n := len(r.userEvents(t, a, typ)); n != 0 {
		t.Errorf("%d %s events stored, want none: the deprecated copy of the failure is kept", n, typ)
	}
}

// passwordChangePage signs a fresh account required to change its
// password in at the home door and returns the change page.
func (r *rulesRig) passwordChangePage(t *testing.T, name string) (account, *goClient, doorAnswer) {
	t.Helper()
	a := r.account(t, name, nil)
	r.requireActions(t, a, flows.ActionUpdatePassword)
	g := r.fresh(t)
	page := g.signIn(r.homeConsole(), a.name, a.pw)
	if page.pageID() != "login-login-update-password" {
		t.Fatalf("signing in opened %q (%q), want the password change", page.pageID(), errorText(page))
	}
	return a, g, page
}

// TC-1191-01: a password change whose confirmation does not match stores
// one UPDATE_CREDENTIAL_ERROR and no UPDATE_PASSWORD_ERROR.
func (r *rulesRig) tc1191mismatch(t *testing.T) {
	a, g, page := r.passwordChangePage(t, "tc1191-01")
	first, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Destroy()
	second, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Destroy()
	got := r.post(t, g, page, "kc-passwd-update-form", map[string]string{
		"password-new": string(first.Reveal()), "password-confirm": string(second.Reveal())})
	if got.pageID() != "login-login-update-password" {
		t.Fatalf("a mismatched confirmation opened %q (%d), want the password change again", got.pageID(), got.status)
	}
	r.oneCredentialError(t, a, "password_confirm_error", "password")
	r.noneStored(t, a, "UPDATE_PASSWORD_ERROR")
}

// TC-1191-02: a deny-listed password stores one UPDATE_CREDENTIAL_ERROR
// whose reason is the policy's message key and whose details hold no part
// of the password, and no UPDATE_PASSWORD_ERROR. The password is never
// printed.
func (r *rulesRig) tc1191refused(t *testing.T) {
	a, g, page := r.passwordChangePage(t, "tc1191-02")
	listed, _ := r.listed(t)
	attempted := string(listed.Reveal())
	got := r.post(t, g, page, "kc-passwd-update-form", map[string]string{
		"password-new": attempted, "password-confirm": attempted})
	if got.pageID() != "login-login-update-password" || !shows(got, denylistSentence) {
		t.Fatalf("the refusal is page %q (%d), want the password change saying %q", got.pageID(), got.status, denylistSentence)
	}
	e := r.oneCredentialError(t, a, "password_rejected", "password")
	if e.Details["reason"] != "invalidPasswordBlacklistedMessage" {
		t.Errorf("details.reason is %q, want the policy's message key invalidPasswordBlacklistedMessage", e.Details["reason"])
	}
	if strings.Contains(e.Error, attempted) {
		t.Error("the stored event's error holds the attempted password")
	}
	for k, v := range e.Details {
		if strings.Contains(v, attempted) {
			t.Errorf("details.%s holds the attempted password", k)
		}
	}
	r.noneStored(t, a, "UPDATE_PASSWORD_ERROR")
}

// TC-1191-03, the bench case on #319: a passkey registration the browser
// refused stores one UPDATE_CREDENTIAL_ERROR and no
// CUSTOM_REQUIRED_ACTION_ERROR, stores no credential, and once the drain has
// delivered it the account carries no marker.
func (r *rulesRig) tc1191passkey(t *testing.T) {
	a := r.account(t, "tc1191-03", nil)
	r.requireActions(t, a, flows.ActionPasskeyRegister)
	g := r.fresh(t)
	page := g.signIn(r.homeConsole(), a.name, a.pw)
	if page.pageID() != "login-webauthn-register" {
		t.Fatalf("signing in opened %q (%q), want login-webauthn-register", page.pageID(), errorText(page))
	}
	// What the theme's returnFailure posts (webauthnRegister.js) when
	// navigator.credentials.create rejects.
	r.post(t, g, page, "register", map[string]string{
		"error": "NotAllowedError: The operation either timed out or was not allowed."})
	r.oneCredentialError(t, a, "invalid_user_credentials", "webauthn-passwordless")
	r.noneStored(t, a, "CUSTOM_REQUIRED_ACTION_ERROR")

	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/"+a.id+"/credentials", nil)
	var creds []struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(out, &creds); err != nil {
		t.Fatal(err)
	}
	for _, c := range creds {
		if strings.HasPrefix(c.Type, "webauthn") {
			t.Errorf("a %s credential was stored by a failed registration", c.Type)
		}
	}

	r.settle(t)
	attrs, _ := r.user(t, a)["attributes"].(map[string]any)
	for _, m := range flows.Markers {
		if _, ok := attrs[m]; ok {
			t.Errorf("the failed registration set the marker %s", m)
		}
	}
}
