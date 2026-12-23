package auth

import (
	"net/http"
	"testing"
)

// TC-1029-08 (the new half; the existing back-channel tests run unedited):
// sid-less but otherwise valid tokens to the console's and the account's
// paths are 400 as before; an app-… path is 404 while no relay is installed
// and reaches the relay, never a session store, once one is; any other
// unknown client is still 404 with the relay installed.
func TestBackchannel_TC1029_08_AppDelegation(t *testing.T) {
	t.Run("sid-less console and account tokens", func(t *testing.T) {
		a := newAccountRig(t)
		consoleCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
		accountCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
		console := a.logoutClaims(rigSID)
		delete(console, "sid")
		if w := a.postLogout("rasputin-console", a.is.sign(t, console)); w.Code != http.StatusBadRequest {
			t.Errorf("console: %d, want 400", w.Code)
		}
		account := a.logoutClaims(rigSID)
		account["iss"], account["aud"] = a.app.Issuer, accountClient
		delete(account, "sid")
		if w := a.postLogout(accountClient, a.is.sign(t, account)); w.Code != http.StatusBadRequest {
			t.Errorf("account: %d, want 400", w.Code)
		}
		if a.f.countRows(t, "console_sessions") != 1 || a.f.countRows(t, "account_sessions") != 1 {
			t.Error("a sid-less token ended a session")
		}
	})
	const appClient = "app-01JQ3K7Z9V2M8X4N6R5T0B1C2A"
	t.Run("no relay installed", func(t *testing.T) {
		a := newAccountRig(t)
		if w := a.postLogout(appClient, a.is.sign(t, a.logoutClaims(rigSID))); w.Code != http.StatusNotFound {
			t.Errorf("answer %d, want 404", w.Code)
		}
	})
	t.Run("relay installed", func(t *testing.T) {
		a := newAccountRig(t)
		consoleCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
		accountCookie(t, a.f, Principal{Sub: rigSub, Session: SessionRef{SID: rigSID}})
		var got []string
		a.f.svc.SetAppBackchannel(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = append(got, r.PathValue("client"))
			w.WriteHeader(http.StatusTeapot)
		}))
		claims := a.logoutClaims(rigSID)
		claims["iss"], claims["aud"] = a.app.Issuer, appClient
		if w := a.postLogout(appClient, a.is.sign(t, claims)); w.Code != http.StatusTeapot {
			t.Errorf("answer %d, want the relay's", w.Code)
		}
		if len(got) != 1 || got[0] != appClient {
			t.Errorf("the relay saw %v", got)
		}
		if a.f.countRows(t, "console_sessions") != 1 || a.f.countRows(t, "account_sessions") != 1 {
			t.Error("an app client's logout ended a console or account session")
		}
		if w := a.postLogout("rasputin-mesh", a.is.sign(t, claims)); w.Code != http.StatusNotFound || len(got) != 1 {
			t.Errorf("another unknown client: %d, relay calls %d; want 404 and none", w.Code, len(got))
		}
	})
}
