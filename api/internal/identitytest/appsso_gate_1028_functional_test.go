package identitytest

// AS-4 (TC-1028-13 to TC-1028-15) and IA-F6 with TS-20's app half
// (TC-1028-16): the app access gate and the app token's claim set at a real
// app client, written by EnsureAppClient from RenderAppClient, against the
// real pinned Keycloak (geekdojo/geekdojo-brain#1028, Identity 7.4). They run
// inside TestAppSSO_AgainstPinnedKeycloak, through the rules rig's app door.

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// tc1028AppIDA is the app the declared-role tile of TC-1028-16 stands for.
const tc1028AppIDA = "01JQ3K7Z9V2M8X4N6R5T0B1C2F"

// TC-1028-13: an account with no rasputin_app_role is refused at the app
// client with the no-access sentence and no code, by password and through a
// rasputin-account cookie; the same account gets a code at the console and
// at rasputin-account.
func (r *rulesRig) tc1028gate(t *testing.T) {
	none := r.account(t, "tc1028-13-none", nil)
	refused(t, "a role-less password sign-in", r.fresh(t).signIn(r.appClient(rulesOtherApp), none.name, none.pw), flows.SentenceNoAppAccess)
	g := r.fresh(t)
	g.signIn(r.appAuth("rasputin-account", map[string]string{"prompt": ""}), none.name, none.pw).code(t)
	r.settle(t)
	refused(t, "a role-less cookie sign-in", g.follow(r.appClient(rulesOtherApp)), flows.SentenceNoAppAccess)
	r.fresh(t).signIn(r.homeConsole(), none.name, none.pw).code(t)
	r.fresh(t).signIn(r.appAccount(), none.name, none.pw).code(t)
}

// TC-1028-14 (T351, K-ATTR): with rasputin_app_role's user-profile
// declaration deleted, a user and an admin are both refused with the
// no-access sentence; once converge restores the declaration the user gets a
// code.
func (r *rulesRig) tc1028kattr(t *testing.T) {
	user := r.account(t, "tc1028-14-user", map[string][]string{"rasputin_app_role": {"user"}})
	admin := r.account(t, "tc1028-14-admin", map[string][]string{"rasputin_app_role": {"admin"}})
	r.fresh(t).signIn(r.appClient(rulesOtherApp), user.name, user.pw).code(t)
	api := r.admin(t)
	_, out := api.must(http.StatusOK, http.MethodGet, "/users/profile", nil)
	var profile map[string]any
	if err := json.Unmarshal(out, &profile); err != nil {
		t.Fatal(err)
	}
	attrs, _ := profile["attributes"].([]any)
	kept := slices.DeleteFunc(slices.Clone(attrs), func(a any) bool {
		m, _ := a.(map[string]any)
		return m["name"] == flows.AppRoleAttribute
	})
	if len(kept) != len(attrs)-1 {
		t.Fatalf("the profile declares %s %d times, want once", flows.AppRoleAttribute, len(attrs)-len(kept))
	}
	profile["attributes"] = kept
	if status, _, body := api.do(http.MethodPut, "/users/profile", profile); status/100 != 2 {
		t.Fatalf("deleting the declaration answered %d: %.300s", status, body)
	}
	for _, a := range []account{user, admin} {
		refused(t, a.name+" with the declaration deleted", r.fresh(t).signIn(r.appClient(rulesOtherApp), a.name, a.pw), flows.SentenceNoAppAccess)
	}
	if _, err := r.conv.Run(t.Context()); err != nil {
		t.Fatalf("converge: %v", err)
	}
	r.fresh(t).signIn(r.appClient(rulesOtherApp), user.name, user.pw).code(t)
}

// TC-1028-15: a password grant for the app client is refused by the app
// door (400, refused=grant), and Keycloak itself answers it
// unauthorized_client; a password reset started with the app client is
// refused by the door with reset_client.
func (r *rulesRig) tc1028closures(t *testing.T, sec secret.Value) {
	a := r.account(t, "tc1028-15-user", map[string][]string{"rasputin_app_role": {"user"}})
	form := url.Values{"grant_type": {"password"}, "username": {a.name}, "password": {string(a.pw.Reveal())},
		"client_id": {rulesOtherApp}, "client_secret": {string(sec.Reveal())}, "scope": {"openid"}}
	got := r.fresh(t).send(http.MethodPost, r.appURL("/realms/rasputin/protocol/openid-connect/token"), form, nil)
	if got.status != http.StatusBadRequest || !strings.Contains(r.rec.Text(), "refused=grant") {
		t.Errorf("the door answered a password grant %d (refused=grant logged: %t)", got.status, strings.Contains(r.rec.Text(), "refused=grant"))
	}
	status, body := r.upstreamToken(t, url.Values{"grant_type": {"password"}, "username": {a.name}, "password": {string(a.pw.Reveal())}, "scope": {"openid"}}, sec)
	var e struct {
		Error string `json:"error"`
	}
	if status != http.StatusBadRequest || json.Unmarshal(body, &e) != nil || e.Error != "unauthorized_client" {
		t.Errorf("Keycloak answered a password grant %d %q, want 400 unauthorized_client", status, e.Error)
	}
	reset := r.fresh(t).follow(r.appURL("/realms/rasputin/login-actions/reset-credentials?client_id=" + url.QueryEscape(rulesOtherApp)))
	if reset.status != http.StatusBadRequest || reset.sentence() != "Resetting a password isn't available for this app here. Start again from the sign-in page." ||
		!strings.Contains(r.rec.Text(), "refused=reset_client") {
		t.Errorf("a reset with the app client: %d %q", reset.status, reset.sentence())
	}
}

// upstreamToken posts form to Keycloak's token endpoint straight, past the
// doors, authenticated as the test app client with sec, and returns the
// status and the body (an OAuth error, which carries no secret).
func (r *rulesRig) upstreamToken(t *testing.T, form url.Values, sec secret.Value) (int, []byte) {
	t.Helper()
	_, leafTLS := baselineAdmin(t, r.env)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: leafTLS}}
	defer c.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		r.env.KeycloakURL()+"/realms/"+baselineRealm+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(rulesOtherApp)+":"+url.QueryEscape(string(sec.Reveal())))))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

// TC-1028-16 (T352, F-1028-05): tile A declares role {roles, list}, tile B
// declares none, both openid profile email. A user signed in to each through
// the app door gets an ID token, an access token and userinfo carrying sub,
// preferred_username, name and the role claim (A roles ["user"], B
// rasputin_app_role "user"), and none of rasputin_roles, resource_access or
// email_verified. B is the test's confidential client re-rendered with no
// role; it is put back as it was at the end.
func (r *rulesRig) tc1028claims(t *testing.T, ac flows.AppClient, sec secret.Value) {
	scopes := []string{"openid", "profile", "email"}
	tileA := flows.AppClient{ClientID: rulesAppClients, AppID: tc1028AppIDA, Kind: flows.KindPublic,
		RedirectURIs: []string{callbackOn(AppSiteHost)}, Scopes: scopes, RoleClaim: "roles", RoleShape: "list"}
	tileB := ac
	tileB.RoleClaim, tileB.RoleShape, tileB.Scopes = "", "", scopes
	for _, a := range []flows.AppClient{tileA, tileB} {
		if _, err := r.conv.EnsureAppClient(t.Context(), a); err != nil {
			t.Fatalf("EnsureAppClient %s: %v", a.ClientID, err)
		}
	}
	defer func() {
		if _, err := r.conv.EnsureAppClient(t.Context(), ac); err != nil {
			t.Errorf("put the test client back: %v", err)
		}
	}()
	user := r.account(t, "tc1028-16-user", map[string][]string{"rasputin_app_role": {"user"}})
	for _, c := range []struct {
		client, claim string
		want          any
		secret        string
	}{
		{rulesAppClients, "roles", []any{"user"}, ""},
		{rulesOtherApp, flows.DefaultRoleClaim, "user", string(sec.Reveal())},
	} {
		idt, access, info := r.appTokens(t, c.client, user, c.secret)
		for where, claims := range map[string]map[string]any{"id token": idt, "access token": access, "userinfo": info} {
			for _, k := range []string{"sub", "preferred_username", "name"} {
				if s, _ := claims[k].(string); s == "" {
					t.Errorf("%s %s: no %s", c.client, where, k)
				}
			}
			if b, _ := json.Marshal(claims[c.claim]); string(b) != mustJSON(t, c.want) {
				t.Errorf("%s %s: %s = %s, want %s", c.client, where, c.claim, b, mustJSON(t, c.want))
			}
			for _, k := range []string{"rasputin_roles", "resource_access", "email_verified"} {
				if _, ok := claims[k]; ok {
					t.Errorf("%s %s: %s present", c.client, where, k)
				}
			}
		}
	}
}

// appTokens signs a in at the app door for client with openid profile
// email, exchanges the code there (with sec unless it is ""), and returns the
// ID token's claims, the access token's and the userinfo.
func (r *rulesRig) appTokens(t *testing.T, client string, a account, sec string) (map[string]any, map[string]any, map[string]any) {
	t.Helper()
	g := r.fresh(t)
	r.settle(t)
	auth := r.appURL("/realms/rasputin/protocol/openid-connect/auth?" +
		doorAuthQuery(client, AppSiteHost, map[string]string{"scope": "openid profile email"}))
	code := g.signIn(auth, a.name, a.pw).code(t)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client},
		"redirect_uri": {callbackOn(AppSiteHost)}, "code_verifier": {doorPKCE}}
	if sec != "" {
		form.Set("client_secret", sec)
	}
	ans := g.send(http.MethodPost, r.appURL("/realms/rasputin/protocol/openid-connect/token"), form, nil)
	var tok struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if ans.status != http.StatusOK || json.Unmarshal(ans.body, &tok) != nil || tok.IDToken == "" || tok.AccessToken == "" {
		t.Fatalf("%s: the exchange answered %d", client, ans.status)
	}
	ui := g.send(http.MethodGet, r.appURL("/realms/rasputin/protocol/openid-connect/userinfo"), nil,
		http.Header{"Authorization": {"Bearer " + tok.AccessToken}})
	var info map[string]any
	if ui.status != http.StatusOK || json.Unmarshal(ui.body, &info) != nil {
		t.Fatalf("%s: userinfo answered %d", client, ui.status)
	}
	return jwtClaims(t, tok.IDToken), jwtClaims(t, tok.AccessToken), info
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
