package identitytest

// AS-4 (TC-1028-13 to TC-1028-15) and IA-F6 with TS-20's app half
// (TC-1028-16): the app access gate and the app token's claim set at a real
// app client, written by EnsureAppClient from RenderAppClient, against the
// real pinned Keycloak (geekdojo/geekdojo-brain#1028, Identity 7.4). They run
// inside TestAppSSO_AgainstPinnedKeycloak, through the rules rig's app door.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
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

// TC-1028-14 (T351, K-ATTR; F-1028-10): with rasputin_app_role's
// user-profile declaration deleted, on Keycloak 26.8.2 the accounts that
// hold the value keep their access and a role-less account is still
// refused; unmanaged attributes stay off, so a registration posting the
// attribute sets nothing. The USER_PROFILE event's Recheck reads Drifted:
// the critical alert, one ERROR naming profile.attribute.rasputin_app_role,
// the control gate locked, the generation bumped, and the AppClients-bound
// client not paused. Converge puts the declaration back admin-only, the
// state is Intact and unlocked, the registered account has no value and is
// refused, and the user is admitted.
func (r *rulesRig) tc1028kattr(t *testing.T) {
	user := r.account(t, "tc1028-14-user", map[string][]string{flows.AppRoleAttribute: {"user"}})
	admin := r.account(t, "tc1028-14-admin", map[string][]string{flows.AppRoleAttribute: {"admin"}})
	none := r.account(t, "tc1028-14-none", nil)
	if s := r.conv.State(); s != converge.Intact {
		t.Fatalf("before the delete the integrity state is %s, want intact", s)
	}
	api := r.admin(t)
	profile := r.userProfile(t)
	if _, ok := profile["unmanagedAttributePolicy"]; ok {
		t.Fatalf("the profile has unmanagedAttributePolicy %v before the delete", profile["unmanagedAttributePolicy"])
	}
	attrs, _ := profile["attributes"].([]any)
	kept := slices.DeleteFunc(slices.Clone(attrs), func(a any) bool {
		m, _ := a.(map[string]any)
		return m["name"] == flows.AppRoleAttribute
	})
	if len(kept) != len(attrs)-1 {
		t.Fatalf("the profile declares %s %d times, want once", flows.AppRoleAttribute, len(attrs)-len(kept))
	}
	gen := r.conv.Generation()
	logged := len(r.rec.Records())
	profile["attributes"] = kept
	t.Cleanup(func() { _, _ = r.conv.Run(context.Background()) })
	if status, _, body := api.do(http.MethodPut, "/users/profile", profile); status/100 != 2 {
		t.Fatalf("deleting the declaration answered %d: %.300s", status, body)
	}
	r.settle(t)

	// (1) The profile as read back.
	back := r.userProfile(t)
	if profileAttribute(back, flows.AppRoleAttribute) != nil {
		t.Errorf("the profile still declares %s", flows.AppRoleAttribute)
	}
	if _, ok := back["unmanagedAttributePolicy"]; ok {
		t.Errorf("the profile has unmanagedAttributePolicy %v", back["unmanagedAttributePolicy"])
	}
	// (2) The drain-run Recheck reads Drifted.
	if s := r.conv.State(); s != converge.Drifted {
		t.Errorf("with the declaration deleted the integrity state is %s, want drifted", s)
	}
	r.wantRulesAlert(t, true)
	var differs []slog.Record
	for _, rec := range r.rec.Records()[logged:] {
		if rec.Level == slog.LevelError && recordAttr(rec, "event") == "identity.integrity.differs" {
			differs = append(differs, rec)
		}
	}
	if len(differs) != 1 {
		t.Errorf("%d ERROR identity.integrity.differs records, want 1:\n%s", len(differs), r.rec.Text())
	} else if f := recordAttr(differs[0], "fields"); !slices.Contains(asStrings(f), "profile.attribute."+flows.AppRoleAttribute) {
		t.Errorf("the ERROR record's fields are %v, want profile.attribute.%s among them", f, flows.AppRoleAttribute)
	}
	if err := r.conv.ControlGate(t.Context()); !errors.Is(err, converge.ErrSignInRulesDiffer) {
		t.Errorf("ControlGate = %v, want ErrSignInRulesDiffer", err)
	}
	if g := r.conv.Generation(); g <= gen {
		t.Errorf("Generation() = %d, want above %d", g, gen)
	}
	if r.conv.ClientPaused(rulesOtherApp) {
		t.Errorf("%s (bound to %s) is paused", rulesOtherApp, flows.AppClients.Alias())
	}
	// (3) The role-less account is still refused.
	refused(t, none.name+" with the declaration deleted", r.fresh(t).signIn(r.appClient(rulesOtherApp), none.name, none.pw), flows.SentenceNoAppAccess)
	// (4) The holders keep their access on Keycloak 26.8.2.
	for _, a := range []account{user, admin} {
		r.fresh(t).signIn(r.appClient(rulesOtherApp), a.name, a.pw).code(t)
	}
	// (5) A console registration posting the attribute completes.
	reg := r.register(t, "tc1028-14-new", map[string]string{flows.AppRoleAttribute: "admin"})

	if _, err := r.conv.Run(t.Context()); err != nil {
		t.Fatalf("converge: %v", err)
	}
	r.settle(t)
	decl := profileAttribute(r.userProfile(t), flows.AppRoleAttribute)
	if decl == nil {
		t.Fatalf("after converge the profile does not declare %s", flows.AppRoleAttribute)
	}
	if !flows.SameJSON(decl["permissions"], flows.AdminOnlyPermissions()) || decl["multivalued"] != false {
		t.Errorf("after converge %s is declared permissions %v multivalued %v, want admin-only and false",
			flows.AppRoleAttribute, decl["permissions"], decl["multivalued"])
	}
	if s := r.conv.State(); s != converge.Intact {
		t.Errorf("after converge the integrity state is %s, want intact", s)
	}
	r.wantRulesAlert(t, false)
	if err := r.conv.ControlGate(t.Context()); err != nil {
		t.Errorf("after converge ControlGate = %v, want nil", err)
	}
	if v := r.attr(t, reg, flows.AppRoleAttribute); v != "" {
		t.Errorf("the registration set %s = %q", flows.AppRoleAttribute, v)
	}
	refused(t, reg.name+" after converge", r.fresh(t).signIn(r.appClient(rulesOtherApp), reg.name, reg.pw), flows.SentenceNoAppAccess)
	refused(t, none.name+" after converge", r.fresh(t).signIn(r.appClient(rulesOtherApp), none.name, none.pw), flows.SentenceNoAppAccess)
	r.fresh(t).signIn(r.appClient(rulesOtherApp), user.name, user.pw).code(t)
}

// userProfile is the realm's user profile as the Admin API reads it.
func (r *rulesRig) userProfile(t *testing.T) map[string]any {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/profile", nil)
	var p map[string]any
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// profileAttribute is the profile's declaration of name, nil for none.
func profileAttribute(p map[string]any, name string) map[string]any {
	attrs, _ := p["attributes"].([]any)
	for _, a := range attrs {
		if m, _ := a.(map[string]any); m["name"] == name {
			return m
		}
	}
	return nil
}

// wantRulesAlert asserts the critical sign-in rules alert is raised, with
// its title, or is not.
func (r *rulesRig) wantRulesAlert(t *testing.T, want bool) {
	t.Helper()
	var got bool
	for _, a := range r.conv.Alerts(t.Context(), time.Now()) {
		if a.ID == converge.SignInRulesAlertID {
			got = true
			if a.Title != "Sign-in rules differ from Rasputin's settings. Administrator tools are locked until they are restored." {
				t.Errorf("the alert's title is %q", a.Title)
			}
		}
	}
	if got != want {
		t.Errorf("the critical alert raised: %t, want %t", got, want)
	}
}

// register creates an account through the home door's console
// registration, posting extra beside the form's own fields, and returns it.
// It posts from 127.0.0.62, inside the rig's home subnet: the door admits
// account creation only from there, and fresh's sources leave it once the
// rig has handed out 250 of them.
func (r *rulesRig) register(t *testing.T, name string, extra map[string]string) account {
	t.Helper()
	pw, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pw.Destroy)
	g := r.client(t, "127.0.0.62")
	a := g.follow(r.homeAuth(baselineConsole, map[string]string{"prompt": "create"}))
	fields := map[string]string{"username": name, "email": name + "@rules.invalid", "firstName": "New",
		"password": string(pw.Reveal()), "password-confirm": string(pw.Reveal())}
	for k, v := range extra {
		fields[k] = v
	}
	r.post(t, g, a, "kc-register-form", fields).code(t)
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(name), nil)
	var users []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &users); err != nil || len(users) != 1 {
		t.Fatalf("the registered account %s: %d found (%v)", name, len(users), err)
	}
	return account{id: users[0].ID, name: name, pw: pw}
}

// recordAttr is the record's attribute key, resolved; nil for none.
func recordAttr(rec slog.Record, key string) any {
	var v any
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == key {
			v = a.Value.Resolve().Any()
			return false
		}
		return true
	})
	return v
}

// asStrings is v as a []string, nil when it is not one.
func asStrings(v any) []string {
	s, _ := v.([]string)
	return s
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
