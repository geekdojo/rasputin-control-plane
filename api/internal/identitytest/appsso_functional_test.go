package identitytest

// AS-2 (TC-1027-01, TC-1027-03's K-P3 leg, TC-1027-05, TC-1027-14,
// TC-1027-21, TC-1027-23) and AS-7 (TC-1027-36): an app's sign-in client against the real pinned
// Keycloak (geekdojo/geekdojo-brain#1027, Identity 7.3). The client is
// written by the converger's EnsureAppClient, its secret by the identity
// vault into the Env's file vault, and the realm carries the shipped
// migrations (m0002's confirmed email). Sign-ins go through the app door of
// the rules rig, whose door admits the rig's app clients; the door's own
// app-client decisions are the policy's unit tests.
//
// It skips without RASPUTIN_IDENTITY_HOME and fails instead under
// RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/vault"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// ssoTestAppID is the app whose client the test writes. Its client id is
// the rig's rulesOtherApp, which the rig's door admits and its converge
// binds to the app-client flow.
const ssoTestAppID = "01JQ3K7Z9V2M8X4N6R5T0B1C2D"

func TestAppSSO_AgainstPinnedKeycloak(t *testing.T) {
	p := NewPackage(func() (Config, error) {
		c, err := ConfigFromEnv()
		c.DoorMode = true
		return c, err
	})
	if !p.RequireTheme(t) {
		return
	}
	env := p.Env(t)
	if env == nil {
		return
	}
	t.Cleanup(func() {
		if err := env.Close(context.Background()); err != nil {
			t.Errorf("identitytest: teardown proof failed: %v", err)
		}
	})
	importBaseline(t, env)
	r := newRulesRig(t, env)
	r.setUpRules(t)
	m, err := migrations.New(migrations.Deps{Admin: r.session, Realm: baselineRealm, Lock: r.lock, All: migrations.All,
		Rand: env.h.cfg.Rand, Now: time.Now, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Run(t.Context()); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	v, err := vault.New(vault.Deps{Dir: env.VaultDir(), Realm: baselineRealm, UID: os.Getuid(), GID: os.Getgid(),
		Write: atrest.WriteOwnedSecretFile, Remove: os.Remove, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	value, err := randomSecret(env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(value.Destroy)
	ac := flows.AppClient{ClientID: rulesOtherApp, AppID: ssoTestAppID, Kind: flows.KindConfidential,
		RedirectURIs: []string{callbackOn(AppSiteHost)}, Scopes: []string{"openid", "email", "profile", "offline_access"},
		RoleClaim: "role", RoleShape: "string"}
	if err := v.Put(ssoTestAppID, value); err != nil {
		t.Fatal(err)
	}
	out, err := r.conv.EnsureAppClient(t.Context(), ac)
	if err != nil {
		t.Fatalf("EnsureAppClient: %v", err)
	}
	t.Logf("EnsureAppClient: created=%t (the rig made the client public; Ensure rewrote it)", out.Created)
	vaultFile := filepath.Join(env.VaultDir(), baselineRealm+"_app-"+ssoTestAppID+"-oidc")

	t.Run("TC-1027-21 the client reads back as rendered", func(t *testing.T) {
		api := r.admin(t)
		id, rep := api.clientRep(rulesOtherApp)
		if rep["publicClient"] != false || rep["clientAuthenticatorType"] != "client-secret" {
			t.Errorf("publicClient %v authenticator %v", rep["publicClient"], rep["clientAuthenticatorType"])
		}
		_, sec := api.must(http.StatusOK, http.MethodGet, "/clients/"+id+"/client-secret", nil)
		var s struct{ Value string }
		if err := json.Unmarshal(sec, &s); err != nil || s.Value != flows.SecretRef(ssoTestAppID) {
			t.Errorf("the client's secret field is not the vault reference (%v)", err)
		}
		info, err := os.Stat(vaultFile)
		if err != nil || info.Mode().Perm() != 0o400 {
			t.Fatalf("vault file: %v %v", info, err)
		}
	})

	t.Run("TC-1027-03 K-P3 the vault decides the secret", func(t *testing.T) {
		if got := r.tokenProbe(t, string(value.Reveal())); got != http.StatusBadRequest {
			t.Errorf("the real secret: %d, want 400 invalid_grant (client authenticated)", got)
		}
		if got := r.tokenProbe(t, "not-the-secret"); got != http.StatusUnauthorized {
			t.Errorf("a wrong secret: %d, want 401", got)
		}
		if got := r.tokenProbe(t, flows.SecretRef(ssoTestAppID)); got != http.StatusUnauthorized {
			t.Errorf("the placeholder with the file present: %d, want 401", got)
		}
		// K-P3: with no vault file the identity service compares the
		// literal placeholder, so it authenticates; the door's refusal is
		// what closes that (TC-1027-03's door legs).
		if err := v.Remove(ssoTestAppID); err != nil {
			t.Fatal(err)
		}
		if got := r.tokenProbe(t, flows.SecretRef(ssoTestAppID)); got != http.StatusBadRequest {
			t.Errorf("the placeholder with no file: %d, want 400 (Keycloak accepts the literal, K-P3)", got)
		}
		if err := v.Put(ssoTestAppID, value); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("TC-1027-05 the scopes are accepted and email is confirmed-only", func(t *testing.T) {
		confirmed := r.account(t, "sso-confirmed", map[string][]string{"rasputin_app_role": {"user"}, "rasputin_email": {"confirmed@sso.invalid"}})
		profileOnly := r.account(t, "sso-profile", map[string][]string{"rasputin_app_role": {"user"}})
		// App access is rasputin_app_role and the offline_access realm role,
		// as accounts.grant_access writes them; without the role the
		// identity service refuses the offline_access the tile asks for.
		users, err := accounts.NewUsers(accounts.UsersDeps{Admin: r.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range []account{confirmed, profileOnly} {
			if _, err := users.AddOfflineAccess(t.Context(), a.id); err != nil {
				t.Fatalf("give %s offline_access: %v", a.name, err)
			}
		}
		for _, c := range []struct {
			a    account
			want any
		}{{confirmed, "confirmed@sso.invalid"}, {profileOnly, nil}} {
			idt, info := r.ssoClaims(t, c.a, value)
			for where, claims := range map[string]map[string]any{"id token": idt, "userinfo": info} {
				if claims["email"] != c.want {
					t.Errorf("%s %s: email %v, want %v", c.a.name, where, claims["email"], c.want)
				}
				if _, ok := claims["email_verified"]; ok {
					t.Errorf("%s %s: email_verified present", c.a.name, where)
				}
				if _, ok := claims["rasputin_roles"]; ok {
					t.Errorf("%s %s: the console roles claim is present", c.a.name, where)
				}
			}
		}
	})

	t.Run("TC-1027-23 converge with the app binding ends intact", func(t *testing.T) {
		if _, err := r.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge: %v", err)
		}
		if s := r.conv.State(); s != converge.Intact {
			t.Errorf("integrity %s, want intact", s)
		}
		api := r.admin(t)
		_, rep := api.clientRep(rulesOtherApp)
		over, _ := rep["authenticationFlowBindingOverrides"].(map[string]any)
		_, out := api.must(http.StatusOK, http.MethodGet, "/authentication/flows", nil)
		var top []struct{ ID, Alias string }
		if err := json.Unmarshal(out, &top); err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(top, func(f struct{ ID, Alias string }) bool { return f.Alias == flows.AppClients.Alias() })
		if i < 0 || over["browser"] != top[i].ID {
			t.Errorf("browser binding %v, want the %s flow", over["browser"], flows.AppClients.Alias())
		}
	})

	t.Run("TC-1027-14 a redirect change re-converges exactly", func(t *testing.T) {
		moved := ac
		moved.RedirectURIs = []string{"https://" + AppSiteHost + "/moved/callback"}
		if _, err := r.conv.EnsureAppClient(t.Context(), moved); err != nil {
			t.Fatal(err)
		}
		_, rep := r.admin(t).clientRep(rulesOtherApp)
		got, _ := rep["redirectUris"].([]any)
		if len(got) != 1 || got[0] != moved.RedirectURIs[0] {
			t.Errorf("redirectUris %v, want exactly %v", got, moved.RedirectURIs)
		}
		if _, err := r.conv.EnsureAppClient(t.Context(), ac); err != nil {
			t.Fatal(err)
		}
	})

	// Identity 7.4's AS-4 and IA-F6 at this client (geekdojo/geekdojo-brain#1028).
	t.Run("TC-1028-13 AS-4 the gate by password and by cookie", func(t *testing.T) { r.tc1028gate(t) })
	t.Run("TC-1028-14 AS-4 K-ATTR the gate without its declaration", func(t *testing.T) { r.tc1028kattr(t) })
	t.Run("TC-1028-15 AS-4 no flow-skipping grant or reset at an app client", func(t *testing.T) { r.tc1028closures(t, value) })
	t.Run("TC-1028-16 IA-F6 TS-20 the claim set, declared and default role", func(t *testing.T) { r.tc1028claims(t, ac, value) })
	t.Run("TC-1205-24 to -28 the tile claim shape", func(t *testing.T) { r.tc1205(t, ac, value) })

	// F-1027-19: the rig's converge binds this client, as Bindings does for
	// an app whose record is a hash. Deleted out of band, the realm reads
	// intact and administrator tools stay open; the sweep's Ensure writes it
	// back.
	t.Run("F-1027-19 a bound app client deleted out of band does not lock", func(t *testing.T) {
		api := r.admin(t)
		id, _ := api.clientRep(rulesOtherApp)
		api.must(http.StatusNoContent, http.MethodDelete, "/clients/"+id, nil)
		gen := r.conv.Generation()
		r.conv.Recheck(t.Context())
		if s := r.conv.State(); s != converge.Intact {
			t.Errorf("Recheck with the client gone: integrity %s, want intact", s)
		}
		if err := r.conv.ControlGate(t.Context()); err != nil {
			t.Errorf("Recheck with the client gone: control gate %v, want open", err)
		}
		if r.conv.Generation() == gen {
			t.Error("Recheck with the client gone did not bump the generation the sweep's key folds in")
		}
		if _, err := r.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge with the client gone: %v", err)
		}
		if s := r.conv.State(); s != converge.Intact {
			t.Errorf("converge with the client gone: integrity %s, want intact", s)
		}
		out, err := r.conv.EnsureAppClient(t.Context(), ac)
		if err != nil || !out.Created {
			t.Fatalf("the sweep's Ensure: created=%t err=%v, want the client written back", out.Created, err)
		}
		if _, err := r.conv.Run(t.Context()); err != nil || r.conv.State() != converge.Intact {
			t.Errorf("converge after the client is back: %v, integrity %s", err, r.conv.State())
		}
	})

	// AS-7: the pinned Vaultwarden signs in through the app door over the CA
	// channel, in the browser (appsso_vaultwarden_functional_test.go).
	t.Run("TC-1027-36 AS-7 Vaultwarden signs in through the app door", func(t *testing.T) { r.tcVaultwarden(t, p, ac, value) })

	// Last: the client and its file go.
	t.Run("TC-1027-01 TC-1027-21 teardown removes the client and the file", func(t *testing.T) {
		if err := r.conv.RemoveAppClient(t.Context(), rulesOtherApp); err != nil {
			t.Fatal(err)
		}
		if err := r.conv.RemoveAppClient(t.Context(), rulesOtherApp); err != nil {
			t.Errorf("a second remove (404 is done): %v", err)
		}
		if err := v.Remove(ssoTestAppID); err != nil {
			t.Fatal(err)
		}
		_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/clients?clientId="+url.QueryEscape(rulesOtherApp), nil)
		var found []map[string]any
		if err := json.Unmarshal(out, &found); err != nil || len(found) != 0 {
			t.Errorf("the client is still there: %s", out)
		}
		if _, err := os.Stat(vaultFile); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the vault file is still there: %v", err)
		}
	})
}

// tokenProbe sends an authorization-code exchange with a code that does not
// exist, authenticated with secret by client_secret_basic, straight to
// Keycloak: 400 (invalid_grant) means the client authenticated, 401 that it
// did not.
func (r *rulesRig) tokenProbe(t *testing.T, sec string) int {
	t.Helper()
	_, leafTLS := baselineAdmin(t, r.env)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: leafTLS}}
	defer c.CloseIdleConnections()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"no-such-code"}, "redirect_uri": {callbackOn(AppSiteHost)}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		r.env.KeycloakURL()+"/realms/"+baselineRealm+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(rulesOtherApp)+":"+url.QueryEscape(sec))))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// ssoClaims signs a in at the app door for the test app client with the
// tile's scopes, exchanges the code with the client's secret, and returns
// the ID token's claims and the userinfo.
func (r *rulesRig) ssoClaims(t *testing.T, a account, sec secret.Value) (map[string]any, map[string]any) {
	t.Helper()
	g := r.fresh(t)
	r.settle(t)
	auth := r.appURL("/realms/rasputin/protocol/openid-connect/auth?" +
		doorAuthQuery(rulesOtherApp, AppSiteHost, map[string]string{"scope": "openid email profile offline_access"}))
	code := g.signIn(auth, a.name, a.pw).code(t)
	ans := g.send(http.MethodPost, r.appURL("/realms/rasputin/protocol/openid-connect/token"), url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {rulesOtherApp},
		"client_secret": {string(sec.Reveal())}, "redirect_uri": {callbackOn(AppSiteHost)}, "code_verifier": {doorPKCE}}, nil)
	var tok struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	if ans.status != http.StatusOK {
		// An error answer is the identity service's OAuth error, which
		// carries no token or secret.
		t.Fatalf("the exchange answered %d %.300s", ans.status, ans.body)
	}
	if json.Unmarshal(ans.body, &tok) != nil || tok.IDToken == "" {
		t.Fatal("the exchange answered 200 with no ID token")
	}
	if !strings.Contains(tok.Scope, "offline_access") {
		t.Errorf("granted scope %q lacks offline_access", tok.Scope)
	}
	ui := g.send(http.MethodGet, r.appURL("/realms/rasputin/protocol/openid-connect/userinfo"), nil,
		http.Header{"Authorization": {"Bearer " + tok.AccessToken}})
	var info map[string]any
	if ui.status != http.StatusOK || json.Unmarshal(ui.body, &info) != nil {
		t.Fatalf("userinfo answered %d", ui.status)
	}
	return jwtClaims(t, tok.IDToken), info
}
