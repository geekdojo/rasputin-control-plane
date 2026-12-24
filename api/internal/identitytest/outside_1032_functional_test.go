package identitytest

// TC-1032-21 to TC-1032-24 (geekdojo/geekdojo-brain#1032, Identity 7.8): an
// outside server and a SAML network device against the real pinned
// Keycloak. Each is added by the outside apps' own add Job step, its client
// written by the converger's EnsureClientRules, and bound by converge from
// the outside Service's Bindings; sign-ins go through an app door whose
// client lookup joins the rig's test clients with the outside Service, as
// main joins the catalog with it.
//
// It skips without RASPUTIN_IDENTITY_HOME and fails instead under
// RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/coreos/go-oidc/v3/oidc"
	saml2 "github.com/russellhaering/gosaml2"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// errNotHere is a collaborator these cases never use.
var errNotHere = errors.New("not used in these cases")

// noOutsideSecrets is the secrets service for the PKCE and SAML clients
// these cases add: none is ever read or written.
type noOutsideSecrets struct{}

func (noOutsideSecrets) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	return secrets.Secret{}, errNotHere
}
func (noOutsideSecrets) Create(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, errNotHere
}
func (noOutsideSecrets) Replace(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, errNotHere
}
func (noOutsideSecrets) Delete(context.Context, secrets.Actor, secrets.Ref) error { return nil }

type noOutsideVault struct{}

func (noOutsideVault) PutClient(string, secret.Value) error { return errNotHere }
func (noOutsideVault) RemoveClient(string) error            { return nil }
func (noOutsideVault) MaterializedClient(string) bool       { return false }

// recordedGroupApps records the group-app removals the remove Job makes.
type recordedGroupApps struct {
	mu      sync.Mutex
	removed []string
}

func (g *recordedGroupApps) RemoveClient(_ context.Context, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.removed = append(g.removed, id)
	return nil
}
func (*recordedGroupApps) GroupsClientCreated(context.Context, string) {}

type refusingRunner struct{}

func (refusingRunner) SubmitFor(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
	return nil, errNotHere
}

// outsideRig is the rules rig with an outside Service over the rig's
// converger, and an app door whose lookup joins it.
type outsideRig struct {
	*rulesRig
	svc    *outside.Service
	groups *recordedGroupApps
	sites  *DoorSites
	jobs   int
}

// step runs kind's step for spec, as the runner would.
func (o *outsideRig) step(t *testing.T, kind string, spec any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	o.jobs++
	for _, w := range o.svc.Workflows(time.Minute) {
		if w.Kind == kind {
			out, err := w.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "tc1032-job-" + string(rune('a'+o.jobs)), Spec: b})
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			return out
		}
	}
	t.Fatalf("no workflow %s", kind)
	return nil
}

// add checks in and runs the add Job's step, returning the new client id.
func (o *outsideRig) add(t *testing.T, in outside.Input) string {
	t.Helper()
	pl, err := o.svc.CheckAdd(t.Context(), in)
	if err != nil {
		t.Fatalf("CheckAdd: %v", err)
	}
	var res struct {
		ClientID string `json:"clientId"`
	}
	if err := json.Unmarshal(o.step(t, outside.KindAdd, pl.Spec), &res); err != nil || res.ClientID == "" {
		t.Fatalf("the add's result: %v", err)
	}
	return res.ClientID
}

// bind binds every outside client through converge's AppBindings, as main
// merges them, and converges to Intact.
func (o *outsideRig) bind(t *testing.T) {
	t.Helper()
	out, err := o.svc.Bindings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	o.setInputs(func(in *converge.Inputs) {
		b := maps.Clone(rulesAppBindings)
		maps.Copy(b, out)
		in.AppBindings = b
	})
	if _, err := o.conv.Run(t.Context()); err != nil || o.conv.State() != converge.Intact {
		t.Fatalf("converge with the outside clients bound: %v, %s", err, o.conv.State())
	}
	o.settle(t)
}

func (o *outsideRig) appBase() string { return "https://" + o.sites.Table.App.Host }

func TestOutsideApps_AgainstPinnedKeycloak(t *testing.T) {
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
	st, err := outside.OpenStore(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	o := &outsideRig{rulesRig: r, groups: &recordedGroupApps{}}
	o.svc, err = outside.New(outside.Deps{Store: st, Clients: r.conv, Secrets: noOutsideSecrets{}, Vault: noOutsideVault{},
		GroupApps: o.groups, Held: accounts.NewHeld(), Runner: refusingRunner{},
		StoreReady: func(context.Context) error { return errNotHere }, Now: time.Now, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	o.sites = r.ts33Door(t, policy.JoinAppClients(rulesApps{}, o.svc), nil)

	// The test ACS is the browser tab's own: a POST to acsPath on the app
	// site is answered by the tab and recorded, never sent.
	acsURL := "https://" + AppSiteHost + acsPath
	const entityID = "https://fw.tc1032.example/saml"

	server := o.add(t, outside.Input{Kind: outside.KindServer, Protocol: outside.ProtocolOIDC, Shape: outside.ShapeRole,
		Spec: outside.Spec{Name: "TC-1032 server", Client: outside.ClientPublic, RedirectURIs: []string{callbackOn(AppSiteHost)}}})
	groupsServer := o.add(t, outside.Input{Kind: outside.KindServer, Protocol: outside.ProtocolOIDC, Shape: outside.ShapeGroups,
		Spec: outside.Spec{Name: "TC-1032 groups", Client: outside.ClientPublic, RedirectURIs: []string{callbackOn(AppSiteHost)}}})
	device := o.add(t, outside.Input{Kind: outside.KindDevice, Protocol: outside.ProtocolSAML, Shape: outside.ShapeRole,
		Spec: outside.Spec{Name: "TC-1032 device", EntityID: entityID, ACS: []string{acsURL}, RoleAttribute: "role"}})
	if !strings.HasPrefix(server, "ext-") || !strings.HasPrefix(groupsServer, "ext-") || device != entityID {
		t.Fatalf("client ids %s %s %s", server, groupsServer, device)
	}
	o.bind(t)

	t.Run("TC-1032-21 an outside server signs in at the app door", func(t *testing.T) { o.tc21(t, server) })
	t.Run("TC-1032-22 a groups-shaped outside server and its removal", func(t *testing.T) { o.tc22(t, groupsServer) })
	t.Run("TC-1032-23 a SAML network device", func(t *testing.T) {
		ctx, _ := p.Browser(t)
		o.tc23(t, ctx, entityID, acsURL)
	})
	t.Run("TC-1289-39 T397 a role edit signs its holders out of SAML devices", func(t *testing.T) { o.tc1289SAML(t, entityID, acsURL) })
	t.Run("TC-1032-24 the device is paused while the rules drift", func(t *testing.T) { o.tc24(t, entityID, acsURL) })
}

// authURL is client's authorization request at the joined app door.
func (o *outsideRig) authURL(client string, extra map[string]string) string {
	return o.appBase() + "/realms/rasputin/protocol/openid-connect/auth?" + doorAuthQuery(client, AppSiteHost, extra)
}

// tokens exchanges code for client's tokens at the joined app door.
func (o *outsideRig) tokens(t *testing.T, g *goClient, client, code string) (map[string]any, map[string]any) {
	t.Helper()
	ans := g.send(http.MethodPost, o.appBase()+"/realms/rasputin/protocol/openid-connect/token", map[string][]string{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client},
		"redirect_uri": {callbackOn(AppSiteHost)}, "code_verifier": {doorPKCE}}, nil)
	var tok struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if ans.status != http.StatusOK || json.Unmarshal(ans.body, &tok) != nil || tok.IDToken == "" {
		t.Fatalf("%s: the exchange answered %d", client, ans.status)
	}
	return jwtClaims(t, tok.IDToken), jwtClaims(t, tok.AccessToken)
}

// TC-1032-21: discovery verifies at the app door; a password alone signs
// in; single sign-on from another app-door client asks nothing; require-MFA
// asks its second step; a role-shaped client's tokens carry the role and no
// groups; its scopes are exactly the rendered ones.
func (o *outsideRig) tc21(t *testing.T, client string) {
	g := o.ts33Client(t, o.sites)
	issuer := o.appBase() + "/realms/rasputin"
	if _, err := oidc.NewProvider(oidc.ClientContext(t.Context(), g.c), issuer); err != nil {
		t.Errorf("go-oidc NewProvider at %s: %v", issuer, err)
	}
	a := o.account(t, "tc1032-plain", map[string][]string{"rasputin_app_role": {"user"}, flows.GroupsAttr(client): {"Family"}})
	idt, access := o.tokens(t, g, client, g.signIn(o.authURL(client, nil), a.name, a.pw).code(t))
	for where, c := range map[string]map[string]any{"id token": idt, "access token": access} {
		if c[flows.DefaultRoleClaim] != "user" {
			t.Errorf("%s: %s = %v, want user", where, flows.DefaultRoleClaim, c[flows.DefaultRoleClaim])
		}
		if _, ok := c["groups"]; ok {
			t.Errorf("%s: a role-shaped client's token carries groups", where)
		}
	}

	sso := o.ts33Client(t, o.sites)
	sso.signIn(o.authURL(rulesOtherApp, nil), a.name, a.pw).code(t)
	sso.follow(o.authURL(client, map[string]string{"prompt": ""})).code(t)

	mfa := o.account(t, "tc1032-mfa", map[string][]string{"rasputin_app_role": {"user"}})
	o.enrol(t, mfa, true, false)
	o.setAttributes(t, mfa, map[string][]string{"rasputin_app_role": {"user"}, flows.AttrRequireMFA: {"true"}})
	if step := o.ts33Client(t, o.sites).signIn(o.authURL(client, nil), mfa.name, mfa.pw); !isSecondStep(step.pageID()) {
		t.Errorf("require-MFA: the password led to %q, want a second step", step.pageID())
	}

	api := o.admin(t)
	id, _ := api.clientRep(client)
	want := flows.RenderAppClient(flows.AppClient{ClientID: client, Kind: flows.KindPublic, Scopes: []string{"openid", "email", "profile"}})
	for path, w := range map[string][]string{"/default-client-scopes": want.DefaultScopes, "/optional-client-scopes": want.OptionalScopes} {
		_, out := api.must(http.StatusOK, http.MethodGet, "/clients/"+id+path, nil)
		var scopes []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(out, &scopes); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range scopes {
			got = append(got, s.Name)
		}
		slices.Sort(got)
		if !slices.Equal(got, w) && !(len(got) == 0 && len(w) == 0) {
			t.Errorf("%s: %v, want %v", path, got, w)
		}
	}
}

// TC-1032-22: a groups-shaped client's tokens carry the person's group
// names alone; the remove Job deletes the client and removes its group-app
// rows.
func (o *outsideRig) tc22(t *testing.T, client string) {
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: o.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	if err := users.EnsureGroupsClient(t.Context(), client); err != nil {
		t.Fatalf("EnsureGroupsClient: %v", err)
	}
	a := o.account(t, "tc1032-groups", map[string][]string{"rasputin_app_role": {"user"}, flows.GroupsAttr(client): {"G"}})
	g := o.ts33Client(t, o.sites)
	idt, access := o.tokens(t, g, client, g.signIn(o.authURL(client, nil), a.name, a.pw).code(t))
	for where, c := range map[string]map[string]any{"id token": idt, "access token": access} {
		if b, _ := json.Marshal(c["groups"]); string(b) != `["G"]` {
			t.Errorf("%s: groups = %s, want [\"G\"]", where, b)
		}
	}
	rs, err := o.svc.CheckRemove(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}
	o.step(t, outside.KindRemove, rs)
	if status, _, _ := o.admin(t).do(http.MethodGet, "/clients?clientId="+client, nil); status != http.StatusOK {
		t.Fatalf("list the clients: %d", status)
	}
	_, out := o.admin(t).must(http.StatusOK, http.MethodGet, "/clients?clientId="+client, nil)
	if strings.TrimSpace(string(out)) != "[]" {
		t.Errorf("the client is still in the realm: %.200s", out)
	}
	o.groups.mu.Lock()
	removed := slices.Clone(o.groups.removed)
	o.groups.mu.Unlock()
	if !slices.Contains(removed, client) {
		t.Errorf("group-app rows removed for %v, want %s", removed, client)
	}
}

// samlAuthURL is the device's AuthnRequest at the app door, in the redirect
// binding: unsigned and with no Destination, as the theme walk's samlStart
// sends one.
func (o *outsideRig) samlAuthURL(t *testing.T, entityID, acsURL string) string {
	t.Helper()
	req := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="_tc1032" Version="2.0" IssueInstant="` + time.Now().UTC().Format("2006-01-02T15:04:05Z") + `"` +
		` AssertionConsumerServiceURL="` + acsURL + `" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">` +
		`<saml:Issuer>` + entityID + `</saml:Issuer></samlp:AuthnRequest>`
	var b bytes.Buffer
	fw, err := flate.NewWriter(&b, flate.BestCompression)
	if err == nil {
		_, err = fw.Write([]byte(req))
	}
	if err == nil {
		err = fw.Close()
	}
	if err != nil {
		t.Fatalf("deflate the AuthnRequest: %v", err)
	}
	return o.appBase() + "/realms/rasputin/protocol/saml?" + url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(b.Bytes())}}.Encode()
}

var samlResponseRE = regexp.MustCompile(`name="SAMLResponse"\s+value="([^"]+)"`)

// samlSignIn signs a in at the device from a fresh Go client and returns the
// SAMLResponse the post page carries, or "" and the answer that carries none.
func (o *outsideRig) samlSignIn(t *testing.T, auth string, a account) (string, doorAnswer) {
	t.Helper()
	ans := o.ts33Client(t, o.sites).signIn(auth, a.name, a.pw)
	if m := samlResponseRE.FindSubmatch(ans.body); m != nil {
		return html.UnescapeString(string(m[1])), ans
	}
	return "", ans
}

var (
	x509CertRE = regexp.MustCompile(`<(?:ds:|dsig:)?X509Certificate>([^<]+)</(?:ds:|dsig:)?X509Certificate>`)
	nameIDRE   = regexp.MustCompile(`(<(?:saml:)?NameID[^>]*>)([^<]+)(</(?:saml:)?NameID>)`)
)

// samlSP is gosaml2's service provider for the device entityID at acsURL,
// trusting only the signing certificate the realm's descriptor (served under
// issuer) lists.
func samlSP(t *testing.T, descriptor []byte, issuer, entityID, acsURL string) *saml2.SAMLServiceProvider {
	t.Helper()
	cm := x509CertRE.FindSubmatch(descriptor)
	if cm == nil {
		t.Fatalf("the descriptor lists no certificate: %.200q", descriptor)
	}
	cert, err := x509.ParseCertificate(certDER(t, cm[1]))
	if err != nil {
		t.Fatal(err)
	}
	return &saml2.SAMLServiceProvider{
		IdentityProviderSSOURL: issuer + "/protocol/saml", IdentityProviderIssuer: issuer,
		ServiceProviderIssuer: entityID, AssertionConsumerServiceURL: acsURL, AudienceURI: entityID,
		IDPCertificateStore: &dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}},
	}
}

// samlBrowserSignIn signs name in, in tb, at the device's AuthnRequest auth,
// and waits for the post page to post itself to the ACS, which the tab
// answers (acsPath). It returns the one SAMLResponse the browser posted and
// every request the ACS host received, as method and path.
func samlBrowserSignIn(t *testing.T, tb *tab, auth, acsHost, name string, pw secret.Value) (string, []string) {
	t.Helper()
	if id := tb.navigate(auth); id != "login-login" {
		t.Fatalf("the device's sign-in opened %q", id)
	}
	tb.step(chromedp.Evaluate[chromedp.Void](`(() => {
  const u = document.getElementById('username'); if (u) u.value = `+jsString(name)+`;
  document.getElementById('password').value = `+jsString(string(pw.Reveal()))+`;
})()`), "fill the form")
	tb.submit(chromedp.Click(chromedp.CSS("#kc-login")), "sign in")
	// The post page posts itself: wait for the fact, the ACS's page showing.
	tb.step(chromedp.WaitVisible(chromedp.CSS(`body[data-page-id="rasputin-stub"]`)), "wait for the SAML auto-post to reach the ACS")
	tb.mu.Lock()
	posts := slices.Clone(tb.acsPosts)
	var toACSHost []string
	for _, rq := range tb.requests {
		if u, err := url.Parse(rq.url); err == nil && u.Hostname() == acsHost {
			toACSHost = append(toACSHost, rq.method+" "+u.Path)
		}
	}
	tb.mu.Unlock()
	if len(posts) != 1 {
		t.Fatalf("the browser posted %d times to the ACS, want once", len(posts))
	}
	form, err := url.ParseQuery(posts[0])
	if err != nil || form.Get("SAMLResponse") == "" {
		t.Fatalf("the ACS POST carries no SAMLResponse: %v", err)
	}
	return form.Get("SAMLResponse"), toACSHost
}

func certDER(t *testing.T, b64 []byte) []byte {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b64)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TC-1032-23: the SAML POST round trip in Chromium; the response and
// assertion signed RSA-SHA256 by the recorded key; gosaml2 verifies it
// against the realm's descriptor and refuses a tampered NameID; the ACS host
// gets only the browser's POST; admission by the network grant alone (Bryce,
// 2026-12-23: "gear-administrator no longer exists").
func (o *outsideRig) tc23(t *testing.T, browserCtx context.Context, entityID, acsURL string) {
	auth := o.samlAuthURL(t, entityID, acsURL)
	desc := o.ts33Client(t, o.sites).send(http.MethodGet, o.appBase()+"/realms/rasputin/protocol/saml/descriptor", nil, nil)
	if desc.status != http.StatusOK {
		t.Fatalf("the descriptor: %d %.200q", desc.status, desc.body)
	}
	sp := samlSP(t, desc.body, o.appBase()+"/realms/rasputin", entityID, acsURL)

	gearRead := o.account(t, "tc1032-gear-read", map[string][]string{"rasputin_network": {"gear-read"}})
	resp, toACSHost := samlBrowserSignIn(t, newTab(t, browserCtx, o.appBase()), auth, AppSiteHost, gearRead.name, gearRead.pw)
	if !slices.Equal(toACSHost, []string{"POST " + acsPath}) {
		t.Errorf("the ACS host received %v, want only the browser's POST", toACSHost)
	}
	info, err := sp.RetrieveAssertionInfo(resp)
	if err != nil {
		t.Fatalf("gosaml2 refused the response: %v", err)
	}
	if info.NameID != gearRead.name {
		t.Errorf("NameID %q, want %q", info.NameID, gearRead.name)
	}
	if got := info.Values.GetAll("role"); !slices.Contains(got, "gear-read") {
		t.Errorf("the role attribute %v, want gear-read", got)
	}
	xmlResp, err := base64.StdEncoding.DecodeString(resp)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(xmlResp), `Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"`); n < 2 {
		t.Errorf("%d RSA-SHA256 signatures, want the response's and the assertion's", n)
	}
	raw, err := o.settings.Get(t.Context(), signingkey.RecordKey)
	var rec struct {
		CertSHA256 string `json:"certSha256"`
	}
	if err != nil || json.Unmarshal([]byte(raw), &rec) != nil || rec.CertSHA256 == "" {
		t.Fatalf("the signing key record %q: %v", raw, err)
	}
	certs := x509CertRE.FindAllSubmatch(xmlResp, -1)
	if len(certs) == 0 {
		t.Error("the response carries no KeyInfo certificate")
	}
	for _, km := range certs {
		if sum := sha256.Sum256(certDER(t, km[1])); hex.EncodeToString(sum[:]) != rec.CertSHA256 {
			t.Errorf("a KeyInfo certificate's sha256 %x is not the record's %s", sum, rec.CertSHA256)
		}
	}
	tampered := nameIDRE.ReplaceAllStringFunc(string(xmlResp), func(s string) string {
		m := nameIDRE.FindStringSubmatch(s)
		v := []byte(m[2])
		v[0] ^= 0x01
		return m[1] + string(v) + m[3]
	})
	if tampered == string(xmlResp) {
		t.Fatal("the response has no NameID to alter")
	}
	if _, err := sp.RetrieveAssertionInfo(base64.StdEncoding.EncodeToString([]byte(tampered))); err == nil {
		t.Error("gosaml2 accepted a response whose signed NameID was altered")
	}

	both := o.account(t, "tc1032-join-gear", map[string][]string{"rasputin_network": {"join", "gear-read"}})
	if resp, ans := o.samlSignIn(t, auth, both); resp == "" {
		t.Errorf("join and gear-read: no SAMLResponse; page %q says %q", ans.pageID(), errorText(ans))
	}
	for name, attrs := range map[string]map[string][]string{
		"tc1032-gear-admin": {"rasputin_network": {"gear-admin"}},
		"tc1032-app-admin":  {"rasputin_app_role": {"admin"}},
	} {
		a := o.account(t, name, attrs)
		if resp, ans := o.samlSignIn(t, auth, a); resp != "" {
			t.Errorf("%s: admitted at the device", name)
		} else {
			refused(t, name+" at the device", ans, flows.SentenceNoNetworkAccess)
		}
	}

	// TC-1292-19 (geekdojo/geekdojo-brain#1292): an account an older
	// release stored with gear-read and gear-admin, once the start sweep's
	// ClearNetworkGrant has run, sends gear-read alone in its role
	// attribute.
	upgraded := o.account(t, "tc1292-gear-both", map[string][]string{"rasputin_network": {"gear-read", authz.RetiredNetworkLevel}})
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: o.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := users.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel); err != nil || n < 1 {
		t.Fatalf("TC-1292-19 ClearNetworkGrant = %d, %v, want the account cleared", n, err)
	}
	resp, _ = samlBrowserSignIn(t, newTab(t, browserCtx, o.appBase()), auth, AppSiteHost, upgraded.name, upgraded.pw)
	info, err = sp.RetrieveAssertionInfo(resp)
	if err != nil {
		t.Fatalf("TC-1292-19 gosaml2 refused the response: %v", err)
	}
	if got := info.Values.GetAll("role"); !slices.Equal(got, []string{"gear-read"}) {
		t.Errorf("TC-1292-19 the role attribute %v, want exactly [gear-read]", got)
	}
}

// TC-1032-24: with the rules drifted, the device's AuthnRequest is paused
// with the B90 sentence; converge restores them and it is admitted.
func (o *outsideRig) tc24(t *testing.T, entityID, acsURL string) {
	u := o.samlAuthURL(t, entityID, acsURL)
	api := o.admin(t)
	alias := flows.AppClients.Alias() + "-require-mfa"
	_, out := api.must(http.StatusOK, http.MethodGet, "/authentication/flows/"+alias+"/executions", nil)
	var execs []map[string]any
	if err := json.Unmarshal(out, &execs); err != nil {
		t.Fatal(err)
	}
	deny := execs[len(execs)-1]
	deny["requirement"] = "DISABLED"
	api.must(http.StatusNoContent, http.MethodPut, "/authentication/flows/"+alias+"/executions", deny)
	o.settle(t)
	if o.conv.State() == converge.Intact {
		t.Fatal("the rules read intact after the edit")
	}
	const paused = "Signing in to this app is paused because its sign-in settings changed. An administrator can see why in Rasputin's alerts."
	a := o.ts33Client(t, o.sites).send(http.MethodGet, u, nil, nil)
	if body := string(a.body); a.status != http.StatusServiceUnavailable ||
		(!strings.Contains(body, paused) && !strings.Contains(body, strings.ReplaceAll(paused, "'", "&#39;"))) {
		t.Errorf("drifted: %d %.300q, want 503 with the B90 sentence", a.status, body)
	}
	if _, err := o.conv.Run(t.Context()); err != nil || o.conv.State() != converge.Intact {
		t.Fatalf("converge: %v, %s", err, o.conv.State())
	}
	if a := o.ts33Client(t, o.sites).follow(u); a.pageID() != "login-login" {
		t.Errorf("restored: page %q (%d), want the sign-in page", a.pageID(), a.status)
	}
}
