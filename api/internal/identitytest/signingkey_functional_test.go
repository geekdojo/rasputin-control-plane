package identitytest

// TC-1033-27, TC-1033-29 and TC-1033-30 (CI AS-8, geekdojo/geekdojo-brain#1033,
// Identity 7.9): the realm's one signing key against the real pinned
// Keycloak with the repo's realm baseline imported. Migration m0001 installs
// the api-minted key (a certificate whose notAfter is 99991231235959Z) and
// removes rsa-generated; converge then runs on the same Session, and the
// signing-key Check records the key. The key survives an export and an
// import; a forced missing key raises the critical alert and converge
// writes no key component. The restart and the rotation are on the systemd
// stack (signingkey_systemd_test.go).
//
// It starts an Env of its own, closed with proof in its cleanup. It skips
// without RASPUTIN_IDENTITY_HOME and fails instead under
// RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// signingKeeper is a signing-key Keeper for a rig that is not about the
// signing key: real reads through admin, its logs discarded, so a rig's own
// log assertions see converge's records alone.
func signingKeeper(t *testing.T, admin signingkey.Admin, settings signingkey.Settings, realm string, lock *sync.Mutex) *signingkey.Keeper {
	t.Helper()
	k, err := signingkey.New(signingkey.Deps{Admin: admin, Settings: settings, Realm: realm, Lock: lock,
		Rand: strings.NewReader(""), Now: time.Now, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// recordingAdmin is a session that records every call's method and path.
type recordingAdmin struct {
	inner *idclient.Session
	mu    sync.Mutex
	calls []string
}

func (r *recordingAdmin) Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error) {
	r.mu.Lock()
	r.calls = append(r.calls, method+" "+path)
	r.mu.Unlock()
	return r.inner.Admin(ctx, method, path, in, out)
}

func (r *recordingAdmin) reset() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.calls
	r.calls = nil
	return c
}

// keyWrites are the calls among calls that create or change a key
// component.
func keyWrites(calls []string) []string {
	var out []string
	for _, c := range calls {
		if (strings.HasPrefix(c, http.MethodPost) || strings.HasPrefix(c, http.MethodPut)) && strings.Contains(c, "/components") {
			out = append(out, c)
		}
	}
	return out
}

// realmKey is one key in GET /admin/realms/{realm}/keys.
type realmKey struct {
	Kid         string `json:"kid"`
	Algorithm   string `json:"algorithm"`
	Status      string `json:"status"`
	Use         string `json:"use"`
	ProviderID  string `json:"providerId"`
	Certificate string `json:"certificate"`
}

// rs256 are the enabled RS256 signing keys among keys.
func rs256(keys []realmKey) []realmKey {
	var out []realmKey
	for _, k := range keys {
		if k.Algorithm == "RS256" && k.Use == "SIG" && k.Status != "DISABLED" {
			out = append(out, k)
		}
	}
	return out
}

// samlSigningCerts are the DER certificates of the signing KeyDescriptors
// in a SAML IdP descriptor.
func samlSigningCerts(t *testing.T, descriptor []byte) [][]byte {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(descriptor))
	var out [][]byte
	signing, inCert := false, false
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("the SAML descriptor is not XML: %v", err)
		}
		switch e := tok.(type) {
		case xml.StartElement:
			if e.Name.Local == "KeyDescriptor" {
				signing = false
				for _, a := range e.Attr {
					if a.Name.Local == "use" && a.Value == "signing" {
						signing = true
					}
				}
			}
			if e.Name.Local == "X509Certificate" && signing {
				inCert = true
				text.Reset()
			}
		case xml.CharData:
			if inCert {
				text.Write(e)
			}
		case xml.EndElement:
			if e.Name.Local == "X509Certificate" && inCert {
				inCert = false
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text.String()), ""))
				if err != nil {
					t.Fatalf("a descriptor certificate is not base64: %v", err)
				}
				out = append(out, der)
			}
			if e.Name.Local == "KeyDescriptor" {
				signing = false
			}
		}
	}
	return out
}

// jwk is one key in a realm's JWKS.
type jwk struct {
	Kid string `json:"kid"`
	N   string `json:"n"`
	Use string `json:"use"`
}

// realmPublic GETs a realm's public endpoint path through c.
func realmPublic(t *testing.T, c *http.Client, base, realm, path string) []byte {
	t.Helper()
	resp, err := c.Get(base + "/realms/" + url.PathEscape(realm) + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %v %.300s", path, resp.StatusCode, err, b)
	}
	return b
}

// signingView is what a relying party sees of a realm's signing key.
type signingView struct {
	kids []string // enabled RS256 signing kids, from the Admin API
	cert []byte   // the active one's DER
	desc [][]byte // the SAML descriptor's signing certificates
	jwks []jwk
}

func viewSigning(t *testing.T, admin signingkey.Admin, c *http.Client, base, realm string) signingView {
	t.Helper()
	var keys struct {
		Keys []realmKey `json:"keys"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+url.PathEscape(realm)+"/keys", nil, &keys); err != nil {
		t.Fatalf("read %s's keys: %v", realm, err)
	}
	var v signingView
	for _, k := range rs256(keys.Keys) {
		v.kids = append(v.kids, k.Kid)
		if k.Status == "ACTIVE" {
			der, err := base64.StdEncoding.DecodeString(k.Certificate)
			if err != nil {
				t.Fatal(err)
			}
			v.cert = der
		}
	}
	v.desc = samlSigningCerts(t, realmPublic(t, c, base, realm, "/protocol/saml/descriptor"))
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(realmPublic(t, c, base, realm, "/protocol/openid-connect/certs"), &set); err != nil {
		t.Fatal(err)
	}
	v.jwks = set.Keys
	return v
}

func (v signingView) jwkN(kid string) string {
	for _, k := range v.jwks {
		if k.Kid == kid {
			return k.N
		}
	}
	return ""
}

// componentNames are realm's key provider names.
func componentNames(t *testing.T, admin signingkey.Admin, realm string) map[string]map[string][]string {
	t.Helper()
	var comps []struct {
		Name   string              `json:"name"`
		Config map[string][]string `json:"config"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+url.PathEscape(realm)+"/components?type="+
		url.QueryEscape(signingkey.KeyProviderType), nil, &comps); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string][]string{}
	for _, c := range comps {
		out[c.Name] = c.Config
	}
	return out
}

// signingRig is one realm's migrations runner, converger and Keeper over
// the api's own session as rasputin-admin, as main wires them.
type signingRig struct {
	realm    string
	admin    *recordingAdmin
	settings *memSettings
	keeper   *signingkey.Keeper
	conv     *converge.Converger
	runner   *migrations.Runner
}

func newSigningRig(t *testing.T, env *Env, client *idclient.Client, realm string, settings *memSettings) *signingRig {
	t.Helper()
	sess, err := idclient.NewSession(idclient.SessionConfig{Login: client, Admin: client, Realm: realm, ClientID: baselineAdminClient, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	r := &signingRig{realm: realm, admin: &recordingAdmin{inner: sess}, settings: settings}
	lock := &sync.Mutex{}
	if r.keeper, err = signingkey.New(signingkey.Deps{Admin: r.admin, Settings: settings, Realm: realm, Lock: lock,
		Rand: env.h.cfg.Rand, Now: time.Now, Log: env.log}); err != nil {
		t.Fatal(err)
	}
	if r.runner, err = migrations.New(migrations.Deps{Admin: r.admin, Realm: realm, Lock: lock, All: migrations.All,
		Rand: env.h.cfg.Rand, Now: time.Now, Log: env.log}); err != nil {
		t.Fatal(err)
	}
	if r.conv, err = converge.New(converge.Deps{Admin: r.admin, Settings: settings, Realm: realm, Lock: lock,
		Inputs: func(context.Context) (converge.Inputs, error) {
			return converge.Inputs{InstallName: convergeInstallName, RedirectURIs: map[string][]string{}}, nil
		},
		Now: time.Now, Ready: func(context.Context) error { return nil }, SigningKey: r.keeper, Log: env.log}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *signingRig) record(t *testing.T) (kid, certSHA256 string, reimport []string) {
	t.Helper()
	var rec struct {
		Kid        string   `json:"kid"`
		CertSHA256 string   `json:"certSha256"`
		Reimport   []string `json:"reimport"`
	}
	if err := json.Unmarshal([]byte(r.settings.m[signingkey.RecordKey]), &rec); err != nil {
		t.Fatalf("the record %q: %v", r.settings.m[signingkey.RecordKey], err)
	}
	return rec.Kid, rec.CertSHA256, rec.Reimport
}

func TestSigningKey_AgainstPinnedKeycloak(t *testing.T) {
	p := NewPackage(ConfigFromEnv)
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
	apiLeaf, err := env.CA().MintLeafToDisk(t.TempDir(), tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "rasputin-api"})
	if err != nil {
		t.Fatal(err)
	}
	client := productionClient(t, env, apiLeaf)
	leafHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: apiLeafTLS(t, env)}}
	t.Cleanup(leafHTTP.CloseIdleConnections)
	rig := newSigningRig(t, env, client, baselineRealm, &memSettings{m: map[string]string{}})
	var installed signingView

	t.Run("TC-1033-27 install on the armed realm", func(t *testing.T) {
		ids, err := rig.runner.Run(t.Context())
		if err != nil || !slices.Equal(ids, []int{1}) {
			t.Fatalf("migrations = %v, %v; want m0001 applied", ids, err)
		}
		comps := componentNames(t, rig.admin, baselineRealm)
		ours, ok := comps[signingkey.ComponentName]
		if !ok {
			t.Fatalf("no %s after m0001: %v", signingkey.ComponentName, comps)
		}
		if len(ours["certificate"]) != 1 {
			t.Fatalf("%s's config has no certificate: keys %v", signingkey.ComponentName, slices.Collect(maps.Keys(ours)))
		}
		blk, _ := pem.Decode([]byte(ours["certificate"][0]))
		if blk == nil {
			t.Fatal("the component's certificate is not PEM")
		}
		minted, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(minted.Raw, []byte("99991231235959Z")) || minted.NotAfter.Year() != 9999 {
			t.Fatalf("the installed certificate's notAfter is %v", minted.NotAfter)
		}
		// Converge on the same Session: its token was signed by the deleted
		// rsa-generated, so this proves the Session's re-login.
		if _, err := rig.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge after m0001: %v", err)
		}
		comps = componentNames(t, rig.admin, baselineRealm)
		for name := range comps {
			if name == "rsa-generated" || strings.HasPrefix(name, "fallback-") {
				t.Errorf("key provider %s present after install", name)
			}
		}
		installed = viewSigning(t, rig.admin, leafHTTP, env.KeycloakURL(), baselineRealm)
		// Keycloak reads back no kid in a component's config, so the kid is
		// the one the api recorded, and GET /keys must list only it.
		kid, rhash, _ := rig.record(t)
		if !slices.Equal(installed.kids, []string{kid}) || !strings.HasPrefix(kid, signingkey.KidPrefix) {
			t.Fatalf("enabled RS256 kids %v, want only the recorded %s", installed.kids, kid)
		}
		if !bytes.Equal(installed.cert, blk.Bytes) {
			t.Error("the active RS256 key's certificate is not the minted one: the key is not ACTIVE")
		}
		if len(installed.desc) != 1 || !bytes.Equal(installed.desc[0], blk.Bytes) {
			t.Errorf("the SAML descriptor has %d signing certificates, want exactly the minted one", len(installed.desc))
		}
		if installed.jwkN(kid) == "" {
			t.Errorf("the JWKS does not list %s", kid)
		}
		sum := sha256.Sum256(blk.Bytes)
		if rhash != hex.EncodeToString(sum[:]) {
			t.Errorf("record %s %s, want the certificate's hash", kid, rhash)
		}
		if a := rig.keeper.Alerts(t.Context(), time.Now()); len(a) != 0 {
			t.Errorf("alerts %+v after install", a)
		}
	})

	t.Run("TC-1033-29 export and import keep the key", func(t *testing.T) {
		if installed.cert == nil || len(installed.kids) != 1 {
			t.Skip("TC-1033-27 did not install a key")
		}
		// The running server caches the realms it serves, so the export is
		// imported as a realm new to it, which it reads from the database.
		const copyName = "tc1033-imported"
		dir := filepath.Join(env.root, "tc1033-export")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		kcCommand(t, env, "export of the realm", "export", "--optimized", "--dir", dir, "--realm", baselineRealm, "--users", "realm_file")
		b, err := os.ReadFile(filepath.Join(dir, baselineRealm+"-realm.json"))
		if err != nil {
			t.Fatal(err)
		}
		var realm map[string]any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&realm); err != nil {
			t.Fatal(err)
		}
		realm = stripIDs(realm).(map[string]any)
		realm["realm"] = copyName
		out, err := json.Marshal(realm)
		if err != nil {
			t.Fatal(err)
		}
		importDir := filepath.Join(env.root, "tc1033-import")
		if err := os.MkdirAll(importDir, 0o700); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(importDir, copyName+"-realm.json")
		if err := os.WriteFile(file, out, 0o600); err != nil {
			t.Fatal(err)
		}
		clear(out)
		clear(b)
		kcCommand(t, env, "import of the exported realm", "import", "--optimized", "--file", file)

		// The imported realm, with the record restored beside it.
		restored := &memSettings{m: map[string]string{signingkey.RecordKey: rig.settings.m[signingkey.RecordKey]}}
		cp := newSigningRig(t, env, client, copyName, restored)
		if _, err := cp.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge on the imported realm: %v", err)
		}
		got := viewSigning(t, cp.admin, leafHTTP, env.KeycloakURL(), copyName)
		kid := installed.kids[0]
		if !slices.Equal(got.kids, installed.kids) || !bytes.Equal(got.cert, installed.cert) || got.jwkN(kid) != installed.jwkN(kid) {
			t.Errorf("after export and import: kids %v, certificate equal %v, JWKS n equal %v; want all unchanged",
				got.kids, bytes.Equal(got.cert, installed.cert), got.jwkN(kid) == installed.jwkN(kid))
		}
		if a := cp.keeper.Alerts(t.Context(), time.Now()); len(a) != 0 {
			t.Errorf("alerts %+v after export and import", a)
		}
	})

	t.Run("TC-1033-30 a forced missing key raises the alert", func(t *testing.T) {
		comps := componentNames(t, rig.admin, baselineRealm)
		if _, ok := comps[signingkey.ComponentName]; !ok {
			t.Skip("TC-1033-27 did not install a key")
		}
		var list []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if _, err := rig.admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm+"/components?type="+
			url.QueryEscape(signingkey.KeyProviderType), nil, &list); err != nil {
			t.Fatal(err)
		}
		for _, c := range list {
			if c.Name == signingkey.ComponentName {
				if _, err := rig.admin.Admin(t.Context(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/components/"+url.PathEscape(c.ID), nil, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
		rig.admin.reset()
		// Converge's own run may fail its read-back: Keycloak makes a
		// fallback RS256 key again for each new token. Either way it
		// raises the alert and writes no key component.
		_, runErr := rig.conv.Run(t.Context())
		t.Logf("TC-1033-30: converge with the key deleted: %v", runErr)
		if w := keyWrites(rig.admin.reset()); len(w) != 0 {
			t.Errorf("converge wrote key components %v", w)
		}
		a := rig.keeper.Alerts(t.Context(), time.Now())
		const text = "The sign-in signing key changed. Network devices that use Rasputin sign-in will refuse it until their settings are updated."
		if len(a) != 1 || a[0].ID != signingkey.AlertID || a[0].Severity != proto.AlertCrit || a[0].Title != text || a[0].Detail != text {
			t.Errorf("alerts %+v, want the critical signing-key alert", a)
		}
		if _, ok := componentNames(t, rig.admin, baselineRealm)[signingkey.ComponentName]; ok {
			t.Error("the deleted key came back")
		}
	})
}

// stripIDs removes every id and containerId from an export, so it imports
// as a realm of its own beside the one it was exported from, as the
// baseline (which carries none) does.
func stripIDs(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if k == "id" || k == "containerId" || k == "_id" {
				continue
			}
			out[k] = stripIDs(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = stripIDs(e)
		}
		return out
	}
	return v
}
