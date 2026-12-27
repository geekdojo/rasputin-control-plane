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
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// signingKeeper is a signing-key Keeper for a rig that is not about the
// signing key: real reads through admin, its logs discarded, so a rig's own
// log assertions see converge's records alone.
func signingKeeper(t *testing.T, admin signingkey.Admin, settings signingkey.Settings, realm string, lock *sync.Mutex) *signingkey.Keeper {
	t.Helper()
	k, err := signingkey.New(signingkey.Deps{Admin: admin, Settings: settings, Restores: identitystate.Restores{Ledger: openJobs(t)},
		Realm: realm, Lock: lock, Rand: strings.NewReader(""), Now: time.Now, Log: slog.New(slog.DiscardHandler)})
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
// the api's own session as rasputin-admin, as main wires them: the Keeper
// reads restores from ledger, and the runner's m0001 runs inside the
// Keeper's Reinstalled. posted is what m0001's wrapped apply last reported.
type signingRig struct {
	realm    string
	admin    *recordingAdmin
	settings *memSettings
	ledger   *jobs.Store
	keeper   *signingkey.Keeper
	conv     *converge.Converger
	runner   *migrations.Runner
	posted   []signingkey.Posted
}

func newSigningRig(t *testing.T, env *Env, client *idclient.Client, realm string, settings *memSettings) *signingRig {
	t.Helper()
	return newSigningRigOn(t, env, client, realm, settings, openJobs(t), env.log)
}

// newSigningRigOn is newSigningRig over ledger, logging to log.
func newSigningRigOn(t *testing.T, env *Env, client *idclient.Client, realm string, settings *memSettings, ledger *jobs.Store, log *slog.Logger) *signingRig {
	t.Helper()
	sess, err := idclient.NewSession(idclient.SessionConfig{Login: client, Admin: client, Realm: realm, ClientID: baselineAdminClient, Log: env.log})
	if err != nil {
		t.Fatal(err)
	}
	r := &signingRig{realm: realm, admin: &recordingAdmin{inner: sess}, settings: settings, ledger: ledger}
	lock := &sync.Mutex{}
	if r.keeper, err = signingkey.New(signingkey.Deps{Admin: r.admin, Settings: settings, Restores: identitystate.Restores{Ledger: ledger},
		Realm: realm, Lock: lock, Rand: env.h.cfg.Rand, Now: time.Now, Log: log}); err != nil {
		t.Fatal(err)
	}
	// keeper.Reinstalled, with what m0001's apply reported kept for the
	// test to compare with the realm.
	reinstalled := func(ctx context.Context, jobID string, apply func(context.Context) ([]signingkey.Posted, error)) error {
		return r.keeper.Reinstalled(ctx, jobID, func(ctx context.Context) ([]signingkey.Posted, error) {
			p, err := apply(ctx)
			r.posted = p
			return p, err
		})
	}
	all, err := migrations.Around(migrations.All, migrations.SigningKeyID, reinstalled)
	if err != nil {
		t.Fatal(err)
	}
	if r.runner, err = migrations.New(migrations.Deps{Admin: r.admin, Realm: realm, Lock: lock, All: all,
		Rand: env.h.cfg.Rand, Now: time.Now, Log: log}); err != nil {
		t.Fatal(err)
	}
	if r.conv, err = converge.New(converge.Deps{Admin: r.admin, Settings: settings, Realm: realm, Lock: lock,
		Inputs: func(context.Context) (converge.Inputs, error) {
			return converge.Inputs{InstallName: convergeInstallName, RedirectURIs: map[string][]string{}}, nil
		},
		Now: time.Now, Ready: func(context.Context) error { return nil }, SigningKey: r.keeper, Log: log}); err != nil {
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
	// TC-1033-29's rig outlives its subtest, so its ledger is opened here.
	ledger29 := openJobs(t)
	var installed signingView

	t.Run("TC-1033-27 install on the armed realm", func(t *testing.T) {
		ids, err := rig.runner.Run(t.Context())
		if err != nil || !slices.Equal(ids, []int{1, 2, 3}) {
			t.Fatalf("migrations = %v, %v; want m0001, m0002 and m0003 applied", ids, err)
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
		// The running server caches the realms it serves, so the original
		// realm is deleted through the Admin API, which evicts it, and the
		// export goes back in unchanged: the same name and every id intact.
		dir := filepath.Join(env.root, "tc1033-export")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		kcCommand(t, env, "export of the realm", "export", "--optimized", "--dir", dir, "--realm", baselineRealm, "--users", "realm_file")
		file := filepath.Join(dir, baselineRealm+"-realm.json")
		if _, err := os.Stat(file); err != nil {
			t.Fatal(err)
		}
		if _, err := rig.admin.Admin(t.Context(), http.MethodDelete, "/admin/realms/"+baselineRealm, nil, nil); err != nil {
			t.Fatalf("delete the original realm: %v", err)
		}
		kcCommand(t, env, "import of the exported realm", "import", "--optimized", "--file", file)

		// The imported realm, with the record restored beside it, on a fresh
		// Session: the old one's sign-in died with the deleted realm.
		restored := &memSettings{m: map[string]string{signingkey.RecordKey: rig.settings.m[signingkey.RecordKey]}}
		// The later subtests use this rig, so its ledger is the parent's,
		// which outlives this subtest (F-1033-44).
		cp := newSigningRigOn(t, env, client, baselineRealm, restored, ledger29, env.log)
		// The later subtests run on the imported realm, through this rig.
		rig = cp
		if _, err := cp.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge on the imported realm: %v", err)
		}
		got := viewSigning(t, cp.admin, leafHTTP, env.KeycloakURL(), baselineRealm)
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

	fallbackSubtests(t, &fallbackWorld{env: env, client: client, leafHTTP: leafHTTP, live: rig})
}

// ----- TC-1033-59 to -62: a fallback, then the retry ------------------------

// fallbackWorld is the realm the fallback subtests replace: live is the rig
// whose Session reaches it now, and baseFile the pre-update copy, the
// baseline exported before any migration ran.
type fallbackWorld struct {
	env      *Env
	client   *idclient.Client
	leafHTTP *http.Client
	live     *signingRig
	baseFile string
}

// fallbackRun is one trial's record and ledger, which outlive the realm as
// rasputin.db does, and the kid the trial recorded.
type fallbackRun struct {
	settings *memSettings
	ledger   *jobs.Store
	k1       string
	rec      *logkittest.Recorder
}

// replaceRealm deletes the realm through the Admin API, which evicts it from
// the server's cache, and imports file in its place, as TC-1033-29 does.
func (w *fallbackWorld) replaceRealm(t *testing.T, file string) {
	t.Helper()
	if _, err := w.live.admin.Admin(t.Context(), http.MethodDelete, "/admin/realms/"+baselineRealm, nil, nil); err != nil {
		t.Fatalf("delete the realm: %v", err)
	}
	kcCommand(t, w.env, "import of "+filepath.Base(filepath.Dir(file)), "import", "--optimized", "--file", file)
}

// export writes the realm to a directory of its own and returns the file.
func (w *fallbackWorld) export(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(w.env.root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	kcCommand(t, w.env, "export of the realm ("+name+")", "export", "--optimized", "--dir", dir, "--realm", baselineRealm, "--users", "realm_file")
	file := filepath.Join(dir, baselineRealm+"-realm.json")
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	return file
}

// rig is a rig over run's record and ledger on a fresh Session, logging to
// a new recorder.
func (w *fallbackWorld) rig(t *testing.T, run *fallbackRun) *signingRig {
	t.Helper()
	log, rec := logkittest.New()
	run.rec = rec
	w.live = newSigningRigOn(t, w.env, w.client, baselineRealm, run.settings, run.ledger, log)
	return w.live
}

// migrateAndConverge runs the migrations as jobID, wanting all three
// applied, and then converge.
func migrateAndConverge(t *testing.T, r *signingRig, jobID string) {
	t.Helper()
	ids, err := r.runner.RunJob(t.Context(), jobID)
	if err != nil || !slices.Equal(ids, []int{1, 2, 3}) {
		t.Fatalf("migrations = %v, %v; want m0001, m0002 and m0003 applied", ids, err)
	}
	if _, err := r.conv.Run(t.Context()); err != nil {
		t.Fatalf("converge: %v", err)
	}
}

// trial is steps 1 to 3 over a fresh ledger: a fresh realm from the
// pre-update copy, a trial that installs and records K1, and the fallback
// that puts the copy back. The caller opens ledger at the scope of the test
// that holds the run, since later subtests may reuse it (F-1033-44).
func (w *fallbackWorld) trial(t *testing.T, ledger *jobs.Store) *fallbackRun {
	t.Helper()
	w.replaceRealm(t, w.baseFile)
	run := &fallbackRun{settings: &memSettings{m: map[string]string{}}, ledger: ledger}
	r := w.rig(t, run)
	migrateAndConverge(t, r, "job-trial")
	run.k1, _, _ = r.record(t)
	if _, mismatch := recordMarks(t, run.settings); mismatch || run.k1 == "" {
		t.Fatalf("the trial's record %s", run.settings.m[signingkey.RecordKey])
	}
	w.replaceRealm(t, w.baseFile)
	return run
}

// recordRestore is step 4: the restored outcome the Monitor records.
func recordRestore(t *testing.T, run *fallbackRun, id string) string {
	t.Helper()
	spec, err := json.Marshal(osoutcome.Spec{Source: identitystate.RollbackKind, Outcome: "restored"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := run.ledger.RecordFinishedJob(t.Context(), &jobs.Job{ID: id, Kind: identitystate.RollbackKind, Spec: spec,
		Status: jobs.StatusSucceeded, CreatedBy: "system", CreatedAt: now, StartedAt: &now, FinishedAt: &now}); err != nil {
		t.Fatal(err)
	}
	return id
}

// recordMarks is the record's restore and mismatch mark.
func recordMarks(t *testing.T, settings *memSettings) (string, bool) {
	t.Helper()
	var rec struct {
		Restore  string `json:"restore"`
		Mismatch bool   `json:"mismatch"`
	}
	if err := json.Unmarshal([]byte(settings.m[signingkey.RecordKey]), &rec); err != nil {
		t.Fatalf("the record %q: %v", settings.m[signingkey.RecordKey], err)
	}
	return rec.Restore, rec.Mismatch
}

// withEvent is the records whose event is ev.
func withEvent(rec *logkittest.Recorder, ev string) []slog.Record {
	var out []slog.Record
	for _, r := range rec.Records() {
		if e, _ := logkittest.Attr(r, "event"); e == ev {
			out = append(out, r)
		}
	}
	return out
}

// wantSigningAlert wants exactly the critical signing-key alert and, when
// expected or active is set, the last identity.signing_key.changed to name it.
func wantSigningAlert(t *testing.T, r *signingRig, rec *logkittest.Recorder, expected, active string) {
	t.Helper()
	a := r.keeper.Alerts(t.Context(), time.Now())
	const text = "The sign-in signing key changed. Network devices that use Rasputin sign-in will refuse it until their settings are updated."
	if len(a) != 1 || a[0].ID != signingkey.AlertID || a[0].Severity != proto.AlertCrit || a[0].Title != text || a[0].Detail != text {
		t.Fatalf("alerts %+v, want the critical signing-key alert", a)
	}
	changed := withEvent(rec, "identity.signing_key.changed")
	if len(changed) == 0 {
		t.Fatalf("no identity.signing_key.changed line:\n%s", rec.Text())
	}
	last := changed[len(changed)-1]
	for f, want := range map[string]string{"expected_kid": expected, "active_kid": active} {
		if got, _ := logkittest.Attr(last, f); want != "" && got != want {
			t.Errorf("%s = %q, want %q", f, got, want)
		}
	}
}

// activeKey is the realm's ACTIVE RS256 signing key.
func activeKey(t *testing.T, admin signingkey.Admin) realmKey {
	t.Helper()
	var keys struct {
		Keys []realmKey `json:"keys"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm+"/keys", nil, &keys); err != nil {
		t.Fatal(err)
	}
	for _, k := range rs256(keys.Keys) {
		if k.Status == "ACTIVE" {
			return k
		}
	}
	t.Fatal("no ACTIVE RS256 key")
	return realmKey{}
}

// deleteSigning deletes rasputin-signing.
func deleteSigning(t *testing.T, admin signingkey.Admin) {
	t.Helper()
	var list []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm+"/components?type="+
		url.QueryEscape(signingkey.KeyProviderType), nil, &list); err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		if c.Name == signingkey.ComponentName {
			if _, err := admin.Admin(t.Context(), http.MethodDelete, "/admin/realms/"+baselineRealm+"/components/"+url.PathEscape(c.ID), nil, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// setMigrations writes rasputin.migrations=v into the realm's attributes.
func setMigrations(t *testing.T, admin signingkey.Admin, v string) {
	t.Helper()
	var realm struct {
		Attributes map[string]json.RawMessage `json:"attributes"`
	}
	if _, err := admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm, nil, &realm); err != nil {
		t.Fatal(err)
	}
	if realm.Attributes == nil {
		realm.Attributes = map[string]json.RawMessage{}
	}
	b, _ := json.Marshal(v)
	realm.Attributes[migrations.RecordAttr] = b
	if _, err := admin.Admin(t.Context(), http.MethodPut, "/admin/realms/"+baselineRealm, map[string]any{"attributes": realm.Attributes}, nil); err != nil {
		t.Fatal(err)
	}
}

func fallbackSubtests(t *testing.T, w *fallbackWorld) {
	// The pre-update copy: the baseline before any migration, exported as
	// the OS's copy holds it.
	if _, err := w.live.admin.Admin(t.Context(), http.MethodDelete, "/admin/realms/"+baselineRealm, nil, nil); err != nil {
		t.Fatalf("delete the realm: %v", err)
	}
	importBaseline(t, w.env)
	w.live = newSigningRig(t, w.env, w.client, baselineRealm, &memSettings{m: map[string]string{}})
	w.baseFile = w.export(t, "tc1033-fallback-copy")

	var (
		run59 *fallbackRun
		k2    string
	)
	// Each trial's ledger is opened here, at the parent's scope: TC-1033-60
	// reuses TC-1033-59's run, and every subtest leaves w.live to the next.
	ledger59, ledger61, ledger62 := openJobs(t), openJobs(t), openJobs(t)
	t.Run("TC-1033-59 a fallback and a retry record the minted key", func(t *testing.T) {
		run := w.trial(t, ledger59)
		restore := recordRestore(t, run, "os.identity_rollback-tc1033-59")
		r := w.rig(t, run)
		migrateAndConverge(t, r, "job-retry")
		kid, hash, _ := r.record(t)
		if kid == run.k1 {
			t.Fatalf("the retry's record still names the trial's %s:\n%s", kid, run.rec.Text())
		}
		active := activeKey(t, r.admin)
		if active.Kid != kid {
			t.Fatalf("the active key %s is not the recorded %s", active.Kid, kid)
		}
		// The real POST's Location names the component GET /keys reports.
		if len(r.posted) != 1 || r.posted[0].ID != active.ProviderID || r.posted[0].Kid != kid || r.posted[0].CertSHA256 != hash {
			t.Errorf("apply reported %+v; the realm's key is %s on component %s", r.posted, kid, active.ProviderID)
		}
		if got, mismatch := recordMarks(t, run.settings); got != restore || mismatch {
			t.Errorf("record restore %q mismatch %v, want %q and no mark", got, mismatch, restore)
		}
		if n := len(withEvent(run.rec, "identity.signing_key.rerecorded")); n != 1 {
			t.Errorf("%d rerecorded lines, want 1:\n%s", n, run.rec.Text())
		}
		if a := r.keeper.Alerts(t.Context(), time.Now()); len(a) != 0 {
			t.Errorf("alerts %+v after the retry", a)
		}
		view := viewSigning(t, r.admin, w.leafHTTP, w.env.KeycloakURL(), baselineRealm)
		var sig []string
		for _, k := range view.jwks {
			if k.Use == "sig" {
				sig = append(sig, k.Kid)
			}
		}
		if !slices.Equal(sig, []string{kid}) {
			t.Errorf("the JWKS signing keys are %v, want only %s", sig, kid)
		}
		if len(view.desc) != 1 {
			t.Fatalf("the SAML descriptor has %d signing certificates, want 1", len(view.desc))
		}
		if sum := sha256.Sum256(view.desc[0]); hex.EncodeToString(sum[:]) != hash {
			t.Error("the SAML descriptor's certificate is not the recorded one")
		}
		run59, k2 = run, kid
	})

	t.Run("TC-1033-60 a deletion, and a reset plus a deletion, still alert", func(t *testing.T) {
		if run59 == nil {
			t.Skip("TC-1033-59 did not re-record")
		}
		file := w.export(t, "tc1033-after-59")
		// 1. A deletion, with no new restore.
		deleteSigning(t, w.live.admin)
		_, runErr := w.live.conv.Run(t.Context())
		t.Logf("TC-1033-60: converge with the key deleted: %v", runErr)
		wantSigningAlert(t, w.live, run59.rec, k2, "")
		// 2. The realm as TC-1033-59 left it, its migration level reset to 0
		// and its key deleted.
		w.replaceRealm(t, file)
		r := w.rig(t, run59)
		setMigrations(t, r.admin, "0")
		deleteSigning(t, r.admin)
		migrateAndConverge(t, r, "job-reset")
		if k3 := activeKey(t, r.admin).Kid; k3 == k2 || !strings.HasPrefix(k3, signingkey.KidPrefix) {
			t.Errorf("m0001 did not mint a new key: active %s", k3)
		}
		if kid, _, _ := r.record(t); kid != k2 {
			t.Errorf("the record names %s, want %s", kid, k2)
		}
		if n := len(withEvent(run59.rec, "identity.signing_key.rerecorded")); n != 0 {
			t.Errorf("%d rerecorded lines, want none", n)
		}
		wantSigningAlert(t, r, run59.rec, k2, "")
	})

	t.Run("TC-1033-61 no restore job means no re-record", func(t *testing.T) {
		run := w.trial(t, ledger61)
		r := w.rig(t, run)
		migrateAndConverge(t, r, "job-retry")
		if kid, _, _ := r.record(t); kid != run.k1 {
			t.Errorf("the record names %s, want the trial's %s", kid, run.k1)
		}
		wantSigningAlert(t, r, run.rec, run.k1, "")
	})

	t.Run("TC-1033-62 a key planted before the retry is not adopted", func(t *testing.T) {
		run := w.trial(t, ledger62)
		recordRestore(t, run, "os.identity_rollback-tc1033-62")
		r := w.rig(t, run)
		var realm struct {
			ID string `json:"id"`
		}
		if _, err := r.admin.Admin(t.Context(), http.MethodGet, "/admin/realms/"+baselineRealm, nil, &realm); err != nil {
			t.Fatal(err)
		}
		planted, err := signingkey.Mint(w.env.h.cfg.Rand, time.Now(), baselineRealm)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.admin.Admin(t.Context(), http.MethodPost, "/admin/realms/"+baselineRealm+"/components", planted.Component(realm.ID), nil)
		planted.Destroy()
		if err != nil {
			t.Fatalf("plant a key: %v", err)
		}
		r.admin.reset()
		ids, err := r.runner.RunJob(t.Context(), "job-retry")
		if err != nil || !slices.Equal(ids, []int{1, 2, 3}) {
			t.Fatalf("migrations = %v, %v", ids, err)
		}
		for _, c := range r.admin.reset() {
			if c == http.MethodPost+" /admin/realms/"+baselineRealm+"/components" {
				t.Errorf("m0001 POSTed a component: %s", c)
			}
		}
		if _, err := r.conv.Run(t.Context()); err != nil {
			t.Fatalf("converge: %v", err)
		}
		if kid, _, _ := r.record(t); kid != run.k1 {
			t.Errorf("the record names %s, want the trial's %s", kid, run.k1)
		}
		if n := len(withEvent(run.rec, "identity.signing_key.rerecorded")); n != 0 {
			t.Errorf("%d rerecorded lines, want none", n)
		}
		wantSigningAlert(t, r, run.rec, run.k1, planted.Kid)
	})
}
