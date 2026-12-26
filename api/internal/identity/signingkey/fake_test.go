package signingkey

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

const (
	testRealm = "rasputin"
	base      = "/admin/realms/rasputin"
	compsPath = base + "/components?type=org.keycloak.keys.KeyProvider"
)

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// fcomp is one key provider component.
type fcomp struct {
	id, name, providerID string
	cfg                  map[string][]string
}

func (c *fcomp) first(k string) string {
	if v := c.cfg[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// fclient is one client; secret is never meant to be read.
type fclient struct{ ClientID, Name, Protocol, Secret string }

type call struct {
	method, path string
	in           any
}

// fakeKC is the Admin API over one realm's key providers and clients. GET
// /keys is derived from the components as Keycloak derives it: each RS256
// provider is one SIG key, ACTIVE while enabled and active, PASSIVE while
// enabled only, DISABLED otherwise. A component read masks the private key.
type fakeKC struct {
	mu      sync.Mutex
	comps   []*fcomp
	clients []fclient
	calls   []call
	fail    map[string]error // "METHOD path"
	// lock, when set, is the realm lock; calls made without it are counted.
	lock     *sync.Mutex
	unlocked int
	n        int
	// attrs is the realm's attributes, which the migrations runner reads
	// and writes.
	attrs map[string]json.RawMessage
	// ids, while not empty, name the next components a POST creates.
	ids []string
	// noLocation answers a component POST with no Location.
	noLocation bool
	// hook, when set, runs at the start of each call, under f.mu.
	hook func(f *fakeKC, method, path string)
}

func (f *fakeKC) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	if f.lock != nil && f.lock.TryLock() {
		f.lock.Unlock()
		f.mu.Lock()
		f.unlocked++
		f.mu.Unlock()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := method + " " + path
	f.calls = append(f.calls, call{method, path, in})
	if f.hook != nil {
		f.hook(f, method, path)
	}
	if err := f.fail[key]; err != nil {
		return idclient.Response{}, err
	}
	rt := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, out)
	}
	switch {
	case method == http.MethodGet && path == base:
		return idclient.Response{Status: 200}, rt(map[string]any{"id": "realm-uuid-1", "realm": testRealm, "attributes": f.attrs})
	case method == http.MethodPut && path == base:
		var body struct {
			Attributes map[string]json.RawMessage `json:"attributes"`
		}
		b, _ := json.Marshal(in)
		if err := json.Unmarshal(b, &body); err != nil {
			return idclient.Response{}, err
		}
		f.attrs = body.Attributes
		return idclient.Response{Status: 204}, nil
	// m0002 and m0003, which the runner applies after m0001: an email scope
	// with no mapper, and no flow to retire.
	case method == http.MethodGet && path == base+"/client-scopes":
		return idclient.Response{Status: 200}, rt([]map[string]string{{"id": "s-email", "name": "email"}})
	case method == http.MethodGet && strings.HasPrefix(path, base+"/client-scopes/"):
		return idclient.Response{Status: 200}, rt([]any{})
	case method == http.MethodPost && strings.HasPrefix(path, base+"/client-scopes"):
		return idclient.Response{Status: 201}, nil
	case method == http.MethodGet && path == base+"/authentication/flows":
		return idclient.Response{Status: 200}, rt([]any{})
	case method == http.MethodGet && path == base+"/keys":
		return idclient.Response{Status: 200}, rt(f.keys())
	case method == http.MethodGet && path == compsPath:
		var list []map[string]any
		for _, c := range f.comps {
			cfg := map[string][]string{}
			for k, v := range c.cfg {
				if !declared(c.providerID, k) {
					continue // Keycloak drops a key its provider does not declare
				}
				cfg[k] = v
			}
			if _, ok := cfg["privateKey"]; ok {
				cfg["privateKey"] = []string{maskedSecret}
			}
			list = append(list, map[string]any{"id": c.id, "name": c.name, "providerId": c.providerID,
				"providerType": KeyProviderType, "parentId": "realm-uuid-1", "config": cfg})
		}
		return idclient.Response{Status: 200}, rt(list)
	case method == http.MethodGet && path == base+"/clients":
		var list []map[string]any
		for _, c := range f.clients {
			list = append(list, map[string]any{"clientId": c.ClientID, "name": c.Name, "protocol": c.Protocol, "secret": c.Secret})
		}
		return idclient.Response{Status: 200}, rt(list)
	case method == http.MethodPost && path == base+"/components":
		b, err := json.Marshal(in)
		if err != nil {
			return idclient.Response{}, err
		}
		var rep struct {
			Name, ProviderID string
			Config           map[string][]string
		}
		if err := json.Unmarshal(b, &rep); err != nil {
			return idclient.Response{}, err
		}
		f.n++
		id := fmt.Sprintf("new-%d", f.n)
		if len(f.ids) > 0 {
			id, f.ids = f.ids[0], f.ids[1:]
		}
		f.comps = append(f.comps, &fcomp{id: id, name: rep.Name, providerID: rep.ProviderID, cfg: rep.Config})
		if f.noLocation {
			return idclient.Response{Status: 201}, nil
		}
		return idclient.Response{Status: 201, Location: "https://ci.local:8443" + base + "/components/" + id}, nil
	case method == http.MethodPut && strings.HasPrefix(path, base+"/components/"):
		id := strings.TrimPrefix(path, base+"/components/")
		b, _ := json.Marshal(in)
		var rep struct {
			Config map[string][]string `json:"config"`
		}
		if err := json.Unmarshal(b, &rep); err != nil {
			return idclient.Response{}, err
		}
		for _, c := range f.comps {
			if c.id == id {
				// Keycloak skips an undeclared key and keeps a masked secret;
				// a key the body leaves out keeps its value.
				for k, v := range rep.Config {
					if !declared(c.providerID, k) || (len(v) == 1 && v[0] == maskedSecret) {
						continue
					}
					c.cfg[k] = v
				}
				return idclient.Response{Status: 204}, nil
			}
		}
		return idclient.Response{}, &idclient.Error{Op: "admin", Path: path, Kind: idclient.ErrNotFound}
	case method == http.MethodDelete && strings.HasPrefix(path, base+"/components/"):
		id := strings.TrimPrefix(path, base+"/components/")
		f.comps = slices.DeleteFunc(f.comps, func(c *fcomp) bool { return c.id == id })
		return idclient.Response{Status: 204}, nil
	}
	return idclient.Response{}, errors.New("fakeKC: unexpected " + key)
}

// maskedSecret is the value Keycloak reads back for a secret.
const maskedSecret = "**********"

// declared reports whether a provider declares the config key k. Keycloak
// 26.8.2's component read-back drops every key its provider does not
// declare, and its update skips them (StripSecretsUtils.stripComponentConfigMap,
// RepresentationToModel.updateComponent). The rsa provider declares neither
// kid nor keyUse, though it signs with the kid it was created with
// (AbstractRsaKeyProvider); rsa-generated declares no key material either.
func declared(providerID, k string) bool {
	switch k {
	case "priority", "enabled", "active", "algorithm":
		return true
	case "privateKey", "certificate":
		return providerID == ProviderID
	case "keySize":
		return providerID == "rsa-generated"
	}
	return false
}

// keys is GET /keys over the components.
func (f *fakeKC) keys() keysRep {
	out := keysRep{Active: map[string]string{}}
	for _, c := range f.comps {
		alg, use := c.first("algorithm"), "SIG"
		switch c.providerID {
		case "rsa-enc-generated":
			alg, use = "RSA-OAEP", "ENC"
		case "hmac-generated":
			alg = "HS512"
		case "aes-generated":
			alg = "AES"
		}
		status := "DISABLED"
		if c.first("enabled") != "false" {
			status = "PASSIVE"
			if c.first("active") != "false" {
				status = "ACTIVE"
			}
		}
		cert := ""
		if blk, _ := pem.Decode([]byte(c.first("certificate"))); blk != nil {
			cert = base64.StdEncoding.EncodeToString(blk.Bytes)
		}
		kid := c.first("kid")
		if kid == "" {
			kid = c.id + "-kid"
		}
		if status == "ACTIVE" {
			if _, taken := out.Active[alg]; !taken {
				out.Active[alg] = kid
			}
		}
		out.Keys = append(out.Keys, keyRep{Kid: kid, Algorithm: alg, ProviderID: c.id, Status: status, Use: use, Certificate: cert})
	}
	return out
}

// writes are the calls that change something.
func (f *fakeKC) writes() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.method != http.MethodGet {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeKC) comp(name string) *fcomp {
	for _, c := range f.comps {
		if c.name == name {
			return c
		}
	}
	return nil
}

// memSettings is the settings store in memory.
type memSettings struct {
	mu     sync.Mutex
	m      map[string]string
	getErr error
	setErr error
	sets   int
	gets   int
	vals   []string // each successful Set's value, in order
}

func (s *memSettings) Get(_ context.Context, k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	return s.m[k], s.getErr
}

func (s *memSettings) Set(_ context.Context, k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setErr != nil {
		return s.setErr
	}
	s.sets++
	s.vals = append(s.vals, v)
	s.m[k] = v
	return nil
}

// the baseline's other key providers, which the Check ignores.
func otherProviders() []*fcomp {
	return []*fcomp{
		{id: "k-aes", name: "aes-generated", providerID: "aes-generated", cfg: map[string][]string{}},
		{id: "k-hmac", name: "hmac-generated-hs512", providerID: "hmac-generated", cfg: map[string][]string{}},
		{id: "k-enc", name: "rsa-enc-generated", providerID: "rsa-enc-generated", cfg: map[string][]string{}},
	}
}

// signingComp is a component holding m, as m0001 installs it.
func signingComp(id, name, providerID string, m Material) *fcomp {
	return &fcomp{id: id, name: name, providerID: providerID, cfg: map[string][]string{
		"priority": {"100"}, "enabled": {"true"}, "active": {"true"}, "algorithm": {"RS256"}, "keyUse": {"sig"},
		"kid": {m.Kid}, "certificate": {m.CertPEM}, "privateKey": {string(m.Key.Reveal())},
	}}
}

// fakeRestores is the ledger's newest identity restore.
type fakeRestores struct {
	mu    sync.Mutex
	id    string
	err   error
	calls int
}

func (f *fakeRestores) LatestRestore(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.id, f.err
}

func (f *fakeRestores) set(id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.id, f.err = id, err
}

// rig is a Keeper over a fakeKC holding our installed, recorded key.
type rig struct {
	kc       *fakeKC
	settings *memSettings
	restores *fakeRestores
	k        *Keeper
	rec      *logkittest.Recorder
	log      *slog.Logger
	lock     *sync.Mutex
	ours     Material
}

func mint(t *testing.T) Material {
	t.Helper()
	m, err := Mint(rand.Reader, testNow, testRealm)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// newRig is the realm after m0001 and a first Check: rasputin-signing the
// only RS256 key, recorded.
func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{ours: mint(t), lock: &sync.Mutex{}, restores: &fakeRestores{}}
	r.kc = &fakeKC{comps: append(otherProviders(), signingComp("k-ours", ComponentName, ProviderID, r.ours)), fail: map[string]error{}}
	r.settings = &memSettings{m: map[string]string{RecordKey: record{Kid: r.ours.Kid, CertSHA256: r.ours.CertSHA256}.encode()}}
	r.k = r.keeper(t)
	return r
}

// keeper is a fresh Keeper over the rig, as an api restart builds one.
func (r *rig) keeper(t *testing.T) *Keeper {
	t.Helper()
	log, rec := logkittest.New()
	r.rec, r.log = rec, log
	k, err := New(Deps{Admin: r.kc, Settings: r.settings, Restores: r.restores, Realm: testRealm, Lock: r.lock, Rand: rand.Reader,
		Now: func() time.Time { return testNow }, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (r *rig) record(t *testing.T) record {
	t.Helper()
	rec, st := parseRecord(r.settings.m[RecordKey])
	if st != recordOK {
		t.Fatalf("record %q is %s", r.settings.m[RecordKey], st)
	}
	return rec
}

func (r *rig) check(t *testing.T) {
	t.Helper()
	if err := r.k.Check(t.Context(), "job-c"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func (r *rig) alerted() bool { return len(r.k.Alerts(context.Background(), testNow)) > 0 }

// token is Confirm's current token.
func (r *rig) token(t *testing.T) string {
	t.Helper()
	c, err := r.k.Confirm(t.Context(), "")
	if err != nil || c == nil {
		t.Fatalf("Confirm = %v, %v", c, err)
	}
	return c.Token
}
