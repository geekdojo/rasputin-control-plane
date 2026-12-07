package aliastune

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storepolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstoretest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The tune against the real pinned store (geekdojo/geekdojo-brain#1173),
// bootstrapped with the production role set and the author, as the image's
// init.json makes it, with the tune's policy and role added as the author,
// as the store provisioner adds them. The switch is the harness's
// (docs/testing-secret-store.md): CI's backend job sets both variables.

const (
	binEnv    = "RASPUTIN_SECRETSTORE_BIN"
	switchEnv = "RASPUTIN_SECRETSTORE_FUNCTIONAL"
	// inspector reads the mount's tune and looks tokens up, so the test
	// compares without a root token.
	inspector = "test-tune-inspector"
)

var inspectorPolicy = []byte(`path "sys/mounts/*" { capabilities = ["read"] }
path "auth/token/lookup" { capabilities = ["update"] }
`)

// realStore is a started store and what the tests drive it with.
type realStore struct {
	s    *secretstoretest.Store
	http *http.Client // presents the inspector's leaf
}

// startStore starts the store with the production roles, the author
// admitting the provisioner's leaf, and the inspector; with tuneRole, the
// author then adds the tune's policy and role, and the app-keys policy and
// role. audit turns on the file audit device.
func startStore(t *testing.T, audit, tuneRole bool) (realStore, bool) {
	t.Helper()
	bin := os.Getenv(binEnv)
	if bin == "" {
		functest.SkipOrFail(t, switchEnv, "%s is not set, so there is no secret store binary to run", binEnv)
		return realStore{}, false
	}
	if _, err := os.Stat(bin); err != nil {
		functest.SkipOrFail(t, switchEnv, "%s=%s: no secret store binary there: %v", binEnv, bin, err)
		return realStore{}, false
	}
	hlog, _ := logkittest.New()
	h, err := secretstoretest.New(secretstoretest.Config{
		BinaryPath: bin, TempParent: t.TempDir(), Now: time.Now, Rand: rand.Reader, Audit: audit,
		Logger: slog.New(slog.NewMultiHandler(hlog.Handler(), slog.NewTextHandler(t.Output(), nil))),
	})
	if err != nil {
		t.Fatal(err)
	}
	pol := func(name string) []byte {
		b, err := storepolicy.Text(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	role := func(name string, text []byte) secretstoretest.Role {
		return secretstoretest.Role{Name: name, Policy: name, PolicyText: text}
	}
	author := role(storepolicy.AuthorPolicy, pol(storepolicy.AuthorPolicy))
	author.CommonName = "rasputin-provisioner"
	s, err := h.StartWith(t.Context(), secretstoretest.Bootstrap{
		Mount: storepolicy.Mount,
		Roles: []secretstoretest.Role{
			role(storepolicy.APIPolicy, pol(storepolicy.APIPolicy)),
			role(storepolicy.SealRotatePolicy, pol(storepolicy.SealRotatePolicy)),
			role(storepolicy.ProvisionerPolicy, pol(storepolicy.ProvisionerPolicy)),
			author,
			role(inspector, inspectorPolicy),
		},
		Policies: []secretstoretest.Policy{{Name: storepolicy.BindablePolicy, Text: pol(storepolicy.BindablePolicy)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(context.Background()); err != nil {
			t.Errorf("cleanup Close: %v", err)
		}
	})
	tc, err := s.ClientTLSFor(inspector)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	t.Cleanup(c.CloseIdleConnections)
	rs := realStore{s: s, http: c}
	if tuneRole {
		authTok, err := s.Login(t.Context(), "rasputin-provisioner", storepolicy.AuthorPolicy)
		if err != nil {
			t.Fatal(err)
		}
		auth := string(authTok.Reveal())
		for _, name := range []string{storepolicy.CertTunePolicy, storepolicy.AppKeysPolicy} {
			rs.want(t, auth, http.MethodPut, "sys/policies/acl/"+name, map[string]string{"policy": string(pol(name))}, http.StatusNoContent)
			rs.want(t, auth, http.MethodPost, "auth/cert/certs/"+name, map[string]any{
				"certificate": string(s.StoreCA().CertPEM), "allowed_common_names": name, "token_policies": name,
				"token_no_default_policy": "true", "token_ttl": "1h",
			}, http.StatusNoContent)
		}
	}
	return rs, true
}

// call makes one request with token and returns the status and body.
// Neither is logged.
func (rs realStore) call(t *testing.T, c *http.Client, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, rs.s.URL()+"/v1/"+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

func (rs realStore) want(t *testing.T, token, method, path string, body any, want int) []byte {
	t.Helper()
	code, b := rs.call(t, rs.http, token, method, path, body)
	if code != want {
		t.Fatalf("%s %s = %d, want %d", method, path, code, want)
	}
	return b
}

// alias reads the cert mount's case_sensitive_alias as the inspector:
// present reports whether the key is in the answer at all.
func (rs realStore) alias(t *testing.T) (value, present bool) {
	t.Helper()
	tok, err := rs.s.Login(t.Context(), inspector, inspector)
	if err != nil {
		t.Fatal(err)
	}
	b := rs.want(t, string(tok.Reveal()), http.MethodGet, "sys/mounts/auth/cert/tune", nil, http.StatusOK)
	var v struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	raw, ok := v.Data["case_sensitive_alias"]
	return ok && string(raw) == "true", ok
}

// login is one cert login with a leaf of CommonName cn against role: the
// entity id and the token's policies.
func (rs realStore) login(t *testing.T, cn, role string) (entity string, policies []string) {
	t.Helper()
	tc, err := rs.s.ClientTLSFor(cn)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	defer c.CloseIdleConnections()
	code, b := rs.call(t, c, "", http.MethodPost, "auth/cert/login", map[string]string{"name": role})
	var v struct {
		Auth struct {
			EntityID      string   `json:"entity_id"`
			TokenPolicies []string `json:"token_policies"`
		} `json:"auth"`
	}
	if code != http.StatusOK || json.Unmarshal(b, &v) != nil || v.Auth.EntityID == "" {
		t.Fatalf("login as %s with leaf %s = %d", role, cn, code)
	}
	return v.Auth.EntityID, v.Auth.TokenPolicies
}

// tuneClient is the production client presenting the tune leaf.
func (rs realStore) tuneClient(t *testing.T) *secretstore.Client {
	t.Helper()
	tc, err := rs.s.ClientTLSFor(Role)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(rs.s.URL())
	if err != nil {
		t.Fatal(err)
	}
	c, err := secretstore.New(secretstore.Config{Addr: u, TLS: tc, CallTimeout: 10 * time.Second, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

// runReal runs the real workflow's step over the real client.
func runReal(t *testing.T, c *secretstore.Client) (json.RawMessage, *logkittest.Recorder, error) {
	t.Helper()
	log, rec := logkittest.New()
	wf, err := Workflow(Deps{Login: c, Tuner: c, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := wf.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "job-fn-1173", Log: func(string, string) {}})
	return raw, rec, err
}

func changedOf(t *testing.T, raw json.RawMessage) bool {
	t.Helper()
	var r result
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("result %s: %v", raw, err)
	}
	return r.Changed
}

// tuneUpdates counts the audit log's request entries that update the cert
// mount's tune.
func tuneUpdates(t *testing.T, path string) int {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	n := 0
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for sc.Scan() {
		var e struct {
			Type    string `json:"type"`
			Request struct {
				Operation string `json:"operation"`
				Path      string `json:"path"`
			} `json:"request"`
		}
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("an audit line is not JSON: %v", err)
		}
		if e.Type == "request" && e.Request.Operation == "update" && e.Request.Path == "sys/mounts/auth/cert/tune" {
			n++
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}

// existingLogins are every cert login the store had before the tune: the
// role, and the leaf CommonName that logs in through it.
var existingLogins = []struct{ role, cn string }{
	{storepolicy.APIPolicy, storepolicy.APIPolicy},
	{storepolicy.SealRotatePolicy, storepolicy.SealRotatePolicy},
	{storepolicy.ProvisionerPolicy, storepolicy.ProvisionerPolicy},
	{storepolicy.AuthorPolicy, "rasputin-provisioner"},
	{storepolicy.AppKeysPolicy, storepolicy.AppKeysPolicy},
}

// TC-1173-17, TC-1173-18 and TC-1173-20 on one store: the tune sets the flag
// and a second run writes nothing; every existing login keeps its entity
// and policies; and after a restart the flag still reads true and a run
// changes nothing.
func TestTune_AgainstTheRealStore(t *testing.T) {
	rs, ok := startStore(t, true, true)
	if !ok {
		return
	}
	type ident struct {
		entity   string
		policies []string
	}
	before := map[string]ident{}
	for _, l := range existingLogins {
		e, p := rs.login(t, l.cn, l.role)
		before[l.role] = ident{e, p}
	}
	v, present := rs.alias(t)
	t.Logf("the fresh store's cert mount: case_sensitive_alias present=%t value=%t", present, v)
	if v {
		t.Fatal("the fresh store already reads case_sensitive_alias=true")
	}
	if n := tuneUpdates(t, rs.s.AuditPath()); n != 0 {
		t.Fatalf("%d tune updates audited before the job ran", n)
	}
	c := rs.tuneClient(t)

	t.Run("TC-1173-17 tune, then a no-op", func(t *testing.T) {
		raw, rec, err := runReal(t, c)
		if err != nil || !changedOf(t, raw) {
			t.Fatalf("first run = %s, %v; want changed true:\n%s", raw, err, rec.Text())
		}
		if v, present := rs.alias(t); !v || !present {
			t.Fatalf("after the tune the mount reads case_sensitive_alias=%t (present %t), want true", v, present)
		}
		if n := tuneUpdates(t, rs.s.AuditPath()); n != 1 {
			t.Fatalf("%d tune updates audited after the first run, want 1", n)
		}
		raw, rec, err = runReal(t, c)
		if err != nil || changedOf(t, raw) {
			t.Fatalf("second run = %s, %v; want changed false:\n%s", raw, err, rec.Text())
		}
		if n := tuneUpdates(t, rs.s.AuditPath()); n != 1 {
			t.Errorf("%d tune updates audited after the second run, want still 1", n)
		}
	})

	t.Run("TC-1173-18 every existing login survives", func(t *testing.T) {
		for _, l := range existingLogins {
			e, p := rs.login(t, l.cn, l.role)
			if b := before[l.role]; e != b.entity || !slices.Equal(p, b.policies) {
				t.Errorf("%s (leaf %s): entity %s policies %v after the tune, want %s %v", l.role, l.cn, e, p, b.entity, b.policies)
			}
		}
	})

	t.Run("TC-1173-20 survives a store restart", func(t *testing.T) {
		if err := rs.s.Stop(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := rs.s.Restart(t.Context()); err != nil { // the static seal unseals it
			t.Fatal(err)
		}
		if v, _ := rs.alias(t); !v {
			t.Fatal("after the restart the mount no longer reads case_sensitive_alias=true")
		}
		c.CloseIdleConnections()
		raw, rec, err := runReal(t, c)
		if err != nil || changedOf(t, raw) {
			t.Fatalf("run after the restart = %s, %v; want changed false:\n%s", raw, err, rec.Text())
		}
	})
}

// TC-1173-21: with no rasputin-app-cert-tune role the job fails at
// step=login with the refused-sign-in sentence, and the mount is untouched.
func TestTune_RoleAbsent_AgainstTheRealStore(t *testing.T) {
	rs, ok := startStore(t, false, false)
	if !ok {
		return
	}
	raw, rec, err := runReal(t, rs.tuneClient(t))
	if err == nil || err.Error() != errLoginRefused.Error() || raw != nil {
		t.Fatalf("run = %s, %v; want the refused sign-in sentence", raw, err)
	}
	var steps []string
	for _, r := range rec.AtLevel(slog.LevelError) {
		if ev, _ := logkittest.Attr(r, "event"); ev == "secretstore.cert_alias_tune_failed" {
			s, _ := logkittest.Attr(r, "step")
			steps = append(steps, s)
		}
	}
	if !slices.Equal(steps, []string{"login"}) {
		t.Errorf("failure records at steps %v, want [login]:\n%s", steps, rec.Text())
	}
	if v, _ := rs.alias(t); v {
		t.Error("the mount reads case_sensitive_alias=true with no tune role")
	}
}
