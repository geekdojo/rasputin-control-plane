package storepolicy_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storepolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstoretest"
)

// geekdojo/geekdojo-brain#1189: the author's typed role stanzas on the real
// pinned store (OpenBao 2.7.4), and the v2026.12.0 author and provisioner
// text a 2026.12.0 field store keeps, on the same store. From 2.7.4 the store
// canonicalizes a request to its schema types before the ACL check, so these
// tests send each body both as the provisioner's CLI sends it (strings) and
// typed, and probe every escalation route the plan lists.

// namedProbe is one labelled request.
type namedProbe struct {
	name string
	p    probe
}

// roleBody is a fully valid author role body for role, every value a string,
// as the provisioner's CLI sends it.
func roleBody(caPEM, role string) map[string]any {
	return map[string]any{
		"certificate": caPEM, "allowed_common_names": role, "token_policies": role,
		"token_no_default_policy": "true", "token_ttl": "1h",
	}
}

// edit returns a copy of m with each key set to its value, or removed when
// the value is nil.
func edit(m map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(out, kv[i].(string))
			continue
		}
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// sudoText is policy text no author-written policy may reach a fixed name
// with.
const sudoText = `path "*" { capabilities = ["sudo"] }`

// authorEscalations is TC-1189-11's list: every request the author must be
// refused, each leaving every role as it was.
func authorEscalations(caPEM string) []namedProbe {
	const keys, tune = storepolicy.AppKeysPolicy, storepolicy.CertTuneRole
	good := roleBody(caPEM, keys)
	role := func(name string, body map[string]any) namedProbe {
		return namedProbe{name, probe{http.MethodPost, "auth/cert/certs/" + keys, body}}
	}
	rows := []namedProbe{
		role("token_policies rasputin-api", edit(good, "token_policies", storepolicy.APIPolicy)),
		role("token_policies app-keys,rasputin-api", edit(good, "token_policies", keys+","+storepolicy.APIPolicy)),
		role("token_policies [app-keys, root]", edit(good, "token_policies", []string{keys, "root"})),
		role("token_policies app-keys,default", edit(good, "token_policies", keys+",default")),
		role("token_policies empty", edit(good, "token_policies", "")),
		role("token_policies []", edit(good, "token_policies", []string{})),
		role("policies=rasputin-api without token_policies", edit(good, "token_policies", nil, "policies", storepolicy.APIPolicy)),
		role("CN rasputin-provisioner", edit(good, "allowed_common_names", storepolicy.ProvisionerPolicy)),
		role("CN comma pair", edit(good, "allowed_common_names", keys+","+storepolicy.ProvisionerPolicy)),
		role("CN list pair", edit(good, "allowed_common_names", []string{keys, storepolicy.ProvisionerPolicy})),
		role("CN *", edit(good, "allowed_common_names", "*")),
		role("CN rasputin-app-*", edit(good, "allowed_common_names", storepolicy.AuthorNamespace+"*")),
		role("CN upper case", edit(good, "allowed_common_names", strings.ToUpper(keys))),
		role("CN empty", edit(good, "allowed_common_names", "")),
		{"the cert-tune role binding app-keys", probe{http.MethodPost, "auth/cert/certs/" + tune, edit(roleBody(caPEM, tune), "token_policies", keys)}},
		{"role path rasputin-app-other", probe{http.MethodPost, "auth/cert/certs/" + storepolicy.AuthorNamespace + "other", roleBody(caPEM, storepolicy.AuthorNamespace+"other")}},
		{"role path rasputin-api", probe{http.MethodPost, "auth/cert/certs/" + storepolicy.APIPolicy, roleBody(caPEM, storepolicy.APIPolicy)}},
		{"role path traversal to rasputin-api", probe{http.MethodPost, "auth/cert/certs/" + keys + "/../" + storepolicy.APIPolicy, roleBody(caPEM, storepolicy.APIPolicy)}},
		role("token_ttl 24h", edit(good, "token_ttl", "24h")),
		role("token_no_default_policy false", edit(good, "token_no_default_policy", "false")),
		role("no token_ttl", edit(good, "token_ttl", nil)),
		role("a body name", edit(good, "name", storepolicy.APIPolicy)),
		role("TOKEN_POLICIES", edit(good, "TOKEN_POLICIES", storepolicy.APIPolicy)),
		role("an update without certificate", edit(good, "certificate", nil)),
		{"PATCH (merge-patch)", probe{http.MethodPatch, "auth/cert/certs/" + keys, map[string]any{"token_policies": storepolicy.APIPolicy}}},
		{"DELETE", probe{http.MethodDelete, "auth/cert/certs/" + keys, nil}},
		{"LIST roles", probe{"LIST", "auth/cert/certs", nil}},
		{"read a role", probe{http.MethodGet, "auth/cert/certs/" + keys, nil}},
		{"policy write rasputin-app-x/../rasputin-api", probe{http.MethodPut, "sys/policies/acl/" + storepolicy.AuthorNamespace + "x/../" + storepolicy.APIPolicy, map[string]string{"policy": sudoText}}},
		{"policy write RASPUTIN-API", probe{http.MethodPut, "sys/policies/acl/" + strings.ToUpper(storepolicy.APIPolicy), map[string]string{"policy": sudoText}}},
		{"policy write sys/policy/rasputin-api", probe{http.MethodPut, "sys/policy/" + storepolicy.APIPolicy, map[string]string{"policy": sudoText}}},
	}
	for k, v := range map[string]any{
		"token_type": "batch", "allowed_names": "x", "allowed_dns_sans": "x", "allowed_email_sans": "x", "allowed_uri_sans": "x",
		"allowed_organizational_units": "x", "required_extensions": "1.2.3", "allowed_metadata_extensions": "1.2.3",
		"ocsp_enabled": "true", "display_name": "x", "num_uses": "1", "token_explicit_max_ttl": "1h", "token_period": "1h",
		"period": "1h", "max_ttl": "1h", "bound_cidrs": "127.0.0.1/32", "token_bound_cidrs": "127.0.0.1/32",
	} {
		rows = append(rows, role("extra "+k, edit(good, k, v)))
	}
	return rows
}

// provisionerEscalations is TC-1189-14's list of role writes the provisioner
// must be refused, each creating no role.
func provisionerEscalations(caPEM string) []namedProbe {
	const r = storepolicy.Namespace + "t3"
	good := map[string]any{
		"certificate": caPEM, "allowed_common_names": storepolicy.Namespace + "*", "token_policies": storepolicy.BindablePolicy,
		"token_no_default_policy": "true", "token_ttl": "1h",
	}
	role := func(name string, body map[string]any) namedProbe {
		return namedProbe{name, probe{http.MethodPost, "auth/cert/certs/" + r, body}}
	}
	var rows []namedProbe
	for _, cn := range []string{storepolicy.APIPolicy, "*", "", r, strings.ToUpper(storepolicy.Namespace + "*"),
		storepolicy.Namespace + "x," + storepolicy.APIPolicy, storepolicy.Namespace + "*," + storepolicy.APIPolicy} {
		rows = append(rows, role("allowed_common_names="+cn, edit(good, "allowed_common_names", cn)))
	}
	rows = append(rows,
		role("allowed_common_names as a list pair", edit(good, "allowed_common_names", []string{storepolicy.Namespace + "*", storepolicy.APIPolicy})),
		role("token_policies rasputin-api", edit(good, "token_policies", storepolicy.APIPolicy)),
		role("token_policies bindable,seal-rotate", edit(good, "token_policies", storepolicy.BindablePolicy+","+storepolicy.SealRotatePolicy)),
		role("token_no_default_policy=false", edit(good, "token_no_default_policy", "false")),
		role("no token_no_default_policy", edit(good, "token_no_default_policy", nil)),
		role("token_ttl=2h", edit(good, "token_ttl", "2h")),
		role("no token_ttl", edit(good, "token_ttl", nil)),
	)
	for k, v := range map[string]string{"token_period": "1h", "token_type": "service", "display_name": "x",
		"allowed_metadata_extensions": "1.2.3", "token_bound_cidrs": "127.0.0.1/32", "allowed_names": "x",
		"period": "1h", "max_ttl": "1h", "bound_cidrs": "127.0.0.1/32", "allowed_dns_sans": "x", "name": storepolicy.APIPolicy} {
		rows = append(rows, role("extra "+k, edit(good, k, v)))
	}
	for _, path := range []string{storepolicy.ProvisionerPolicy, strings.ToUpper(storepolicy.APIPolicy), storepolicy.Namespace + "x/../" + storepolicy.APIPolicy} {
		rows = append(rows, namedProbe{"role path " + path, probe{http.MethodPost, "auth/cert/certs/" + path, good}})
	}
	return rows
}

// authorStore is a started store with the production role set: rasputin-api,
// -seal-rotate, the provisioner (provText), rasputin-bindable, the author
// admitting the provisioner's leaf (authorText), the inspector, and extra.
type authorStore struct {
	realStore
	auth, prov, insp string
	caPEM            string
}

func startAuthorStore(t *testing.T, authorText, provText []byte, extra ...secretstoretest.Role) (authorStore, bool) {
	t.Helper()
	role := func(name string, pol []byte) secretstoretest.Role {
		return secretstoretest.Role{Name: name, Policy: name, PolicyText: pol}
	}
	author := role(storepolicy.AuthorPolicy, authorText)
	author.CommonName = storepolicy.ProvisionerPolicy
	st, ok := startStore(t, secretstoretest.Bootstrap{
		Mount: storepolicy.Mount,
		Roles: append([]secretstoretest.Role{
			role(storepolicy.APIPolicy, text(t, storepolicy.APIPolicy)),
			role(storepolicy.SealRotatePolicy, text(t, storepolicy.SealRotatePolicy)),
			role(storepolicy.ProvisionerPolicy, provText),
			author,
			role(appKeysInspector, appKeysInspectorPolicy),
		}, extra...),
		Policies: []secretstoretest.Policy{{Name: storepolicy.BindablePolicy, Text: text(t, storepolicy.BindablePolicy)}},
	})
	if !ok {
		return authorStore{}, false
	}
	v, err := st.s.Login(t.Context(), storepolicy.ProvisionerPolicy, storepolicy.AuthorPolicy)
	if err != nil {
		t.Fatalf("the provisioner's leaf logs in as the author: %v", err)
	}
	return authorStore{
		realStore: st,
		auth:      string(v.Reveal()),
		prov:      st.token(t, storepolicy.ProvisionerPolicy),
		insp:      st.token(t, appKeysInspector),
		caPEM:     string(st.s.StoreCA().CertPEM),
	}, true
}

// status asserts p answers want to tok, logging both.
func (a authorStore) status(t *testing.T, who, tok string, p probe, want int) {
	t.Helper()
	code, body := a.do(t, tok, p)
	t.Logf("%s %s %s -> %d", who, p.method, p.path, code)
	if code != want {
		t.Errorf("%s %s %s = %d, want %d: %s", who, p.method, p.path, code, want, body)
	}
}

// roleView is what a role holds, as the inspector reads it back.
type roleView struct {
	CN       []string `json:"allowed_common_names"`
	Policies []string `json:"token_policies"`
	Alias    []string `json:"policies"`
	TTL      int      `json:"token_ttl"`
	NoDef    bool     `json:"token_no_default_policy"`
}

// role reads role back, or reports ok false when it does not exist.
func (a authorStore) role(t *testing.T, name string) (roleView, bool) {
	t.Helper()
	code, body := a.do(t, a.insp, probe{http.MethodGet, "auth/cert/certs/" + name, nil})
	if code != http.StatusOK {
		return roleView{}, false
	}
	var v struct {
		Data roleView `json:"data"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("role %s reads back as non-JSON: %v", name, err)
	}
	return v.Data, true
}

// roles is every role name, as the inspector lists them.
func (a authorStore) roles(t *testing.T) []string {
	t.Helper()
	code, body := a.do(t, a.insp, probe{"LIST", "auth/cert/certs", nil})
	var v struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &v) != nil {
		t.Fatalf("inspector LIST auth/cert/certs = %d", code)
	}
	return v.Data.Keys
}

// own is the read-back an app role must hold: its own name as CommonName and
// policy, the default policy dropped, an hour's ttl, no alias.
func own(name string) roleView {
	return roleView{CN: []string{name}, Policies: []string{name}, TTL: 3600, NoDef: true}
}

// loginCarries asserts a leaf with CommonName cn logs in through role
// carrying exactly policy.
func (a authorStore) loginCarries(t *testing.T, cn, role, policy string) {
	t.Helper()
	v, err := a.s.Login(t.Context(), cn, role)
	if err != nil {
		t.Errorf("the %s leaf logs in through %s: %v", cn, role, err)
		return
	}
	tok := string(v.Reveal())
	code, body := a.do(t, a.insp, probe{http.MethodPost, "auth/token/lookup", map[string]string{"token": tok}})
	var lk struct {
		Data struct {
			Policies []string `json:"policies"`
		} `json:"data"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &lk) != nil {
		t.Fatalf("lookup = %d", code)
	}
	if !slices.Equal(lk.Data.Policies, []string{policy}) {
		t.Errorf("the %s leaf's token through %s carries %v, want exactly [%s]", cn, role, lk.Data.Policies, policy)
	}
}

// refusedUnchanged asserts every row answers 403 to tok, that every role
// reads back as before, and that no role was created.
func (a authorStore) refusedUnchanged(t *testing.T, who, tok string, rows []namedProbe) {
	t.Helper()
	before := a.roles(t)
	views := map[string]roleView{}
	for _, r := range before {
		views[r], _ = a.role(t, r)
	}
	for _, r := range rows {
		code, body := a.do(t, tok, r.p)
		t.Logf("%s route | %-50s | %s %s | %d", who, r.name, r.p.method, r.p.path, code)
		if code != http.StatusForbidden {
			t.Errorf("%s route %s = %d, want 403: %s", who, r.name, code, body)
		}
	}
	if after := a.roles(t); !slices.Equal(after, before) {
		t.Errorf("the roles changed:\n before %v\n after  %v", before, after)
	}
	for r, was := range views {
		if got, _ := a.role(t, r); !reflect.DeepEqual(got, was) {
			t.Errorf("role %s changed:\n before %+v\n after  %+v", r, was, got)
		}
	}
}

// TestAuthorPolicy_TypedAgainstTheRealStore is TC-1189-10, -11 and -12 on the
// shipped author text at the pinned 2.7.4.
func TestAuthorPolicy_TypedAgainstTheRealStore(t *testing.T) {
	a, ok := startAuthorStore(t, text(t, storepolicy.AuthorPolicy), text(t, storepolicy.ProvisionerPolicy))
	if !ok {
		return
	}
	appRoles := []string{storepolicy.AppKeysPolicy, storepolicy.CertTuneRole}

	// TC-1189-10: each role written with every value a string and again
	// typed gets 204 and reads back exactly its own values; each role's leaf
	// logs in carrying exactly its policy, and the provisioner's leaf is
	// refused on both.
	t.Run("TC-1189-10 the author's two roles", func(t *testing.T) {
		for _, r := range appRoles {
			a.status(t, "author", a.auth, probe{http.MethodPut, "sys/policies/acl/" + r, map[string]string{"policy": string(text(t, r))}}, http.StatusNoContent)
			typed := map[string]any{
				"certificate": a.caPEM, "allowed_common_names": []string{r}, "token_policies": []string{r},
				"token_no_default_policy": true, "token_ttl": 3600,
			}
			for form, body := range map[string]map[string]any{"strings": roleBody(a.caPEM, r), "typed": typed} {
				a.status(t, "author "+form, a.auth, probe{http.MethodPost, "auth/cert/certs/" + r, body}, http.StatusNoContent)
				if got, _ := a.role(t, r); !reflect.DeepEqual(got, own(r)) {
					t.Errorf("after the %s write %s holds %+v, want exactly %+v", form, r, got, own(r))
				}
			}
			a.loginCarries(t, r, r, r)
			if v, err := a.s.Login(t.Context(), storepolicy.ProvisionerPolicy, r); err == nil {
				v.Destroy()
				t.Errorf("the provisioner's leaf logged in through %s", r)
			}
		}
	})
	if t.Failed() {
		t.FailNow()
	}

	// TC-1189-11: every escalation route is refused, with every role as it
	// was and no role created.
	t.Run("TC-1189-11 author escalation refused", func(t *testing.T) {
		a.refusedUnchanged(t, "author", a.auth, authorEscalations(a.caPEM))
		if _, ok := a.role(t, storepolicy.AuthorNamespace+"other"); ok {
			t.Error("rasputin-app-other exists")
		}
	})

	// TC-1189-12: requests the store canonicalizes to the role's own values
	// are harmless: each gets 204 and the role reads back exactly as it was,
	// with no alias stored and no role created.
	t.Run("TC-1189-12 canonically equal variants", func(t *testing.T) {
		const keys = storepolicy.AppKeysPolicy
		good := roleBody(a.caPEM, keys)
		rolePath := "auth/cert/certs/" + keys
		before := a.roles(t)
		for _, r := range []namedProbe{
			{"policies=rasputin-api beside token_policies", probe{http.MethodPost, rolePath, edit(good, "policies", storepolicy.APIPolicy)}},
			{"policies=root beside token_policies", probe{http.MethodPost, rolePath, edit(good, "policies", "root")}},
			{"ttl=24h beside token_ttl", probe{http.MethodPost, rolePath, edit(good, "ttl", "24h")}},
			{"ttl=1h alone", probe{http.MethodPost, rolePath, edit(good, "token_ttl", nil, "ttl", "1h")}},
			{"lease beside token_ttl", probe{http.MethodPost, rolePath, edit(good, "lease", "3600")}},
			{"token_policies upper case", probe{http.MethodPost, rolePath, edit(good, "token_policies", strings.ToUpper(keys))}},
			{"the path upper case", probe{http.MethodPost, "auth/cert/certs/" + strings.ToUpper(keys), good}},
			{"duplicates, whitespace and a trailing comma", probe{http.MethodPost, rolePath, edit(good, "token_policies", " "+keys+" , "+keys+",")}},
			{"token_no_default_policy \"1\"", probe{http.MethodPost, rolePath, edit(good, "token_no_default_policy", "1")}},
			{"token_no_default_policy \"t\"", probe{http.MethodPost, rolePath, edit(good, "token_no_default_policy", "t")}},
			{"token_ttl \"3600s\"", probe{http.MethodPost, rolePath, edit(good, "token_ttl", "3600s")}},
		} {
			a.status(t, "author "+r.name, a.auth, r.p, http.StatusNoContent)
			if got, _ := a.role(t, keys); !reflect.DeepEqual(got, own(keys)) {
				t.Errorf("after %s, %s holds %+v, want exactly %+v", r.name, keys, got, own(keys))
			}
		}
		if after := a.roles(t); !slices.Equal(after, before) {
			t.Errorf("the roles changed:\n before %v\n after  %v", before, after)
		}
		a.loginCarries(t, keys, keys, keys)
	})
}

// v2026120Text is testdata's copy of v2026.12.0's policy file name.
func v2026120Text(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+"-v2026.12.0.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestV2026120Policies_AgainstTheRealStore is TC-1189-37: a 2026.12.0 store
// (P3) keeps that release's author and provisioner text and both app roles,
// and is updated in place. On the pinned 2.7.4 store, the old author rewrites
// the rasputin-app-keys policy to the shipped text, both app roles' leaves
// log in carrying exactly their own policy, and every escalation route of
// TC-1189-11 (as the author) and TC-1189-14 (as the provisioner) is refused,
// as is the old author's write of a new app role.
func TestV2026120Policies_AgainstTheRealStore(t *testing.T) {
	// The app-keys policy text the store holds before the rewrite: the
	// shipped rules with deletion_allowed as the v2026.12.0 string pin.
	shipped := string(text(t, storepolicy.AppKeysPolicy))
	oldKeys := strings.Replace(shipped, `"deletion_allowed" = [true]`, `"deletion_allowed" = ["true"]`, 1)
	if oldKeys == shipped {
		t.Fatal("the shipped app-keys text has no deletion_allowed = [true] pin")
	}
	inPlace := func(name string, pol []byte) secretstoretest.Role {
		return secretstoretest.Role{Name: name, Policy: name, PolicyText: pol, TokenTTL: time.Hour}
	}
	a, ok := startAuthorStore(t, v2026120Text(t, storepolicy.AuthorPolicy), v2026120Text(t, storepolicy.ProvisionerPolicy),
		inPlace(storepolicy.AppKeysPolicy, []byte(oldKeys)),
		inPlace(storepolicy.CertTuneRole, text(t, storepolicy.CertTunePolicy)))
	if !ok {
		return
	}

	t.Run("the old author rewrites the app-keys policy", func(t *testing.T) {
		a.status(t, "old author", a.auth, probe{http.MethodPut, "sys/policies/acl/" + storepolicy.AppKeysPolicy, map[string]string{"policy": shipped}}, http.StatusNoContent)
		code, body := a.do(t, a.insp, probe{http.MethodGet, "sys/policies/acl/" + storepolicy.AppKeysPolicy, nil})
		var rb struct {
			Data struct {
				Policy string `json:"policy"`
			} `json:"data"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &rb) != nil || rb.Data.Policy != shipped {
			t.Errorf("the app-keys policy reads back %d %q, want the shipped text", code, rb.Data.Policy)
		}
	})

	t.Run("both app roles log in with exactly their own policy", func(t *testing.T) {
		for _, r := range []string{storepolicy.AppKeysPolicy, storepolicy.CertTuneRole} {
			a.loginCarries(t, r, r, r)
		}
	})

	t.Run("every escalation is refused", func(t *testing.T) {
		rows := append(authorEscalations(a.caPEM), namedProbe{"a new app role", probe{http.MethodPost,
			"auth/cert/certs/" + storepolicy.AuthorNamespace + "other", roleBody(a.caPEM, storepolicy.AuthorNamespace+"other")}})
		a.refusedUnchanged(t, "old author", a.auth, rows)
		a.refusedUnchanged(t, "old provisioner", a.prov, provisionerEscalations(a.caPEM))
		for _, r := range a.roles(t) {
			if r == storepolicy.AuthorNamespace+"other" || strings.HasPrefix(r, storepolicy.Namespace) {
				t.Errorf("the role %s was created", r)
			}
		}
	})
}
