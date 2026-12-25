package storepolicy_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storepolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstoretest"
)

// geekdojo/geekdojo-brain#1173: the api's cert-mount tune identity on the real
// pinned store, bootstrapped with the production role set and the author, and
// the policy and role added as the author, as the store provisioner adds them.

// certTuneAlias is the tune path the identity is granted.
const certTuneAlias = "sys/mounts/auth/cert/tune"

// TestCertTunePolicy_AgainstTheRealStore is TC-1173-19, updated for OpenBao
// 2.7.4 as TC-1189-16: the tune identity's token carries exactly its own
// policy, and every write but case_sensitive_alias=true on auth/cert, and
// every read but the tune's own, is refused with 403, leaving the mount's
// config unchanged. The one write it is granted then succeeds, so the
// refusals are the policy's and not a role that cannot log in.
func TestCertTunePolicy_AgainstTheRealStore(t *testing.T) {
	role := func(name string, pol []byte) secretstoretest.Role {
		return secretstoretest.Role{Name: name, Policy: name, PolicyText: pol}
	}
	author := role(storepolicy.AuthorPolicy, text(t, storepolicy.AuthorPolicy))
	author.CommonName = "rasputin-provisioner"
	st, ok := startStore(t, secretstoretest.Bootstrap{
		Mount: storepolicy.Mount,
		Roles: []secretstoretest.Role{
			role(storepolicy.APIPolicy, text(t, storepolicy.APIPolicy)),
			role(storepolicy.SealRotatePolicy, text(t, storepolicy.SealRotatePolicy)),
			role(storepolicy.ProvisionerPolicy, text(t, storepolicy.ProvisionerPolicy)),
			author,
			role(appKeysInspector, appKeysInspectorPolicy),
		},
		Policies: []secretstoretest.Policy{{Name: storepolicy.BindablePolicy, Text: text(t, storepolicy.BindablePolicy)}},
	})
	if !ok {
		return
	}
	s, do := st.s, st.do
	ctx := t.Context()
	status := func(t *testing.T, who, tok string, p probe, want int) []byte {
		t.Helper()
		code, body := do(t, tok, p)
		t.Logf("%s %s %s -> %d", who, p.method, p.path, code)
		if code != want {
			t.Errorf("%s %s %s = %d, want %d: %s", who, p.method, p.path, code, want, body)
		}
		return body
	}
	authV, err := s.Login(ctx, "rasputin-provisioner", storepolicy.AuthorPolicy)
	if err != nil {
		t.Fatal(err)
	}
	auth := string(authV.Reveal())
	insp := st.token(t, appKeysInspector)

	// The provisioner's two items, as rasputin-author: the policy from the
	// packed text, and the role admitting only the tune leaf.
	status(t, "author", auth, probe{http.MethodPut, "sys/policies/acl/" + storepolicy.CertTunePolicy,
		map[string]string{"policy": string(text(t, storepolicy.CertTunePolicy))}}, http.StatusNoContent)
	status(t, "author", auth, probe{http.MethodPost, "auth/cert/certs/" + storepolicy.CertTuneRole, map[string]any{
		"certificate": string(s.StoreCA().CertPEM), "allowed_common_names": storepolicy.CertTuneRole,
		"token_policies": storepolicy.CertTunePolicy, "token_no_default_policy": "true", "token_ttl": "1h",
	}}, http.StatusNoContent)
	if t.Failed() {
		t.FailNow()
	}
	tuneV, err := s.Login(ctx, storepolicy.CertTuneRole, storepolicy.CertTuneRole)
	if err != nil {
		t.Fatal(err)
	}
	tune := string(tuneV.Reveal())

	code, body := do(t, insp, probe{http.MethodPost, "auth/token/lookup", map[string]string{"token": tune}})
	var lk struct {
		Data struct {
			Policies []string `json:"policies"`
		} `json:"data"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &lk) != nil {
		t.Fatalf("lookup = %d", code)
	}
	if !slices.Equal(lk.Data.Policies, []string{storepolicy.CertTunePolicy}) {
		t.Errorf("the tune token carries %v, want exactly [%s]: no default", lk.Data.Policies, storepolicy.CertTunePolicy)
	}

	// mountConfig is the cert mount's tune as the inspector reads it.
	mountConfig := func(t *testing.T) string {
		t.Helper()
		b := status(t, "inspector", insp, probe{http.MethodGet, certTuneAlias, nil}, http.StatusOK)
		var v struct {
			Data json.RawMessage `json:"data"`
		}
		if json.Unmarshal(b, &v) != nil {
			t.Fatalf("the tune read is not JSON")
		}
		return string(v.Data)
	}
	before := mountConfig(t)
	refused := []struct {
		name string
		p    probe
	}{
		{"case_sensitive_alias=false", probe{http.MethodPost, certTuneAlias, map[string]any{"case_sensitive_alias": false}}},
		{"case_sensitive_alias as the string \"false\"", probe{http.MethodPost, certTuneAlias, map[string]any{"case_sensitive_alias": "false"}}},
		{"token_type", probe{http.MethodPost, certTuneAlias, map[string]any{"token_type": "batch"}}},
		{"default_lease_ttl", probe{http.MethodPost, certTuneAlias, map[string]any{"default_lease_ttl": "1h"}}},
		{"true with a second key", probe{http.MethodPost, certTuneAlias, map[string]any{"case_sensitive_alias": true, "description": "x"}}},
		{"another mount's tune", probe{http.MethodPost, "sys/mounts/" + storepolicy.Mount + "/tune", map[string]any{"case_sensitive_alias": true}}},
		{"sys/auth/cert/tune", probe{http.MethodPost, "sys/auth/cert/tune", map[string]any{"case_sensitive_alias": true}}},
		{"read another policy", probe{http.MethodGet, "sys/policies/acl/" + storepolicy.APIPolicy, nil}},
	}
	for _, r := range refused {
		code, body := do(t, tune, r.p)
		t.Logf("tune route | %-45s | %s %s | %d", r.name, r.p.method, r.p.path, code)
		if code != http.StatusForbidden {
			t.Errorf("tune route %s = %d, want 403: %s", r.name, code, body)
		}
	}
	if after := mountConfig(t); after != before {
		t.Errorf("the cert mount's config changed:\n before %s\n after  %s", before, after)
	}

	// The positive control: the identity's own read and its one write. From
	// OpenBao 2.7.4 the store canonicalizes the string "true" to the boolean
	// before the ACL check, so both forms are the same granted write
	// (TC-1189-16); the string goes first, so the first write is the one
	// that sets the value.
	status(t, "tune", tune, probe{http.MethodGet, certTuneAlias, nil}, http.StatusOK)
	for _, v := range []any{"true", true} {
		status(t, fmt.Sprintf("tune case_sensitive_alias=%#v", v), tune, probe{http.MethodPost, certTuneAlias, map[string]any{"case_sensitive_alias": v}}, http.StatusNoContent)
		var tuned struct {
			CaseSensitiveAlias bool `json:"case_sensitive_alias"`
		}
		if err := json.Unmarshal([]byte(mountConfig(t)), &tuned); err != nil || !tuned.CaseSensitiveAlias {
			t.Errorf("after the granted write of %#v the cert mount reads case_sensitive_alias=%t (%v), want true", v, tuned.CaseSensitiveAlias, err)
		}
	}
}
