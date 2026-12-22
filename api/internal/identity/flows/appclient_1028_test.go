package flows

import "testing"

// TC-1028-01: AdminsFirst alone decides the binding, and the binding is part
// of the hash.
func TestRenderAppClient_AdminsFirst_TC1028_01(t *testing.T) {
	open := confidentialApp()
	open.AdminsFirst = true
	closed := confidentialApp()
	ro, rc := RenderAppClient(open), RenderAppClient(closed)
	if ro.Binding != AdminsFirst {
		t.Errorf("AdminsFirst=true binds %v, want AdminsFirst", ro.Binding)
	}
	if rc.Binding != AppClients {
		t.Errorf("AdminsFirst=false binds %v, want AppClients", rc.Binding)
	}
	if ro.Hash() == rc.Hash() {
		t.Error("the two bindings hash alike")
	}
}

// TC-1028-02: every rendered client has exactly one claim mapper. No role
// gives rasputin_app_role as a string, in every token and introspection; a
// declared role keeps its claim, with multivalued following its shape; no
// mapper names a claim the app must never get.
func TestClaimMapper_TC1028_02(t *testing.T) {
	forbidden := map[string]bool{"groups": true, "rasputin_roles": true, "resource_access": true, "email_verified": true}
	cases := []struct {
		name, claim, shape string
		wantClaim, wantMV  string
	}{
		{"no role", "", "", "rasputin_app_role", "false"},
		{"list role", "roles", "list", "roles", "true"},
		{"string role", "role", "string", "role", "false"},
	}
	for _, c := range cases {
		a := confidentialApp()
		a.RoleClaim, a.RoleShape = c.claim, c.shape
		m := RenderAppClient(a).Mappers
		if len(m) != 1 {
			t.Fatalf("%s: %d mappers, want exactly 1", c.name, len(m))
		}
		cfg := m[0].Config
		if cfg["user.attribute"] != "rasputin_app_role" || cfg["claim.name"] != c.wantClaim || cfg["multivalued"] != c.wantMV ||
			cfg["jsonType.label"] != "String" || m[0].ProtocolMapper != "oidc-usermodel-attribute-mapper" {
			t.Errorf("%s: mapper %+v", c.name, m[0])
		}
		for _, k := range []string{"id.token.claim", "access.token.claim", "userinfo.token.claim", "introspection.token.claim"} {
			if cfg[k] != "true" {
				t.Errorf("%s: %s = %q, want true", c.name, k, cfg[k])
			}
		}
		if forbidden[cfg["claim.name"]] {
			t.Errorf("%s: the mapper names the forbidden claim %q", c.name, cfg["claim.name"])
		}
	}
}
