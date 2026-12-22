package identitytest

// TC-1205-24 to TC-1205-28 (geekdojo/geekdojo-brain#1205, Identity 7.11): a
// tile's declared claim shape on the real pinned Keycloak. The rig's app
// client is ensured groups-shaped: it carries exactly the rasputin groups
// mapper, accounts' EnsureGroupsClient and the tile sweep agree on it across
// two sweeps (register row T370), and an account's tokens carry its group
// names and no role. Ensured back as role-shaped, the groups mapper is gone
// and the same account's tokens carry its role and no groups. Keycloak is
// left as found: the account and the profile declaration go, and the client
// is role-shaped again, pass or fail.
//
// It runs inside TestAppSSO_AgainstPinnedKeycloak, which skips without
// RASPUTIN_IDENTITY_HOME and fails instead under
// RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// mapper1205 is a client mapper as the Admin API lists it.
type mapper1205 struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

// mappers1205 is the rig's app client's own mappers.
func (r *rulesRig) mappers1205(t *testing.T) []mapper1205 {
	t.Helper()
	api := r.admin(t)
	id, _ := api.clientRep(rulesOtherApp)
	_, out := api.must(http.StatusOK, http.MethodGet, "/clients/"+id+"/protocol-mappers/models", nil)
	var ms []mapper1205
	if err := json.Unmarshal(out, &ms); err != nil {
		t.Fatal(err)
	}
	return ms
}

// onlyGroupsMapper1205 fails unless the client carries exactly one mapper,
// flows.GroupsMapper's, and returns its id.
func (r *rulesRig) onlyGroupsMapper1205(t *testing.T) string {
	t.Helper()
	ms := r.mappers1205(t)
	want := flows.GroupsMapper(rulesOtherApp)
	if len(ms) != 1 || ms[0].Name != want.Name || ms[0].ProtocolMapper != want.ProtocolMapper || !maps.Equal(ms[0].Config, want.Config) {
		t.Fatalf("the client's mappers are %+v, want exactly %+v", ms, want)
	}
	return ms[0].ID
}

// profileAttrs1205 is the user profile and its attributes.
func (r *rulesRig) profileAttrs1205(t *testing.T) (map[string]any, []any) {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/profile", nil)
	var p map[string]any
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	attrs, _ := p["attributes"].([]any)
	return p, attrs
}

// declared1205 reports whether the profile declares attr.
func (r *rulesRig) declared1205(t *testing.T, attr string) bool {
	t.Helper()
	_, attrs := r.profileAttrs1205(t)
	for _, a := range attrs {
		if m, _ := a.(map[string]any); m["name"] == attr {
			return true
		}
	}
	return false
}

// tc1205 is TC-1205-24 to TC-1205-28 at the rig's app client ac, whose
// secret is sec.
func (r *rulesRig) tc1205(t *testing.T, ac flows.AppClient, sec secret.Value) {
	groups := ac
	groups.GroupsShape = true
	attr := flows.GroupsAttr(rulesOtherApp)
	var user *account

	// TC-1205-28: Keycloak is left as found, pass or fail.
	defer t.Run("TC-1205-28 Keycloak is left as found", func(t *testing.T) {
		api := r.admin(t)
		if user != nil {
			api.must(http.StatusNoContent, http.MethodDelete, "/users/"+user.id, nil)
			if status, _, _ := api.do(http.MethodGet, "/users/"+user.id, nil); status != http.StatusNotFound {
				t.Errorf("the account reads %d after its delete, want 404", status)
			}
		}
		if p, attrs := r.profileAttrs1205(t); r.declared1205(t, attr) {
			var kept []any
			for _, a := range attrs {
				if m, _ := a.(map[string]any); m["name"] != attr {
					kept = append(kept, a)
				}
			}
			p["attributes"] = kept
			api.must(http.StatusOK, http.MethodPut, "/users/profile", p)
		}
		if r.declared1205(t, attr) {
			t.Errorf("the profile still declares %s", attr)
		}
		if _, err := r.conv.EnsureAppClient(t.Context(), ac); err != nil {
			t.Fatalf("put the client back role-shaped: %v", err)
		}
		for _, m := range r.mappers1205(t) {
			if m.Name == flows.GroupsMapperName {
				t.Errorf("the client still carries %q", m.Name)
			}
		}
	})

	if !t.Run("TC-1205-24 a groups client carries only the groups mapper", func(t *testing.T) {
		if _, err := r.conv.EnsureAppClient(t.Context(), groups); err != nil {
			t.Fatalf("EnsureAppClient as groups: %v", err)
		}
		r.onlyGroupsMapper1205(t)
	}) {
		return
	}

	if !t.Run("TC-1205-25 T370 EnsureGroupsClient and two sweeps agree", func(t *testing.T) {
		users, err := accounts.NewUsers(accounts.UsersDeps{Admin: r.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
		if err != nil {
			t.Fatal(err)
		}
		if err := users.EnsureGroupsClient(t.Context(), rulesOtherApp); err != nil {
			t.Fatalf("EnsureGroupsClient: %v", err)
		}
		id := r.onlyGroupsMapper1205(t)
		for sweep := 1; sweep <= 2; sweep++ {
			if _, err := r.conv.EnsureAppClient(t.Context(), groups); err != nil {
				t.Fatalf("sweep %d: %v", sweep, err)
			}
			if got := r.onlyGroupsMapper1205(t); got != id {
				t.Errorf("sweep %d: the mapper's id is %s, want %s kept (no flap)", sweep, got, id)
			}
		}
	}) {
		return
	}

	// The account is made here, on the parent's t, not inside TC-1205-26:
	// accountWith destroys the password at its t's cleanup, and TC-1205-27
	// signs the same account in again after TC-1205-26 has ended.
	a := r.account(t, "tc1205-groups", map[string][]string{"rasputin_app_role": {"user"}, attr: {"Family"}})
	user = &a

	if !t.Run("TC-1205-26 a groups app's tokens carry only group names", func(t *testing.T) {
		idt, access, info := r.appTokens(t, rulesOtherApp, a, string(sec.Reveal()))
		for where, claims := range map[string]map[string]any{"id token": idt, "access token": access, "userinfo": info} {
			if b, _ := json.Marshal(claims["groups"]); string(b) != `["Family"]` {
				t.Errorf("%s: groups = %s, want [\"Family\"]", where, b)
			}
			for _, k := range []string{flows.AppRoleAttribute, ac.RoleClaim} {
				if _, ok := claims[k]; ok {
					t.Errorf("%s: the role claim %s is present", where, k)
				}
			}
		}
	}) {
		return
	}

	t.Run("TC-1205-27 back to role: the groups mapper goes and a role app gets no groups", func(t *testing.T) {
		if _, err := r.conv.EnsureAppClient(t.Context(), ac); err != nil {
			t.Fatalf("EnsureAppClient as role: %v", err)
		}
		ms := r.mappers1205(t)
		if len(ms) != 1 || ms[0].Name != flows.AppRoleMapperName {
			t.Fatalf("the client's mappers are %+v, want exactly the role mapper", ms)
		}
		idt, access, info := r.appTokens(t, rulesOtherApp, a, string(sec.Reveal()))
		for where, claims := range map[string]map[string]any{"id token": idt, "access token": access, "userinfo": info} {
			if claims[ac.RoleClaim] != "user" {
				t.Errorf("%s: %s = %v, want user", where, ac.RoleClaim, claims[ac.RoleClaim])
			}
			if _, ok := claims["groups"]; ok {
				t.Errorf("%s: groups is present for a role app", where)
			}
		}
	})
}

// noGroupApps1205 is the groups' side of the app clients for the rigs that
// list no app to a group: no row to remove, no sync to make due.
type noGroupApps1205 struct{}

func (noGroupApps1205) RemoveClient(context.Context, string) error  { return nil }
func (noGroupApps1205) GroupsClientCreated(context.Context, string) {}
