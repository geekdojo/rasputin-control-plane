package flows

import (
	"reflect"
	"testing"
)

// TC-1205-06: a groups-shaped client renders exactly GroupsMapper(clientID),
// with no role mapper and nothing reading rasputin_app_role, whatever its
// RoleClaim holds.
func TestClaimMapper_Groups_TC1205_06(t *testing.T) {
	if got := GroupsAttr("app-X"); got != "rasputin_groups_app-X" {
		t.Fatalf("GroupsAttr(app-X) = %q, want rasputin_groups_app-X", got)
	}
	want := AppMapper{
		Name: "rasputin groups", Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-attribute-mapper",
		Config: GroupsMapperConfig("rasputin_groups_app-X"),
	}
	if got := GroupsMapper("app-X"); !reflect.DeepEqual(got, want) {
		t.Fatalf("GroupsMapper(app-X) = %+v, want %+v", got, want)
	}
	r := RenderAppClient(AppClient{ClientID: "app-X", AppID: "X", Kind: KindConfidential, GroupsShape: true, RoleClaim: "groups", RoleShape: "list"})
	if !reflect.DeepEqual(r.Mappers, []AppMapper{want}) {
		t.Fatalf("Mappers = %+v, want exactly [%+v]", r.Mappers, want)
	}
	for _, m := range r.Mappers {
		if m.Name == AppRoleMapperName || m.Config["user.attribute"] == AppRoleAttribute {
			t.Errorf("a groups client renders a role mapper: %+v", m)
		}
	}
}

// TC-1205-07: the same client hashes apart by shape. The role renders are
// TC-1027-04's and TC-1028-02's, unchanged.
func TestAppClientRules_HashByShape_TC1205_07(t *testing.T) {
	role := confidentialApp()
	groups := confidentialApp()
	groups.GroupsShape = true
	if RenderAppClient(role).Hash() == RenderAppClient(groups).Hash() {
		t.Error("the groups and role renders of one client hash alike")
	}
}
