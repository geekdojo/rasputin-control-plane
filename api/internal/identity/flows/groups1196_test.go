package flows

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// TC-1196-27: converge keeps a rasputin_groups_* declaration admin-only and
// multivalued (F-1196-02, F-1196-06): a drifted one is one integrity diff,
// profile.groups.<name>, and is repaired; a correct one is no diff; none is
// ever created.
func TestApplyProfile_TC1196_27_GroupsDeclaration(t *testing.T) {
	const name = GroupsAttrPrefix + "x"
	for what, decl := range map[string]string{
		"user-editable":  `{"name":"` + name + `","permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":true}`,
		"single-valued":  `{"name":"` + name + `","permissions":{"view":["admin"],"edit":["admin"]},"multivalued":false}`,
		"no multivalued": `{"name":"` + name + `","permissions":{"view":["admin"],"edit":["admin"]}}`,
	} {
		p, diffs, err := ApplyProfile([]byte(`{"attributes":[` + decl + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		var groups []ProfileDiff
		for _, d := range diffs {
			if strings.HasPrefix(d.Field, "profile.groups.") {
				groups = append(groups, d)
			}
		}
		if len(groups) != 1 || groups[0].Field != "profile.groups."+name || !groups[0].Integrity {
			t.Errorf("TC-1196-27 %s: groups diffs %+v", what, groups)
		}
		m := attrNamed(p, name)
		if m == nil || !SameJSON(m["permissions"], AdminOnlyPermissions()) || m["multivalued"] != true {
			t.Errorf("TC-1196-27 %s: repaired declaration %v", what, m)
		}
	}
	if !IsIntegrity("profile.groups." + name) {
		t.Error("TC-1196-27: profile.groups.* is not an integrity difference")
	}
	ok := `{"name":"` + name + `","permissions":{"view":["admin"],"edit":["admin"]},"multivalued":true}`
	_, diffs, err := ApplyProfile([]byte(`{"attributes":[` + ok + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(diffs, func(d ProfileDiff) bool { return strings.HasPrefix(d.Field, "profile.groups.") }) {
		t.Errorf("TC-1196-27: a correct declaration differs: %v", diffs)
	}
	p, _, err := ApplyProfile([]byte(`{"attributes":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p["attributes"].([]any) {
		if strings.HasPrefix(a.(map[string]any)["name"].(string), GroupsAttrPrefix) {
			t.Error("TC-1196-27: a rasputin_groups_ declaration was created")
		}
	}
}

// The mapper's one home: a multivalued User Attribute mapper of attr as
// groups, on every token it can reach.
func TestGroupsMapperConfig_TC1196_20(t *testing.T) {
	got := GroupsMapperConfig("rasputin_groups_ext-a")
	want := map[string]string{"user.attribute": "rasputin_groups_ext-a", "claim.name": "groups", "jsonType.label": "String",
		"multivalued": "true", "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true",
		"introspection.token.claim": "true"}
	if b, w := mustJSON(t, got), mustJSON(t, want); b != w {
		t.Errorf("GroupsMapperConfig = %s, want %s", b, w)
	}
}

func attrNamed(p map[string]any, name string) map[string]any {
	for _, a := range p["attributes"].([]any) {
		if m := a.(map[string]any); m["name"] == name {
			return m
		}
	}
	return nil
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
