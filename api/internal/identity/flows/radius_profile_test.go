package flows

import (
	"encoding/json"
	"maps"
	"testing"
)

// radiusAttrs are the two attributes Identity 9.2 makes admin-only, with
// whether each holds more than one value.
var radiusAttrs = map[string]bool{AttrNetworkVerifier: false, AttrNetworkDevices: true}

func profileAttrs(t *testing.T, p map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, a := range p["attributes"].([]any) {
		m := a.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

func integrityFields(diffs []ProfileDiff) map[string]bool {
	out := map[string]bool{}
	for _, d := range diffs {
		if d.Integrity {
			out[d.Field] = true
		}
	}
	return out
}

// TC-1043-34 (profile half): the previous release's profile gains both
// attributes as admin-only, and the rules hash moves with them, so the
// difference reads as Applying (a new desired hash), not Drifted.
func TestApplyProfile_AddsTheRadiusAttributes_TC1043_34(t *testing.T) {
	previous := `{"attributes":[{"name":"username"},{"name":"email"},{"name":"firstName"}]}`
	p, diffs, err := ApplyProfile([]byte(previous))
	if err != nil {
		t.Fatal(err)
	}
	got := profileAttrs(t, p)
	fields := integrityFields(diffs)
	for name, multi := range radiusAttrs {
		a := got[name]
		if a == nil || a["multivalued"] != multi || !SameJSON(a["permissions"], AdminOnlyPermissions()) {
			t.Errorf("%s = %v, want admin-only, multivalued %v", name, a, multi)
		}
		if !fields["profile.attribute."+name] {
			t.Errorf("no integrity difference profile.attribute.%s in %v", name, fields)
		}
	}
	prev := Render(Inputs{})
	prev.AdminOnly = maps.Clone(AdminOnlyAttributes)
	for name := range radiusAttrs {
		delete(prev.AdminOnly, name)
	}
	before, _ := json.Marshal(prev)
	after, _ := json.Marshal(Render(Inputs{}))
	if string(before) == string(after) {
		t.Error("the rules render the same without the two attributes: the upgrade would read as Drifted")
	}
}

// TC-1043-41: both attributes carry exactly the admin-only permissions; a
// stored profile that widened either to user, or flipped its multivalued
// flag, is repaired and reported as an integrity difference.
func TestApplyProfile_RadiusAttributesAdminOnly_TC1043_41(t *testing.T) {
	want := map[string]any{"view": []any{"admin"}, "edit": []any{"admin"}}
	if !SameJSON(AdminOnlyPermissions(), want) {
		t.Fatalf("AdminOnlyPermissions = %v, want exactly %v", AdminOnlyPermissions(), want)
	}
	for name, multi := range radiusAttrs {
		for label, stored := range map[string]map[string]any{
			"view lists user":     {"name": name, "multivalued": multi, "permissions": map[string]any{"view": []any{"admin", "user"}, "edit": []any{"admin"}}},
			"edit lists user":     {"name": name, "multivalued": multi, "permissions": map[string]any{"view": []any{"admin"}, "edit": []any{"admin", "user"}}},
			"multivalued flipped": {"name": name, "multivalued": !multi, "permissions": want},
		} {
			raw, _ := json.Marshal(map[string]any{"attributes": []any{map[string]any{"name": "username"}, stored}})
			p, diffs, err := ApplyProfile(raw)
			if err != nil {
				t.Fatal(err)
			}
			a := profileAttrs(t, p)[name]
			if !SameJSON(a["permissions"], want) || a["multivalued"] != multi {
				t.Errorf("%s, %s: applied %v, want admin-only and multivalued %v", name, label, a, multi)
			}
			if !integrityFields(diffs)["profile.attribute."+name] {
				t.Errorf("%s, %s: no integrity difference profile.attribute.%s", name, label, name)
			}
		}
	}
}
