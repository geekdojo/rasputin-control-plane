package converge

import (
	"maps"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// mapperWrites are the protocol-mapper writes in the fake's log.
func (f *appKC) mapperWrites() []string {
	var out []string
	for _, w := range f.writes {
		if strings.Contains(w, "/protocol-mappers/models") {
			out = append(out, w)
		}
	}
	return out
}

func groupsAppClient() flows.AppClient {
	a := testAppClient()
	a.GroupsShape = true
	return a
}

// onlyMapper is the client's one mapper, failing unless there is exactly one.
func (f *appKC) onlyMapper(t *testing.T, id string) map[string]any {
	t.Helper()
	if len(f.mappers[id]) != 1 {
		t.Fatalf("client holds %d mappers %v, want exactly 1", len(f.mappers[id]), f.mappers[id])
	}
	return f.mappers[id][0]
}

func isMapper(m map[string]any, want flows.AppMapper) bool {
	cfg := map[string]string{}
	for k, v := range m["config"].(map[string]any) {
		cfg[k], _ = v.(string)
	}
	return m["name"] == want.Name && m["protocol"] == want.Protocol && m["protocolMapper"] == want.ProtocolMapper && maps.Equal(cfg, want.Config)
}

// TC-1205-08: a client holding the role mapper, ensured as groups, has the
// role mapper deleted and one rasputin groups mapper created, and reads back
// clean.
func TestEnsureAppClient_RoleToGroups_TC1205_08(t *testing.T) {
	kc := newAppKC()
	c := appConverger(t, kc, nil)
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil {
		t.Fatal(err)
	}
	id := kc.only(t)
	roleID := kc.onlyMapper(t, id)["id"]
	if kc.onlyMapper(t, id)["name"] != flows.AppRoleMapperName {
		t.Fatalf("setup: the client holds %v, want the role mapper", kc.mappers[id])
	}
	kc.writes = nil
	if _, err := c.EnsureAppClient(t.Context(), groupsAppClient()); err != nil {
		t.Fatalf("Ensure as groups: %v", err)
	}
	base := "/clients/" + id + "/protocol-mappers/models"
	want := []string{"DELETE " + realmPath + base + "/" + roleID.(string), "POST " + realmPath + base}
	if got := kc.mapperWrites(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("mapper writes %v, want %v", got, want)
	}
	if m := kc.onlyMapper(t, id); !isMapper(m, flows.GroupsMapper(flows.AppClientID(testApp))) {
		t.Errorf("mapper %v, want flows.GroupsMapper", m)
	}
}

// TC-1205-09: a client already holding exactly the mapper EnsureGroupsClient
// writes (with consentRequired and an id) is left alone across two groups
// Ensures: no mapper DELETE or POST.
func TestEnsureAppClient_NoFlapWithGroupsClient_TC1205_09(t *testing.T) {
	kc := newAppKC()
	c := appConverger(t, kc, nil)
	if _, err := c.EnsureAppClient(t.Context(), groupsAppClient()); err != nil {
		t.Fatal(err)
	}
	id := kc.only(t)
	gm := flows.GroupsMapper(flows.AppClientID(testApp))
	cfg := map[string]any{}
	for k, v := range gm.Config {
		cfg[k] = v
	}
	// EnsureGroupsClient's body, as Keycloak lists it back.
	kc.mappers[id] = []map[string]any{{"id": "m-groups", "name": gm.Name, "protocol": gm.Protocol,
		"protocolMapper": gm.ProtocolMapper, "consentRequired": false, "config": cfg}}
	kc.writes = nil
	for run := range 2 {
		if _, err := c.EnsureAppClient(t.Context(), groupsAppClient()); err != nil {
			t.Fatalf("run %d: %v", run+1, err)
		}
	}
	if got := kc.mapperWrites(); len(got) != 0 {
		t.Errorf("mapper writes %v across two Ensures, want none", got)
	}
	if kc.onlyMapper(t, id)["id"] != "m-groups" {
		t.Errorf("the groups mapper was replaced: %v", kc.mappers[id])
	}
}

// TC-1205-10: a client holding the rasputin groups mapper, ensured with a
// declared role, has the groups mapper deleted and the role mapper created.
func TestEnsureAppClient_GroupsToRole_TC1205_10(t *testing.T) {
	kc := newAppKC()
	c := appConverger(t, kc, nil)
	if _, err := c.EnsureAppClient(t.Context(), groupsAppClient()); err != nil {
		t.Fatal(err)
	}
	id := kc.only(t)
	groupsID := kc.onlyMapper(t, id)["id"].(string)
	kc.writes = nil
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil {
		t.Fatalf("Ensure as role: %v", err)
	}
	base := realmPath + "/clients/" + id + "/protocol-mappers/models"
	if got := kc.mapperWrites(); len(got) != 2 || got[0] != "DELETE "+base+"/"+groupsID || got[1] != "POST "+base {
		t.Errorf("mapper writes %v, want the groups mapper deleted and one POST", got)
	}
	m := kc.onlyMapper(t, id)
	if !isMapper(m, flows.RenderAppClient(testAppClient()).Mappers[0]) || m["name"] != flows.AppRoleMapperName {
		t.Errorf("mapper %v, want the role mapper", m)
	}
}
