package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// Roles on groups 3 (geekdojo/geekdojo-brain#1196) against the pinned
// identity service: each group lists the apps that receive it.

// rigGroupApps is the accounts rig's switchable group-app source.
type rigGroupApps struct {
	mu   sync.Mutex
	apps []accounts.GroupApp
}

func (a *rigGroupApps) GroupApps(context.Context) ([]accounts.GroupApp, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.apps), nil
}

func (a *rigGroupApps) set(apps ...accounts.GroupApp) {
	a.mu.Lock()
	a.apps = apps
	a.mu.Unlock()
}

const (
	ext1196A = "ext-1196-a"
	ext1196B = "ext-1196-b"
	ext1196C = "ext-1196-c"
)

// fixture1196 is the case's clients, its group G "Family" with member M and
// the source listing them; everything is removed at the end of the case.
type fixture1196 struct {
	ids   map[string]string // client id to internal id
	gid   string
	m     string
	extra string // a second member of G
}

func (r *accountsRig) fixture1196(t *testing.T) fixture1196 {
	t.Helper()
	api := r.admin(t)
	f := fixture1196{ids: map[string]string{}}
	for _, c := range []string{ext1196A, ext1196B, ext1196C} {
		api.must(http.StatusCreated, http.MethodPost, "/clients", map[string]any{
			"clientId": c, "enabled": true, "publicClient": true, "protocol": "openid-connect",
			"standardFlowEnabled": true, "redirectUris": []string{callbackOn(AppSiteHost)},
		})
		id, _ := api.clientRep(c)
		f.ids[c] = id
		t.Cleanup(func() { r.undo(t, true, http.StatusNoContent, http.MethodDelete, "/clients/"+id, nil) })
	}
	for _, c := range []string{baselineConsole, "rasputin-mesh", "rasputin-account"} {
		f.ids[c], _ = api.clientRep(c)
	}
	// ext-1196-c already sends something else as groups (TC-1196-35).
	api.must(http.StatusCreated, http.MethodPost, "/clients/"+f.ids[ext1196C]+"/protocol-mappers/models", map[string]any{
		"name": "own groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
		"config": map[string]string{"claim.name": "groups", "full.path": "false", "id.token.claim": "true"},
	})
	r.groupApps.set(
		accounts.GroupApp{ClientID: ext1196A, Name: "App A", Shape: accounts.ShapeGroups},
		accounts.GroupApp{ClientID: ext1196B, Name: "App B", Shape: accounts.ShapeGroups},
		accounts.GroupApp{ClientID: ext1196C, Name: "App C", Shape: accounts.ShapeGroups},
		accounts.GroupApp{ClientID: baselineConsole, Name: "Rasputin", Shape: accounts.ShapeRole},
	)
	t.Cleanup(func() { r.groupApps.set() })
	f.gid = r.group1195(t, "Family")
	t.Cleanup(func() {
		// The record outlives the group's Keycloak delete; clear it so a
		// later case's sync starts from nothing.
		if err := r.groupAppRows.Delete(context.WithoutCancel(t.Context()), f.gid); err != nil {
			t.Errorf("cleanup: the group-app record: %v", err)
		}
	})
	f.m, _ = r.member1195(t, "acct-1196-m")
	f.extra, _ = r.member1195(t, "acct-1196-n")
	r.joinGroup(t, f.m, f.gid)
	r.joinGroup(t, f.extra, f.gid)
	return f
}

// setGroupApps runs set_group_apps as the actor and returns the finished job.
func (r *accountsRig) setGroupApps(t *testing.T, gid string, clients ...string) *jobs.Job {
	t.Helper()
	b, err := json.Marshal(accounts.GroupAppsSpec{GroupID: gid, Clients: append([]string{}, clients...)})
	if err != nil {
		t.Fatal(err)
	}
	return r.submitted(t, r.actor, accounts.KindSetGroupApps, string(b), "")
}

// groupsClaim is the groups key of the ID token and userinfo for client.
func (r *accountsRig) groupsClaim(t *testing.T, f fixture1196, client, sub string) (any, any) {
	t.Helper()
	idt, info := r.exampleTokens(t, f.ids[client], sub)
	t.Logf("%s example tokens for %s: id %v, userinfo %v", client, sub, idt["groups"], info["groups"])
	return idt["groups"], info["groups"]
}

// hasGroups is whether client's tokens for sub carry groups equal to want,
// or, for nil want, carry no groups key.
func (r *accountsRig) hasGroups(t *testing.T, f fixture1196, client, sub string, want ...string) bool {
	t.Helper()
	idt, info := r.groupsClaim(t, f, client, sub)
	if want == nil {
		return idt == nil && info == nil
	}
	return slices.Equal(stringList(idt), want) && slices.Equal(stringList(info), want)
}

// mappers is client's mapper list, by name.
func (r *accountsRig) mappers(t *testing.T, f fixture1196, client string) []string {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/clients/"+f.ids[client]+"/protocol-mappers/models", nil)
	var ms []map[string]any
	if err := json.Unmarshal(out, &ms); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ms {
		n, _ := m["name"].(string)
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// declaration is the profile's declaration of attr, or nil.
func (r *accountsRig) declaration(t *testing.T, attr string) map[string]any {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/profile", nil)
	var p struct {
		Attributes []map[string]any `json:"attributes"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Attributes {
		if a["name"] == attr {
			return a
		}
	}
	return nil
}

// groupsAttrs is sub's rasputin_groups_* attributes, as the Admin API reads
// them.
func (r *accountsRig) groupsAttrs(t *testing.T, sub string) map[string][]string {
	t.Helper()
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users/"+sub, nil)
	var u struct {
		Attributes map[string][]string `json:"attributes"`
	}
	if err := json.Unmarshal(out, &u); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for k, v := range u.Attributes {
		if strings.HasPrefix(k, flows.GroupsAttrPrefix) {
			got[k] = v
		}
	}
	return got
}

// putAttr sets (or, with no values, removes) sub's attribute through the
// Admin API, every other attribute as read.
func (r *accountsRig) putAttr(t *testing.T, sub, name string, values ...string) {
	t.Helper()
	api := r.admin(t)
	_, out := api.must(http.StatusOK, http.MethodGet, "/users/"+sub, nil)
	var u map[string]any
	if err := json.Unmarshal(out, &u); err != nil {
		t.Fatal(err)
	}
	attrs, _ := u["attributes"].(map[string]any)
	if attrs == nil {
		attrs = map[string]any{}
	}
	if values == nil {
		delete(attrs, name)
	} else {
		attrs[name] = values
	}
	u["attributes"] = attrs
	api.must(http.StatusNoContent, http.MethodPut, "/users/"+sub, u)
}

func (r *accountsRig) tc1196(t *testing.T) {
	t.Run("TC-1196-35 a taken groups claim is refused before any write", r.tc1196ClaimTaken)
	t.Run("TC-1196-21 TC-1196-22 a listed app receives the group, the others none", r.tc1196Listed)
	t.Run("TC-1196-23 a member removed stops receiving it", r.tc1196MemberRemoved)
	t.Run("TC-1196-24 unlisting and deletion", r.tc1196Unlisted)
	t.Run("TC-1196-25 T328 rename and delete outside the api", r.tc1196Outside)
	t.Run("TC-1196-26 T327 a missing value fails closed, an edited value put back", r.tc1196Edited)
}

// TC-1196-35: with G listing nothing, ext-1196-a and the claim-taken
// ext-1196-c are refused before any write.
func (r *accountsRig) tc1196ClaimTaken(t *testing.T) {
	f := r.fixture1196(t)
	beforeA, beforeC := r.mappers(t, f, ext1196A), r.mappers(t, f, ext1196C)
	j := r.setGroupApps(t, f.gid, ext1196A, ext1196C)
	if j.Status != jobs.StatusFailed ||
		j.Error != "App C already receives something else as groups, so it can't also receive group names. Nothing was changed." {
		t.Errorf("TC-1196-35: %s %q", j.Status, j.Error)
	}
	if a, c := r.mappers(t, f, ext1196A), r.mappers(t, f, ext1196C); !slices.Equal(a, beforeA) || !slices.Equal(c, beforeC) {
		t.Errorf("TC-1196-35: the mappers changed: %v to %v, %v to %v", beforeA, a, beforeC, c)
	}
	if d := r.declaration(t, flows.GroupsAttrPrefix+ext1196C); d != nil {
		t.Errorf("TC-1196-35: a declaration for ext-1196-c: %v", d)
	}
	if rows, err := r.groupAppRows.All(t.Context()); err != nil || rows[f.gid] != nil {
		t.Errorf("TC-1196-35: the record %v, %v", rows, err)
	}
	if !r.hasGroups(t, f, ext1196A, f.m) {
		t.Error("TC-1196-35: M's ext-1196-a token carries groups")
	}
}

// TC-1196-21 and TC-1196-22.
func (r *accountsRig) tc1196Listed(t *testing.T) {
	f := r.fixture1196(t)
	consoleBefore, _ := r.exampleTokens(t, f.ids[baselineConsole], f.m)
	refused := map[string][]string{}
	for _, c := range []string{"rasputin-mesh", "rasputin-account", baselineConsole} {
		refused[c] = r.mappers(t, f, c)
	}
	succeeded(t, "set_group_apps [ext-1196-a]", r.setGroupApps(t, f.gid, ext1196A))

	d := r.declaration(t, flows.GroupsAttrPrefix+ext1196A)
	if d == nil || !flows.SameJSON(d["permissions"], flows.AdminOnlyPermissions()) || d["multivalued"] != true {
		t.Errorf("TC-1196-21: the declaration %v", d)
	}
	t.Logf("TC-1196-21 T327: the declaration %v", d)
	if !r.hasGroups(t, f, ext1196A, f.m, "Family") {
		t.Error("TC-1196-21: M's ext-1196-a tokens don't carry groups [Family]")
	}
	consoleAfter, _ := r.exampleTokens(t, f.ids[baselineConsole], f.m)
	if _, ok := consoleAfter["groups"]; ok || !reflect.DeepEqual(consoleAfter["rasputin_roles"], consoleBefore["rasputin_roles"]) {
		t.Errorf("TC-1196-21: the console token %v, before %v", consoleAfter, consoleBefore)
	}
	g2 := r.group1195(t, "Kids")
	t.Cleanup(func() { _ = r.groupAppRows.Delete(context.WithoutCancel(t.Context()), g2) })
	r.joinGroup(t, f.extra, g2)
	succeeded(t, "set_group_apps G2 [ext-1196-a]", r.setGroupApps(t, g2, ext1196A))
	if !r.hasGroups(t, f, ext1196A, f.extra, "Family", "Kids") {
		t.Error("TC-1196-21: a member of G and G2 doesn't carry both names")
	}

	if !r.hasGroups(t, f, ext1196B, f.m) {
		t.Error("TC-1196-22: M's ext-1196-b tokens carry groups")
	}
	for c, code := range map[string]string{"rasputin-mesh": "group_app_unknown", "rasputin-account": "group_app_unknown",
		baselineConsole: "group_app_takes_role"} {
		b, _ := json.Marshal(accounts.GroupAppsSpec{GroupID: f.gid, Clients: []string{c}})
		_, _, err := r.ask(t, r.actor, accounts.KindSetGroupApps, string(b), "")
		var dr *accounts.DefinitionRefused
		if !errors.As(err, &dr) || dr.Code != code {
			t.Errorf("TC-1196-22 %s: %v, want %s", c, err, code)
		}
		if got := r.mappers(t, f, c); !slices.Equal(got, refused[c]) {
			t.Errorf("TC-1196-22 %s: the mappers %v, before %v", c, got, refused[c])
		}
	}
	if d := r.declaration(t, flows.GroupsAttrPrefix+baselineConsole); d != nil {
		t.Errorf("TC-1196-22: a console declaration %v", d)
	}
}

// TC-1196-23: set_groups takes M out of G.
func (r *accountsRig) tc1196MemberRemoved(t *testing.T) {
	f := r.fixture1196(t)
	succeeded(t, "set_group_apps [ext-1196-a]", r.setGroupApps(t, f.gid, ext1196A))
	succeeded(t, "set_groups leaving G", r.submitted(t, r.actor, accounts.KindSetGroups, `{"accountId":"`+f.m+`","groupIds":[]}`, ""))
	if !r.hasGroups(t, f, ext1196A, f.m) || len(r.groupsAttrs(t, f.m)) != 0 {
		t.Errorf("TC-1196-23: M after leaving: %v", r.groupsAttrs(t, f.m))
	}
	if !r.hasGroups(t, f, ext1196A, f.extra, "Family") {
		t.Error("TC-1196-23: the other member lost groups [Family]")
	}
}

// TC-1196-24: an emptied list and a deleted group.
func (r *accountsRig) tc1196Unlisted(t *testing.T) {
	f := r.fixture1196(t)
	succeeded(t, "set_group_apps [ext-1196-a]", r.setGroupApps(t, f.gid, ext1196A))
	succeeded(t, "set_group_apps []", r.setGroupApps(t, f.gid))
	for _, sub := range []string{f.m, f.extra} {
		if len(r.groupsAttrs(t, sub)) != 0 || !r.hasGroups(t, f, ext1196A, sub) {
			t.Errorf("TC-1196-24 []: %s holds %v", sub, r.groupsAttrs(t, sub))
		}
	}
	succeeded(t, "set_group_apps [ext-1196-a] again", r.setGroupApps(t, f.gid, ext1196A))
	j := r.submitted(t, r.actor, accounts.KindDeleteGroup, spec("groupId", f.gid), "")
	succeeded(t, "delete_group", j)
	steps, err := r.ledger.ListSteps(t.Context(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*jobs.JobStep{}
	var names []string
	for _, s := range steps {
		byName[s.Name] = s
		names = append(names, s.Name)
	}
	cs, ga := byName[accounts.StepConsoleSessions], byName[accounts.StepGroupApps]
	if cs == nil || ga == nil || cs.Seq > ga.Seq || cs.FinishedAt == nil || ga.StartedAt == nil || cs.FinishedAt.After(*ga.StartedAt) {
		t.Errorf("TC-1196-24: the delete's steps %v", names)
	}
	for _, sub := range []string{f.m, f.extra} {
		if len(r.groupsAttrs(t, sub)) != 0 || !r.hasGroups(t, f, ext1196A, sub) {
			t.Errorf("TC-1196-24 the delete: %s holds %v", sub, r.groupsAttrs(t, sub))
		}
	}
}

// drained is whether the drain delivered an admin event of the type and
// path, and, when op is set, that operation.
func (r *accountsRig) drained(typ, op, path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.adminEvents, func(e events.AdminEvent) bool {
		return e.ResourceType == typ && e.ResourcePath == path && (op == "" || e.OperationType == op)
	})
}

// TC-1196-25 (T328): a rename, an attribute edit and a delete outside the
// api, and the shapes of their admin events.
func (r *accountsRig) tc1196Outside(t *testing.T) {
	f := r.fixture1196(t)
	succeeded(t, "set_group_apps [ext-1196-a]", r.setGroupApps(t, f.gid, ext1196A))
	api := r.admin(t)
	api.must(http.StatusNoContent, http.MethodPut, "/groups/"+f.gid, map[string]any{"name": "Household"})
	r.settle(t)
	if !r.hasGroups(t, f, ext1196A, f.m, "Household") {
		t.Error("TC-1196-25: the rename didn't reach M's token")
	}
	if !r.drained("GROUP", "", "groups/"+f.gid) {
		t.Errorf("TC-1196-25 T328: no GROUP groups/%s event for the rename", f.gid)
	}
	r.putAttr(t, f.m, "tc1196_note", "x")
	r.settle(t)
	if !r.drained("USER", "UPDATE", "users/"+f.m) {
		t.Errorf("TC-1196-25 T328: no USER UPDATE users/%s event", f.m)
	}
	r.mu.Lock()
	before := len(r.adminEvents)
	r.mu.Unlock()
	api.must(http.StatusNoContent, http.MethodDelete, "/groups/"+f.gid, nil)
	r.settle(t)
	r.mu.Lock()
	var del bool
	for _, e := range r.adminEvents[before:] {
		del = del || (e.ResourceType == "GROUP" && e.ResourcePath == "groups/"+f.gid && e.OperationType == "DELETE")
	}
	r.mu.Unlock()
	if !del {
		t.Errorf("TC-1196-25 T328: no GROUP DELETE groups/%s event", f.gid)
	}
	if len(r.groupsAttrs(t, f.m)) != 0 || !r.hasGroups(t, f, ext1196A, f.m) {
		t.Errorf("TC-1196-25: after the delete M holds %v", r.groupsAttrs(t, f.m))
	}
}

// TC-1196-26 (T327): no value, no key; a removed value put back; a value a
// non-member was given removed.
func (r *accountsRig) tc1196Edited(t *testing.T) {
	f := r.fixture1196(t)
	succeeded(t, "set_group_apps [ext-1196-a]", r.setGroupApps(t, f.gid, ext1196A))
	if !slices.Contains(r.mappers(t, f, ext1196A), flows.GroupsMapperName) {
		t.Fatalf("TC-1196-26: ext-1196-a's mappers %v", r.mappers(t, f, ext1196A))
	}
	outside, _ := r.member1195(t, "acct-1196-o")
	if !r.hasGroups(t, f, ext1196A, outside) {
		t.Error("TC-1196-26 T327: an account in no listing group gets a groups key")
	}
	attr := flows.GroupsAttrPrefix + ext1196A
	r.putAttr(t, f.m, attr)
	r.settle(t)
	if got := r.groupsAttrs(t, f.m); !slices.Equal(got[attr], []string{"Family"}) || !r.hasGroups(t, f, ext1196A, f.m, "Family") {
		t.Errorf("TC-1196-26: M's attribute after settle %v", got)
	}
	r.putAttr(t, outside, attr, "Family")
	r.settle(t)
	if got := r.groupsAttrs(t, outside); len(got) != 0 || !r.hasGroups(t, f, ext1196A, outside) {
		t.Errorf("TC-1196-26: the non-member's attribute after settle %v", got)
	}
}
