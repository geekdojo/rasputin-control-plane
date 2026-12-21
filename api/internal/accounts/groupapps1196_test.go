package accounts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// Roles on groups 3 (geekdojo/geekdojo-brain#1196): the apps a group can
// list, the one refusal check, what each member must hold, the record and
// the identity-service calls.

// The fixture apps: two groups-shaped outside apps, a groups-shaped
// catalog-style app, a role-shaped app and Rasputin's console.
var (
	gaA       = GroupApp{ClientID: "ext-a", Name: "App A", Shape: ShapeGroups}
	gaB       = GroupApp{ClientID: "ext-b", Name: "Proxmox", Shape: ShapeGroups}
	gaG       = GroupApp{ClientID: "app-g", Name: "Gitea", Shape: ShapeGroups}
	gaR       = GroupApp{ClientID: "app-r", Name: "Immich", Shape: ShapeRole}
	gaConsole = GroupApp{ClientID: consoleClient, Name: "Rasputin", Shape: ShapeRole}
)

func appsByID(t *testing.T, apps ...GroupApp) map[string]GroupApp {
	t.Helper()
	m, err := groupAppsOf(context.Background(), StaticGroupApps(apps))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TC-1196-01: every client no source lists, the plumbing clients and the
// identity service's built-ins among them, is group_app_unknown with its
// sentence, in the step's check and the request-time check alike (the one
// groupAppRefusal); no group_app_refused code exists.
func TestGroupApps_TC1196_01_RefusedClients(t *testing.T) {
	apps := appsByID(t, gaConsole, gaA, GroupApp{ClientID: "app-a", Name: "Catalog A", Shape: ShapeGroups})
	for _, id := range []string{"rasputin-account", "rasputin-mesh", "rasputin-reset-home", "rasputin-reset-app", "rasputin-admin",
		"account", "account-console", "admin-cli", "broker", "security-admin-console", ""} {
		ref := groupAppRefusal([]string{id}, apps)
		if ref == nil || ref.Code != "group_app_unknown" || ref.Sentence != "One of the chosen apps can't receive groups, so nothing was changed." {
			t.Errorf("TC-1196-01 %q: %+v", id, ref)
		}
		var dr *DefinitionRefused
		err := checkDefinition(context.Background(), KindSetGroupApps, []byte(`{"groupId":"g","clients":["`+id+`"]}`), nil, StaticGroupApps{gaConsole, gaA})
		if !errors.As(err, &dr) || dr.Code != "group_app_unknown" {
			t.Errorf("TC-1196-01 %q at request time: %v", id, err)
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "group_app_refused") {
			t.Errorf("TC-1196-01: %s holds the code group_app_refused", f)
		}
	}
}

// failingGroupApps is a source whose read fails.
type failingGroupApps struct{}

func (failingGroupApps) GroupApps(context.Context) ([]GroupApp, error) {
	return nil, errors.New("down")
}

// TC-1196-02: the source is the only allowlist and fails closed: an
// unlisted, nil or empty source refuses; a duplicate, an empty id or name,
// the zero shape and an unknown one are errors; a prefix means nothing.
func TestGroupApps_TC1196_02_SourceFailsClosed(t *testing.T) {
	ctx := context.Background()
	for what, src := range map[string]GroupAppSource{"unlisted": StaticGroupApps{gaA}, "nil": nil, "no outside apps": NoOutsideApps{}} {
		m, err := groupAppsOf(ctx, src)
		if err != nil {
			t.Fatal(err)
		}
		if ref := groupAppRefusal([]string{"ext-9"}, m); ref == nil || ref.Code != "group_app_unknown" {
			t.Errorf("TC-1196-02 %s: %+v", what, ref)
		}
	}
	for what, src := range map[string]GroupAppSource{
		"duplicate across sources": GroupAppSources{StaticGroupApps{gaA}, StaticGroupApps{gaA}},
		"empty client id":          StaticGroupApps{{Name: "X", Shape: ShapeGroups}},
		"empty name":               StaticGroupApps{{ClientID: "x", Shape: ShapeGroups}},
		"zero shape":               StaticGroupApps{{ClientID: "x", Name: "X"}},
		"shape both":               StaticGroupApps{{ClientID: "x", Name: "X", Shape: "both"}},
		"a failed read":            GroupAppSources{StaticGroupApps{gaA}, failingGroupApps{}},
	} {
		if _, err := groupAppsOf(ctx, src); err == nil {
			t.Errorf("TC-1196-02 %s: read without an error", what)
		}
		var dr *DefinitionRefused
		err := checkDefinition(ctx, KindSetGroupApps, []byte(`{"groupId":"g","clients":[]}`), nil, src)
		if err == nil || errors.As(err, &dr) {
			t.Errorf("TC-1196-02 %s at request time: %v, want an error", what, err)
		}
	}
	m, err := groupAppsOf(ctx, GroupAppSources{StaticGroupApps{{ClientID: "zz-c", Name: "ZZ", Shape: ShapeGroups}}, NoOutsideApps{}})
	if err != nil {
		t.Fatal(err)
	}
	if ref := groupAppRefusal([]string{"zz-c"}, m); ref != nil {
		t.Errorf("TC-1196-02 a prefix has meaning: %+v", ref)
	}
}

// TC-1196-04: what each member must hold, from the groups, their members,
// the rows and the apps.
func TestGroupApps_TC1196_04_WantGroupsAttrs(t *testing.T) {
	apps := appsByID(t, gaA, gaB, gaR, gaConsole)
	groups := []Group{{ID: "g1", Name: "G1"}, {ID: "g2", Name: "G2"}, {ID: "g3", Name: "admin"}}
	members := map[string][]string{"g1": {"m1", "m2"}, "g2": {"m1"}, "g3": {"m3"}, "gone": {"m4"}}
	rows := map[string][]string{
		"g1":   {"ext-a", "ext-b", "ext-unlisted", "app-r", consoleClient},
		"g2":   {"ext-a"},
		"g3":   {"ext-a"},
		"gone": {"ext-a"},
	}
	got := wantGroupsAttrs(groups, members, rows, apps)
	want := map[string]map[string][]string{
		"m1": {"rasputin_groups_ext-a": {"G1", "G2"}, "rasputin_groups_ext-b": {"G1"}},
		"m2": {"rasputin_groups_ext-a": {"G1"}, "rasputin_groups_ext-b": {"G1"}},
		"m3": {"rasputin_groups_ext-a": {"admin"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TC-1196-04: %v, want %v", got, want)
	}
}

// TC-1196-19: the record round-trips on a real rasputin.db, sorted with no
// repeat; an empty group id is refused; opening it on a previous release's
// database creates the table and leaves group_roles as it was.
func TestGroupApps_TC1196_19_Record(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	d, err := OpenDesignations(ctx, path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := d.GroupRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := roles.Set(ctx, "G", []string{"viewer", "operator"}); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	// The previous release's database: group_roles rows, no group_apps.
	if d, err = OpenDesignations(ctx, path, time.Now); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	var n int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = 'group_apps'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("TC-1196-19: group_apps before opening: %d, %v", n, err)
	}
	g, err := d.GroupApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if roles, err = d.GroupRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if all, err := roles.All(ctx); err != nil || !reflect.DeepEqual(all, map[string][]string{"G": {"operator", "viewer"}}) {
		t.Errorf("TC-1196-19: group_roles after opening group_apps: %v, %v", all, err)
	}
	if err := g.Set(ctx, "G", []string{"ext-b", "ext-a", "ext-b"}); err != nil {
		t.Fatal(err)
	}
	if err := g.Set(ctx, "H", []string{"ext-a"}); err != nil {
		t.Fatal(err)
	}
	if all, err := g.All(ctx); err != nil || !reflect.DeepEqual(all, map[string][]string{"G": {"ext-a", "ext-b"}, "H": {"ext-a"}}) {
		t.Errorf("TC-1196-19: All %v, %v", all, err)
	}
	if err := g.Delete(ctx, "G"); err != nil {
		t.Fatal(err)
	}
	if all, err := g.All(ctx); err != nil || !reflect.DeepEqual(all, map[string][]string{"H": {"ext-a"}}) {
		t.Errorf("TC-1196-19: after Delete %v, %v", all, err)
	}
	if err := g.Set(ctx, "", []string{"ext-a"}); err == nil {
		t.Error("TC-1196-19: an empty group id was recorded")
	}
	if all, err := roles.All(ctx); err != nil || !reflect.DeepEqual(all, map[string][]string{"G": {"operator", "viewer"}}) {
		t.Errorf("TC-1196-19: group_roles at the end: %v, %v", all, err)
	}
}

// mappersOf is the fake client's own mappers.
func (c *changeHarness) mappersOf(client string) []map[string]any {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	return slices.Clone(c.kc.defs.clientMappers["uuid-"+client])
}

// seedMapper gives the fake client a mapper of its own.
func (c *changeHarness) seedMapper(client string, m map[string]any) {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	if c.kc.defs.clientMappers == nil {
		c.kc.defs.clientMappers = map[string][]map[string]any{}
	}
	m["id"] = c.kc.defs.next("seed")
	c.kc.defs.clientMappers["uuid-"+client] = append(c.kc.defs.clientMappers["uuid-"+client], m)
}

// seedProfileAttr gives the fake profile the attribute m.
func (c *changeHarness) seedProfileAttr(m map[string]any) {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	if c.kc.defs.profile == nil {
		c.kc.defs.profile = map[string]any{"attributes": []any{map[string]any{"name": "username"}}}
	}
	attrs, _ := c.kc.defs.profile["attributes"].([]any)
	c.kc.defs.profile["attributes"] = append(attrs, m)
}

// claimXMapper and emailMapper are other mappers a client carries.
func claimXMapper() map[string]any {
	return map[string]any{"name": "claim x", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
		"config": map[string]any{"user.attribute": "claim_x", "claim.name": "x"}}
}

func emailMapper() map[string]any {
	return map[string]any{"name": "email", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-property-mapper",
		"config": map[string]any{"user.attribute": "email", "claim.name": "email"}}
}

// TC-1196-20: EnsureGroupsClient and GroupsClaimTaken against the fake
// Admin API: the declaration and the mapper they write, replaced never
// duplicated, every other attribute and mapper as read, a read-back that
// lacks either ErrNotKept, an unknown client an error.
func TestUsers_TC1196_20_EnsureGroupsClient(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.addAppClients("ext-a", "ext-b")
	u := h.defUsers
	ctx := t.Context()
	h.seedProfileAttr(map[string]any{"name": "pet", "permissions": map[string]any{"view": []any{"user"}}})
	h.seedMapper("ext-a", claimXMapper())
	h.seedMapper("ext-a", emailMapper())
	before := h.mappersOf("ext-a")
	if taken, err := u.GroupsClaimTaken(ctx, "ext-a"); err != nil || taken {
		t.Errorf("TC-1196-20: claim taken by other claims: %v, %v", taken, err)
	}
	if err := u.EnsureGroupsClient(ctx, "ext-a"); err != nil {
		t.Fatal(err)
	}
	decl := h.kc.profileAttr("rasputin_groups_ext-a")
	if decl == nil || !flows.SameJSON(decl["permissions"], flows.AdminOnlyPermissions()) || decl["multivalued"] != true {
		t.Errorf("TC-1196-20: the declaration %v", decl)
	}
	if h.kc.profileAttr("pet") == nil || h.kc.profileAttr("username") == nil {
		t.Error("TC-1196-20: the profile PUT dropped another attribute")
	}
	after := h.mappersOf("ext-a")
	if len(after) != 3 || !reflect.DeepEqual(after[:2], before) {
		t.Errorf("TC-1196-20: the other mappers changed: %v", after)
	}
	m := after[2]
	cfg := map[string]string{}
	for k, v := range m["config"].(map[string]any) {
		cfg[k] = v.(string)
	}
	if m["name"] != flows.GroupsMapperName || m["protocolMapper"] != "oidc-usermodel-attribute-mapper" ||
		!reflect.DeepEqual(cfg, flows.GroupsMapperConfig("rasputin_groups_ext-a")) {
		t.Errorf("TC-1196-20: the mapper %v", m)
	}
	if taken, err := u.GroupsClaimTaken(ctx, "ext-a"); err != nil || taken {
		t.Errorf("TC-1196-20: only rasputin groups writes groups: %v, %v", taken, err)
	}
	// Again, over a declaration with other permissions: replaced, the
	// mapper replaced, not duplicated.
	h.kc.mu.Lock()
	attrs := h.kc.defs.profile["attributes"].([]any)
	for _, a := range attrs {
		if x := a.(map[string]any); x["name"] == "rasputin_groups_ext-a" {
			x["permissions"] = map[string]any{"view": []any{"admin", "user"}, "edit": []any{"admin", "user"}}
		}
	}
	h.kc.mu.Unlock()
	if err := u.EnsureGroupsClient(ctx, "ext-a"); err != nil {
		t.Fatal(err)
	}
	if decl := h.kc.profileAttr("rasputin_groups_ext-a"); !flows.SameJSON(decl["permissions"], flows.AdminOnlyPermissions()) {
		t.Errorf("TC-1196-20: the declaration was not replaced: %v", decl)
	}
	n := 0
	for _, a := range h.kc.defs.profile["attributes"].([]any) {
		if a.(map[string]any)["name"] == "rasputin_groups_ext-a" {
			n++
		}
	}
	if n != 1 || len(h.mappersOf("ext-a")) != 3 || h.log.exact("mapper-put:uuid-ext-a") != 1 {
		t.Errorf("TC-1196-20: %d declarations, %d mappers, %d mapper PUTs", n, len(h.mappersOf("ext-a")), h.log.exact("mapper-put:uuid-ext-a"))
	}
	// A mapper the identity service doesn't keep is ErrNotKept.
	h.kc.mu.Lock()
	h.kc.defs.dropMapperWrite = true
	h.kc.mu.Unlock()
	if err := u.EnsureGroupsClient(ctx, "ext-b"); !errors.Is(err, ErrNotKept) {
		t.Errorf("TC-1196-20: a mapper not kept: %v", err)
	}
	// A declaration the identity service doesn't keep is ErrNotKept.
	h.kc.mu.Lock()
	h.kc.defs.dropMapperWrite = false
	h.kc.mu.Unlock()
	dropProfile := &profileDropper{kc: h.kc}
	du, err := NewUsers(UsersDeps{Admin: dropProfile, Realm: realm, ConsoleClient: consoleClient})
	if err != nil {
		t.Fatal(err)
	}
	h.kc.addAppClients("ext-c")
	if err := du.EnsureGroupsClient(ctx, "ext-c"); !errors.Is(err, ErrNotKept) {
		t.Errorf("TC-1196-20: a declaration not kept: %v", err)
	}
	for _, f := range []func(context.Context, string) error{
		u.EnsureGroupsClient,
		func(ctx context.Context, c string) error { _, err := u.GroupsClaimTaken(ctx, c); return err },
	} {
		if err := f(ctx, "ext-unknown"); err == nil {
			t.Error("TC-1196-20: an unknown client answered")
		}
	}
	h.seedMapper("ext-b", map[string]any{"name": "proxmox groups", "protocolMapper": "oidc-group-membership-mapper",
		"config": map[string]any{"claim.name": "groups"}})
	if taken, err := u.GroupsClaimTaken(ctx, "ext-b"); err != nil || !taken {
		t.Errorf("TC-1196-20: another mapper writing groups: %v, %v", taken, err)
	}
}

// profileDropper is the fake Admin API answering a profile PUT and keeping
// nothing.
type profileDropper struct{ kc *fakeKC }

func (p *profileDropper) Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error) {
	if method == "PUT" && strings.HasSuffix(path, "/users/profile") {
		return idclient.Response{Status: 204}, nil
	}
	return appsAdmin{k: p.kc}.Admin(ctx, method, path, in, out)
}

// TC-1196-09 (the Users part): SetGroupsAttrs makes want the whole
// rasputin_groups_* set and leaves every other attribute as read; a value
// not kept is ErrNotKept; a gone account wraps idclient.ErrNotFound.
func TestUsers_TC1196_09_SetGroupsAttrs(t *testing.T) {
	h := newChangeHarness(t)
	u := h.defUsers
	ctx := t.Context()
	h.kc.mu.Lock()
	attrs := h.kc.users[target].rep["attributes"].(map[string]any)
	attrs["claim_x"] = []any{"v"}
	attrs[AttrNetwork] = []any{"lan", "wifi"}
	attrs["rasputin_groups_ext-old"] = []any{"Old"}
	h.kc.mu.Unlock()
	want := map[string][]string{"rasputin_groups_ext-a": {"Family", "Kids"}}
	if err := u.SetGroupsAttrs(ctx, target, want); err != nil {
		t.Fatal(err)
	}
	got, err := u.GroupsAttrs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got[target], want) || len(got) != 1 {
		t.Errorf("TC-1196-09: the groups attributes %v", got)
	}
	for name, v := range map[string]string{"claim_x": "v", AttrNetwork: "lan,wifi", AttrAppRole: "user", "rasputin_second_step_any": "true"} {
		if a := h.attr(target, name); a != v {
			t.Errorf("TC-1196-09: %s is %q after the write, want %q", name, a, v)
		}
	}
	h.kc.keepNothing = true
	if err := u.SetGroupsAttrs(ctx, target, map[string][]string{"rasputin_groups_ext-a": {"Other"}}); !errors.Is(err, ErrNotKept) {
		t.Errorf("TC-1196-09: a write not kept: %v", err)
	}
	h.kc.keepNothing = false
	if err := u.SetGroupsAttrs(ctx, "nobody", want); !errors.Is(err, idclient.ErrNotFound) {
		t.Errorf("TC-1196-09: a gone account: %v", err)
	}
	if decl, err := u.DeclaredGroupsAttrs(ctx); err != nil || len(decl) != 0 {
		t.Errorf("TC-1196-09: declared before any: %v, %v", decl, err)
	}
	h.seedProfileAttr(groupsDeclaration("rasputin_groups_ext-a"))
	if decl, err := u.DeclaredGroupsAttrs(ctx); err != nil || !reflect.DeepEqual(decl, map[string]bool{"rasputin_groups_ext-a": true}) {
		t.Errorf("TC-1196-09: declared %v, %v", decl, err)
	}
}

// sentence checks: each refusal template names the app and is a sentence.
func TestGroupApps_Sentences(t *testing.T) {
	for _, s := range []string{fmt.Sprintf(sentenceGroupAppTakesRole, "Rasputin"), fmt.Sprintf(sentenceGroupAppClaimTaken, "Proxmox"),
		sentenceGroupAppUnknown, sentenceGroupGone, sentenceGroupAppsRecord, sentenceGroupAppsSync} {
		if !strings.HasSuffix(s, ".") || strings.ToUpper(s[:1]) != s[:1] || strings.Contains(s, "%") {
			t.Errorf("not a sentence: %q", s)
		}
	}
	if got := fmt.Sprintf(sentenceGroupAppTakesRole, "Rasputin"); got != "Rasputin gets access from a role, not from group names, so it can't be chosen for a group. Nothing was changed." {
		t.Errorf("F-1196-17: %q", got)
	}
}
