package accounts

import (
	"reflect"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// assertGroupsMapperBody fails unless m is the body flows.GroupsMapper(client)
// renders, with consentRequired false and the id the fake gave it.
func assertGroupsMapperBody(t *testing.T, stage string, m map[string]any, client string) {
	t.Helper()
	want := flows.GroupsMapper(client)
	cfg := map[string]string{}
	for k, v := range m["config"].(map[string]any) {
		cfg[k], _ = v.(string)
	}
	if m["name"] != want.Name || m["protocol"] != want.Protocol || m["protocolMapper"] != want.ProtocolMapper ||
		m["consentRequired"] != false || !reflect.DeepEqual(cfg, want.Config) {
		t.Errorf("TC-1205-11 %s: body %v, want flows.GroupsMapper(%s) with consentRequired false", stage, m, client)
	}
	if id, _ := m["id"].(string); id == "" {
		t.Errorf("TC-1205-11 %s: the mapper has no id: %v", stage, m)
	}
}

// TC-1205-11: EnsureGroupsClient writes flows.GroupsMapper, the one mapper a
// groups-shaped client renders, on its POST and on its PUT, and
// groupsMapperKept accepts what it wrote and nothing else.
func TestUsers_TC1205_11_EnsureGroupsClientUsesTheOneMapper(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.addAppClients("app-X")
	ctx := t.Context()
	if err := h.defUsers.EnsureGroupsClient(ctx, "app-X"); err != nil {
		t.Fatal(err)
	}
	if h.log.exact("mapper-add:uuid-app-X") != 1 {
		t.Fatalf("TC-1205-11: %d mapper POSTs, want 1", h.log.exact("mapper-add:uuid-app-X"))
	}
	ms := h.mappersOf("app-X")
	if len(ms) != 1 {
		t.Fatalf("TC-1205-11: %d mappers after the POST, want 1", len(ms))
	}
	assertGroupsMapperBody(t, "POST", ms[0], "app-X")
	if err := h.defUsers.EnsureGroupsClient(ctx, "app-X"); err != nil {
		t.Fatal(err)
	}
	if h.log.exact("mapper-put:uuid-app-X") != 1 {
		t.Fatalf("TC-1205-11: %d mapper PUTs, want 1", h.log.exact("mapper-put:uuid-app-X"))
	}
	ms = h.mappersOf("app-X")
	if len(ms) != 1 {
		t.Fatalf("TC-1205-11: %d mappers after the PUT, want 1", len(ms))
	}
	assertGroupsMapperBody(t, "PUT", ms[0], "app-X")

	kept := groupsMapperKept(flows.GroupsMapper("app-X"))
	if !kept(ms[0]) {
		t.Errorf("TC-1205-11: groupsMapperKept refused the read-back %v", ms[0])
	}
	other := groupsMapperKept(flows.GroupsMapper("app-Y"))
	if other(ms[0]) {
		t.Error("TC-1205-11: groupsMapperKept accepted another client's attribute")
	}
	renamed := map[string]any{"name": "other", "protocolMapper": ms[0]["protocolMapper"], "config": ms[0]["config"]}
	if kept(renamed) {
		t.Error("TC-1205-11: groupsMapperKept accepted a mapper of another name")
	}
}

// TC-1205-18: RemoveClient on real sqlite removes that client's rows from
// every group and nothing else; an unknown client is no error, an empty id
// is one, and so is a closed handle.
func TestGroupApps_TC1205_18_RemoveClient(t *testing.T) {
	d, _ := openDesignations(t)
	ctx := t.Context()
	g, err := d.GroupApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for gid, clients := range map[string][]string{"g1": {"app-A", "app-B"}, "g2": {"app-A"}} {
		if err := g.Set(ctx, gid, clients); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.RemoveClient(ctx, "app-A"); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"g1": {"app-B"}}
	if all, err := g.All(ctx); err != nil || !reflect.DeepEqual(all, want) {
		t.Errorf("TC-1205-18: after RemoveClient(app-A) %v, %v; want %v", all, err, want)
	}
	if err := g.RemoveClient(ctx, "app-Z"); err != nil {
		t.Errorf("TC-1205-18: an unknown client: %v", err)
	}
	if all, err := g.All(ctx); err != nil || !reflect.DeepEqual(all, want) {
		t.Errorf("TC-1205-18: after RemoveClient(app-Z) %v, %v; want %v", all, err, want)
	}
	if err := g.RemoveClient(ctx, ""); err == nil || !strings.HasPrefix(err.Error(), "group apps:") {
		t.Errorf("TC-1205-18: an empty client id: %v, want a group apps: error", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.RemoveClient(ctx, "app-B"); err == nil {
		t.Error("TC-1205-18: a closed handle removed a client")
	}
}

// F-1205-01: a groups-shaped client created makes a run due, which the next
// pass's end runs.
func TestGroupAppSync_F1205_01_ClientCreated(t *testing.T) {
	ctx := t.Context()
	r := newSyncRig(t)
	r.s.PassEnded(ctx, 1)
	if r.s.isDue() {
		t.Fatal("F-1205-01: still due after the first pass")
	}
	runs := r.users.groupsN
	r.s.ClientCreated()
	if !r.s.isDue() {
		t.Fatal("F-1205-01: ClientCreated did not make a run due")
	}
	r.s.PassEnded(ctx, 2)
	if r.s.isDue() || r.users.groupsN != runs+1 {
		t.Errorf("F-1205-01: after the pass: due %v, %d runs, want 1 more than %d", r.s.isDue(), r.users.groupsN, runs)
	}
}
