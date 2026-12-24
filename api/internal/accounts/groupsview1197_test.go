package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// Roles on groups 4 (geekdojo/geekdojo-brain#1197): the groups read carries
// each group's apps and the apps a group can list, through the one rule the
// sync uses, and fails closed.

type viewGroups struct {
	gs  []Group
	err error
}

func (v viewGroups) Groups(context.Context) ([]Group, error) { return v.gs, v.err }

type viewRecord struct {
	rows map[string][]string
	err  error
}

func (v viewRecord) All(context.Context) (map[string][]string, error) { return v.rows, v.err }

type failingSource struct{}

func (failingSource) GroupApps(context.Context) ([]GroupApp, error) { return nil, errors.New("down") }

// viewFixture is TC-1197-22's given: g1, g2 and g3; g1 lists app-a, an
// unlisted app and the role-shaped console, and a gone group lists app-a.
func viewFixture() GroupsViewDeps {
	return GroupsViewDeps{
		Groups: viewGroups{gs: []Group{{ID: "g1", Name: "Family", Roles: []string{"operator"}}, {ID: "g2", Name: "Kids"},
			{ID: "g3", Name: "Staff", Roles: []string{"viewer"}}}},
		Record: viewRecord{rows: map[string][]string{"g1": {"rasputin-console", "app-gone", "app-a", "app-a"}, "gone-group": {"app-a"}}},
		Apps: StaticGroupApps{{ClientID: "rasputin-console", Name: "Rasputin", Shape: ShapeRole},
			{ClientID: "app-a", Name: "Mealie", Shape: ShapeGroups}},
	}
}

// TC-1197-22: clients holds only the rows that count (an unlisted app, a
// role-shaped app and a gone group's rows are dropped); roles are as the
// lister gives them; apps is sorted by name then client id; neither list is
// ever nil.
func TestGroupsView_TC1197_22_Page(t *testing.T) {
	v, err := NewGroupsView(viewFixture())
	if err != nil {
		t.Fatal(err)
	}
	page, err := v.Page(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ops := func(roles ...string) []authz.OperationRef { return (*authz.RoleTable)(nil).Gives(roles).Operations() }
	want := GroupsPage{
		Groups: []GroupRow{{ID: "g1", Name: "Family", Roles: []string{"operator"}, Clients: []string{"app-a"}, Operations: ops("operator")},
			{ID: "g2", Name: "Kids", Operations: ops()}, {ID: "g3", Name: "Staff", Roles: []string{"viewer"}, Operations: ops("viewer")}},
		Apps: []GroupAppRow{{ClientID: "app-a", Name: "Mealie", Shape: ShapeGroups},
			{ClientID: "rasputin-console", Name: "Rasputin", Shape: ShapeRole}},
	}
	if !reflect.DeepEqual(page, want) {
		t.Errorf("TC-1197-22: %+v, want %+v", page, want)
	}
	b, _ := json.Marshal(page)
	opsJSON := func(roles ...string) string { b, _ := json.Marshal(ops(roles...)); return string(b) }
	body := `{"groups":[{"id":"g1","name":"Family","roles":["operator"],"clients":["app-a"],"operations":` + opsJSON("operator") + `},` +
		`{"id":"g2","name":"Kids","operations":[]},` +
		`{"id":"g3","name":"Staff","roles":["viewer"],"operations":` + opsJSON("viewer") + `}],"apps":[{"clientId":"app-a","name":"Mealie","shape":"groups"},` +
		`{"clientId":"rasputin-console","name":"Rasputin","shape":"role"}]}`
	if string(b) != body {
		t.Errorf("TC-1197-22: the JSON %s", b)
	}
	// Two apps of one name sort by client id.
	d := viewFixture()
	d.Apps = StaticGroupApps{{ClientID: "b", Name: "Same", Shape: ShapeGroups}, {ClientID: "a", Name: "Same", Shape: ShapeRole}}
	v, _ = NewGroupsView(d)
	if page, err := v.Page(t.Context()); err != nil || page.Apps[0].ClientID != "a" || page.Apps[1].ClientID != "b" {
		t.Errorf("TC-1197-22: one name's order %+v, %v", page.Apps, err)
	}
	// No groups and no apps: two empty lists, never null.
	v, _ = NewGroupsView(GroupsViewDeps{Groups: viewGroups{}, Record: viewRecord{}, Apps: StaticGroupApps{}})
	page, err = v.Page(t.Context())
	if b, _ := json.Marshal(page); err != nil || string(b) != `{"groups":[],"apps":[]}` {
		t.Errorf("TC-1197-22: empty %s, %v", b, err)
	}
}

// TC-1197-22 (F-1197-11): countedGroupApps is the one which-rows-count rule.
func TestCountedGroupApps_TC1197_22(t *testing.T) {
	d := viewFixture()
	groups, _ := d.Groups.Groups(t.Context())
	apps, err := groupAppsOf(t.Context(), d.Apps)
	if err != nil {
		t.Fatal(err)
	}
	got := countedGroupApps(groups, d.Record.(viewRecord).rows, apps)
	if want := map[string][]string{"g1": {"app-a"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("TC-1197-22: counted %v, want %v", got, want)
	}
}

// TC-1197-23: each failure is a *ReadError with its cause and no page.
func TestGroupsView_TC1197_23_FailsClosed(t *testing.T) {
	cases := []struct {
		name, cause string
		edit        func(*GroupsViewDeps)
	}{
		{"the groups read", "groups", func(d *GroupsViewDeps) { d.Groups = viewGroups{err: errors.New("down")} }},
		{"the record", "group_apps", func(d *GroupsViewDeps) { d.Record = viewRecord{err: errors.New("down")} }},
		{"the source", "group_app_source", func(d *GroupsViewDeps) { d.Apps = failingSource{} }},
		{"a client twice", "group_app_source", func(d *GroupsViewDeps) {
			d.Apps = StaticGroupApps{{ClientID: "app-a", Name: "A", Shape: ShapeGroups}, {ClientID: "app-a", Name: "B", Shape: ShapeGroups}}
		}},
		{"no name", "group_app_source", func(d *GroupsViewDeps) {
			d.Apps = StaticGroupApps{{ClientID: "app-a", Shape: ShapeGroups}}
		}},
		{"an unknown shape", "group_app_source", func(d *GroupsViewDeps) {
			d.Apps = StaticGroupApps{{ClientID: "app-a", Name: "A", Shape: "claims"}}
		}},
	}
	for _, c := range cases {
		d := viewFixture()
		c.edit(&d)
		v, err := NewGroupsView(d)
		if err != nil {
			t.Fatal(err)
		}
		page, err := v.Page(t.Context())
		var re *ReadError
		if !errors.As(err, &re) || re.Cause != c.cause || page.Groups != nil || page.Apps != nil {
			t.Errorf("TC-1197-23 %s: %+v, %v, want cause %s and no page", c.name, page, err, c.cause)
		}
	}
}

// NewGroupsView refuses a nil collaborator.
func TestNewGroupsView_TC1197_23_NilRefused(t *testing.T) {
	for _, edit := range []func(*GroupsViewDeps){
		func(d *GroupsViewDeps) { d.Groups = nil },
		func(d *GroupsViewDeps) { d.Record = nil },
		func(d *GroupsViewDeps) { d.Apps = nil },
	} {
		d := viewFixture()
		edit(&d)
		if v, err := NewGroupsView(d); v != nil || err == nil {
			t.Errorf("a nil collaborator: %v, %v", v, err)
		}
	}
}
