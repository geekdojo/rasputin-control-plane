package accounts

import (
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// geekdojo/geekdojo-brain#1287: several direct roles, and groups carrying
// any role, over the fake Admin API and a real rasputin.db.

const r1287 = "r-aaaaaaaaaaaa"

// TC-1287-09: SetConsoleRoles leaves exactly the set by one DELETE of what
// goes and one POST of what comes, read back; a read-back holding another
// set is ErrNotKept, and set_roles' change step fails with its sentence.
func TestUsers_TC1287_09_SetConsoleRoles(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.clientRoles = []string{r1287}
	before := len(h.kc.reqs)
	if err := h.users.SetConsoleRoles(t.Context(), target, []string{"operator", r1287}); err != nil {
		t.Fatal(err)
	}
	var methods []string
	for _, r := range h.kc.reqs[before:] {
		methods = append(methods, r.method)
	}
	if !slices.Equal(methods, []string{http.MethodDelete, http.MethodPost}) {
		t.Errorf("requests %v, want one DELETE then one POST", methods)
	}
	if got := h.log.only("remove-console", "add-console"); !slices.Equal(got,
		[]string{"remove-console:viewer", "add-console:operator", "add-console:" + r1287}) {
		t.Errorf("calls %v", got)
	}
	if got := slices.Sorted(slices.Values(h.consoleOf(target))); !slices.Equal(got, []string{"operator", r1287}) {
		t.Errorf("held %v", got)
	}
	h.kc.dropConsoleAdd = true
	if err := h.users.SetConsoleRoles(t.Context(), target, []string{"viewer"}); !errors.Is(err, ErrNotKept) {
		t.Errorf("a set not kept: %v", err)
	}
	// The read-back left target holding nothing, so operator is a raise:
	// the job runs at a fresh sign-in, on a complete account so it applies.
	h.complete(target)
	r := h.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: target, Roles: []string{"operator"}}, true, "")
	if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceNotKept {
		t.Errorf("set_roles not kept: %s %q", r.job.Status, r.job.Error)
	}
}

// TC-1287-22: the vocabulary is the guard's, not Users': SetGroupRoles,
// SetConsoleRoles and AddConsoleRole each write a custom role the console
// client holds; a name it lacks fails at the role lookup and writes nothing.
func TestUsers_TC1287_22_VocabularyMoved(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.mu.Lock()
	h.kc.defs.groups = []Group{{ID: "g", Name: "G"}}
	h.kc.clientRoles = []string{r1287}
	h.kc.mu.Unlock()
	for name, write := range map[string]func(role string) error{
		"SetGroupRoles":   func(role string) error { return h.users.SetGroupRoles(t.Context(), "g", []string{role}) },
		"SetConsoleRoles": func(role string) error { return h.users.SetConsoleRoles(t.Context(), adminA, []string{"admin", role}) },
		"AddConsoleRole":  func(role string) error { return h.users.AddConsoleRole(t.Context(), adminB, role) },
	} {
		before := len(h.kc.reqs)
		if err := write("r-ffffffffffff"); err == nil || len(h.kc.reqs) != before {
			t.Errorf("%s: a name the client lacks: %v, %d writes", name, err, len(h.kc.reqs)-before)
		}
		if err := write(r1287); err != nil || len(h.kc.reqs) == before {
			t.Errorf("%s: %v, %d writes", name, err, len(h.kc.reqs)-before)
		}
	}
	if !slices.Contains(h.rolesOf("g"), r1287) || !slices.Contains(h.consoleOf(adminA), r1287) || !slices.Contains(h.consoleOf(adminB), r1287) {
		t.Errorf("group %v, adminA %v, adminB %v", h.rolesOf("g"), h.consoleOf(adminA), h.consoleOf(adminB))
	}
}

// TC-1287-21: the record keeps the built-in roles in group_roles and every
// other in group_roles_ext; All is the union, sorted; [] leaves no row in
// either; Delete clears both; a failed ext insert changes neither table.
func TestGroupRoles_TC1287_21_Split(t *testing.T) {
	h := newChangeHarness(t)
	g := h.groupRoles
	ctx := t.Context()
	rows := func(table string) []string {
		t.Helper()
		rs, err := g.db.QueryContext(ctx, `SELECT role FROM `+table+` WHERE group_id = 'G' ORDER BY role`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rs.Close() }()
		var out []string
		for rs.Next() {
			var r string
			if err := rs.Scan(&r); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	check := func(what string, builtin, ext, all []string) {
		t.Helper()
		m, err := g.All(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if b, e := rows("group_roles"), rows("group_roles_ext"); !slices.Equal(b, builtin) || !slices.Equal(e, ext) || !slices.Equal(m["G"], all) {
			t.Errorf("%s: group_roles %v, group_roles_ext %v, All %v", what, b, e, m["G"])
		}
	}
	if err := g.Set(ctx, "G", []string{"admin", r1287, "viewer"}); err != nil {
		t.Fatal(err)
	}
	check("three", []string{"admin", "viewer"}, []string{r1287}, []string{"admin", r1287, "viewer"})
	if err := g.Set(ctx, "G", []string{r1287}); err != nil {
		t.Fatal(err)
	}
	check("custom alone", nil, []string{r1287}, []string{r1287})
	if err := g.Set(ctx, "G", []string{}); err != nil {
		t.Fatal(err)
	}
	check("none", nil, nil, nil)
	if err := g.Set(ctx, "G", []string{"operator", r1287}); err != nil {
		t.Fatal(err)
	}
	if err := g.Delete(ctx, "G"); err != nil {
		t.Fatal(err)
	}
	check("deleted", nil, nil, nil)

	// A trigger refuses the ext insert: the built-in rows the same call
	// would write roll back with it.
	if err := g.Set(ctx, "G", []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.db.ExecContext(ctx, `CREATE TRIGGER refuse_ext BEFORE INSERT ON group_roles_ext BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if err := g.Set(ctx, "G", []string{"operator", r1287}); err == nil {
		t.Error("the refused insert succeeded")
	}
	check("a failed ext insert", []string{"viewer"}, nil, []string{"viewer"})
}
