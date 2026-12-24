package audit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// geekdojo/geekdojo-brain#1289: the role-definition record, the 1 KiB bound
// on a role's operations, and role_effective's added fields.

// refsOf is the first n assignable operations, with their names.
func refsOf(n int) []authz.OperationRef {
	var out []authz.OperationRef
	for _, v := range authz.OperationList() {
		if v.Assignable && len(out) < n {
			out = append(out, authz.OperationRef{No: v.No, Name: v.Name})
		}
	}
	return out
}

func encoded(t *testing.T, d Detail) []byte {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TC-1289-24 (the record's half): a role_definition event's record is
// class role-definition in the actions budget, its target the role, with
// no subject, and its detail names no role.
func TestFromJobEvent_TC1289_24(t *testing.T) {
	data, _ := json.Marshal(RoleDefinition{Role: "r-128900000001", Change: "edit", Before: refsOf(2), After: refsOf(1)})
	rec, err := FromJobEvent("j1", 7, EventRoleDefinition, "admin-a", data)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Class != ClassRoleDefinition || rec.TargetKind != "role" || rec.TargetID != "r-128900000001" || rec.Subject != "" ||
		rec.Actor != "admin-a" || budgetOf(rec) != "actions" || !KnownEvent(EventRoleDefinition) {
		t.Errorf("record %+v, budget %s", rec, budgetOf(rec))
	}
	d, ok := rec.Detail.(RoleDefinition)
	if !ok || len(d.Before) != 2 || len(d.After) != 1 || d.Change != "edit" {
		t.Errorf("detail %+v", rec.Detail)
	}
	if _, err := FromJobEvent("j1", 8, EventRoleDefinition, "admin-a", json.RawMessage(`{`)); err == nil {
		t.Error("data that doesn't decode was recorded")
	}
}

// TC-1289-25: a small edit records before and after with names; a one-
// operation edit of a 60-operation role records added and removed with
// names; a duplicate of Administrator records numbers only; an Operator
// holder's role_effective fits; the recorder refuses none.
func TestBoundOps_TC1289_25(t *testing.T) {
	h := newHarness(t, bigCaps)
	admin := authz.NewRoleTable(nil).Gives([]string{"admin"}).Operations()
	operator := authz.NewRoleTable(nil).Gives([]string{"operator"}).Operations()
	sixty := refsOf(60)
	for name, c := range map[string]struct {
		ev   RoleDefinition
		tier string
	}{
		"a small edit":           {RoleDefinition{Role: "r-1", Change: "edit", Before: refsOf(5), After: refsOf(4)}, "sets"},
		"one operation of sixty": {RoleDefinition{Role: "r-2", Change: "edit", Before: sixty, After: sixty[:59]}, "names"},
		"Administrator's copy":   {RoleDefinition{Role: "r-3", Change: "define", Before: []authz.OperationRef{}, After: admin}, "numbers"},
	} {
		data, _ := json.Marshal(c.ev)
		rec, err := FromJobEvent("j-"+c.ev.Role, 1, EventRoleDefinition, "admin-a", data)
		if err != nil {
			t.Fatal(err)
		}
		d := rec.Detail.(RoleDefinition)
		b := encoded(t, d)
		var got string
		switch {
		case d.Before != nil && d.After != nil:
			got = "sets"
		case len(d.Added)+len(d.Removed) > 0:
			got = "names"
		case len(d.AddedNo)+len(d.RemovedNo) > 0:
			got = "numbers"
		}
		if got != c.tier || len(b) > maxDetail {
			t.Errorf("%s: tier %s, %d bytes", name, got, len(b))
		}
		h.record(rec)
	}
	gained := append(append([]authz.OperationRef{}, operator...), authz.OperationRef{No: authz.OperationNamed("accounts.disable"), Name: "accounts.disable"})
	data, _ := json.Marshal(RoleEffective{Account: "p-1", Before: []string{"operator", "r-4"}, After: []string{"operator", "r-4"}, Cause: "role_edit",
		RoleID: "r-4", OpsBefore: operator, OpsAfter: gained})
	rec, err := FromJobEvent("j-eff", 1, EventRoleEffective, "admin-a", data)
	if err != nil {
		t.Fatal(err)
	}
	if b := encoded(t, rec.Detail); len(b) > maxDetail {
		t.Errorf("role_effective: %d bytes", len(b))
	}
	if err := h.rec.Record(context.Background(), rec); err != nil {
		t.Errorf("role_effective refused: %v", err)
	}
}

// TC-1289-26 (the encoding's half): a role_effective from another kind
// encodes byte for byte as before the role fields were added.
func TestRoleEffective_TC1289_26_Golden(t *testing.T) {
	for d, want := range map[*RoleEffective]string{
		{Account: "p-1", Before: []string{"viewer"}, After: []string{"operator"}, Cause: "set_roles"}:   `{"account":"p-1","before":["viewer"],"after":["operator"],"cause":"set_roles"}`,
		{Account: "p-2", Before: []string{}, After: []string{"viewer"}, Cause: "group", GroupID: "g-1"}: `{"account":"p-2","before":[],"after":["viewer"],"cause":"group","groupId":"g-1"}`,
	} {
		if b := encoded(t, *d); string(b) != want {
			t.Errorf("encoded %s, want %s", b, want)
		}
		data, _ := json.Marshal(*d)
		rec, err := FromJobEvent("j", 1, EventRoleEffective, "a", data)
		if err != nil || string(encoded(t, rec.Detail)) != want || strings.Contains(want, "ops") {
			t.Errorf("recorded %s, %v", encoded(t, rec.Detail), err)
		}
	}
}
