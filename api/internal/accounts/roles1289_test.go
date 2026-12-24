package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// geekdojo/geekdojo-brain#1289: the custom roles' requests, Jobs, store and
// holders.

const (
	rHelp = "r-128900000001"
	rKeep = "r-128900000002"
)

// helpers1289 is the role most cases edit and delete.
var helpers1289 = authz.RoleDef{ID: rHelp, Name: "Helpers", Ops: opsOf("jobs.read", "accounts.read")}

// TC-1289-04: an operation that isn't live and assignable is refused
// unknown_operation at request time and in the step, with nothing written;
// every assignable operation is accepted; -1 and 70000 don't decode.
func TestRoles_TC1289_04_Vocabulary(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289)
	for _, o := range []int{0, 24, 136, 138, 129, 4000, 65535} {
		ops := `[` + jsonInt(o) + `]`
		for kind, raw := range map[string]string{
			KindDefineRole: `{"name":"New","operations":` + ops + `}`,
			KindEditRole:   `{"roleId":"` + rHelp + `","name":"Helpers","description":"","operations":` + ops + `}`,
		} {
			if _, err := r.ask(t, adminSubmitter, kind, raw); refusedCode(err) != authz.CodeUnknownOperation {
				t.Errorf("%s with %d at request time: %v", kind, o, err)
			}
			res := r.operatorSpec(t, adminSubmitter, kind, raw)
			if res.job.Status != jobs.StatusFailed || res.job.Error != "One of the chosen operations can't be given to a role, so nothing was changed." {
				t.Errorf("%s with %d in the step: %s %q", kind, o, res.job.Status, res.job.Error)
			}
		}
	}
	if w := r.log.only("store-", "kc-"); len(w) != 0 {
		t.Errorf("writes %v", w)
	}
	var all []string
	for _, v := range authz.OperationList() {
		if v.Assignable {
			all = append(all, jsonInt(int(v.No)))
		}
	}
	res := r.operatorSpec(t, adminSubmitter, KindDefineRole, `{"name":"Everything","operations":[`+strings.Join(all, ",")+`]}`)
	if res.job.Status != jobs.StatusSucceeded {
		t.Errorf("every assignable operation: %s %q", res.job.Status, res.job.Error)
	}
	for _, bad := range []string{"-1", "70000"} {
		if _, err := r.ask(t, adminSubmitter, KindDefineRole, `{"name":"Bad","operations":[`+bad+`]}`); refusedCode(err) != "spec_not_json" {
			t.Errorf("operation %s: %v", bad, err)
		}
	}
}

func jsonInt(n int) string { b, _ := json.Marshal(n); return string(b) }

// TC-1289-05: operations and source are exclusive; an unknown source is
// unknown_role; operations: [] is accepted, built as [], and the step
// defines a role with no operations.
func TestRoles_TC1289_05_Spec(t *testing.T) {
	r := newRoleRig(t)
	for raw, want := range map[string]string{
		`{"name":"Both","operations":[],"source":"viewer"}`: authz.CodeRoleSpec,
		`{"name":"Neither"}`:                        authz.CodeRoleSpec,
		`{"name":"Copy","source":"r-ffffffffffff"}`: "unknown_role",
	} {
		if _, err := r.ask(t, adminSubmitter, KindDefineRole, raw); refusedCode(err) != want {
			t.Errorf("%s: %v, want %s", raw, err, want)
		}
	}
	rule := requestKinds[KindDefineRole]
	s, err := decodeRequestSpec(json.RawMessage(`{"name":"Empty","operations":[]}`), rule)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(rule.build(s, "")); !strings.Contains(string(b), `"operations":[]`) {
		t.Errorf("built %s, want operations []", b)
	}
	ans, err := r.ask(t, adminSubmitter, KindDefineRole, `{"name":"Empty","operations":[]}`)
	if err != nil || ans.Job == nil {
		t.Fatalf("an empty set: %+v, %v", ans, err)
	}
	res := r.result(t, ans.Job.ID)
	id := roleIDFor(ans.Job.ID)
	if res.job.Status != jobs.StatusSucceeded || !r.roles.Current().Has(id) || len(r.roles.Current().Gives([]string{id}).Operations()) != 0 {
		t.Errorf("job %s %q, role %v", res.job.Status, res.job.Error, r.roles.Current().Gives([]string{id}).Operations())
	}
}

// TC-1289-06: an edit or delete of a built-in role is 400 builtin_role, and
// a job through POST /api/jobs fails with the sentence; nothing is written.
func TestRoles_TC1289_06_Builtin(t *testing.T) {
	r := newRoleRig(t)
	for _, id := range authz.RoleNames() {
		for kind, raw := range map[string]string{
			KindEditRole:   `{"roleId":"` + id + `","name":"X","description":"","operations":[]}`,
			KindDeleteRole: `{"roleId":"` + id + `"}`,
		} {
			_, err := r.ask(t, adminSubmitter, kind, raw)
			var dr *DefinitionRefused
			if !errors.As(err, &dr) || dr.Code != authz.CodeBuiltinRole ||
				dr.Sentence != "Built-in roles keep the operations Rasputin gives them. Duplicate this role to change it." {
				t.Errorf("%s %s: %v", kind, id, err)
			}
			if res := r.operatorSpec(t, adminSubmitter, kind, raw); res.job.Status != jobs.StatusFailed || res.job.Error != dr.Sentence {
				t.Errorf("%s %s through jobs: %s %q", kind, id, res.job.Status, res.job.Error)
			}
		}
	}
	if w := r.log.only("store-", "kc-", "replace"); len(w) != 0 {
		t.Errorf("writes %v", w)
	}
}

// TC-1289-07: a define's role ID is r- and sha256(job)'s first 12 hex
// digits; Keycloak, the store and Replace run in that order; the table
// holds the role with its operations, held by nobody; no fresh mark.
func TestRoles_TC1289_07_Define(t *testing.T) {
	r := newRoleRig(t)
	ops := sortedOps(opsOf("accounts.disable", "node.reboot"))
	res := r.run(t, adminSubmitter, KindDefineRole, RoleDefSpec{Name: "Rebooters", Operations: ptrOps(ops...)}, false, "")
	sum := sha256.Sum256([]byte(res.job.ID))
	id := "r-" + hex.EncodeToString(sum[:])[:12]
	if res.job.Status != jobs.StatusSucceeded || !regexp.MustCompile(`^r-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("job %s %q", res.job.Status, res.job.Error)
	}
	if got := r.log.only("kc-", "store-", "replace"); !slices.Equal(got, []string{"kc-create:" + id, "store-define:" + id, "replace"}) {
		t.Errorf("calls %v", got)
	}
	if !slices.Equal(numbersOf(r.roles.Current().Gives([]string{id}).Operations()), ops) {
		t.Errorf("table gives %v", r.roles.Current().Gives([]string{id}).Operations())
	}
	if out := res.out(StepChange); out["outcome"] != "defined" || out["roleId"] != id {
		t.Errorf("outcome %v", out)
	}
	if h, err := r.ra.WithRecords(r.designations, r.groupRoles).RoleHolders(t.Context(), id); err != nil || h.Held() {
		t.Errorf("holders %+v, %v", h, err)
	}
}

// TC-1289-08 (the store's half): a copy of a custom role whose rows hold
// 4000 stores only its live, assignable operations.
func TestRoles_TC1289_08_DuplicateStored(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, authz.RoleDef{ID: rKeep, Name: "Odd", Ops: append(opsOf("metrics.read"), 4000)})
	res := r.run(t, adminSubmitter, KindDefineRole, RoleDefSpec{Name: "Odd copy", Source: rKeep}, false, "")
	id := roleIDFor(res.job.ID)
	defs, err := r.records.All(t.Context())
	if err != nil || res.job.Status != jobs.StatusSucceeded {
		t.Fatalf("%s %q, %v", res.job.Status, res.job.Error, err)
	}
	i := slices.IndexFunc(defs, func(d authz.RoleDef) bool { return d.ID == id })
	if i < 0 || !slices.Equal(defs[i].Ops, opsOf("metrics.read")) {
		t.Errorf("the copy's rows: %+v", defs)
	}
}

// TC-1289-09: the name and description rules, at request time and in the
// step.
func TestRoles_TC1289_09_Text(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289)
	long := strings.Repeat("a", 255)
	for name, c := range map[string]struct {
		name, desc, code string
	}{
		"no name":              {"", "", codeRoleName},
		"41 characters":        {strings.Repeat("é", 41), "", codeRoleName},
		"40 characters":        {strings.Repeat("é", 40), "", ""},
		"administrator":        {"administrator", "", codeRoleNameTaken},
		"OPERATOR":             {"OPERATOR", "", codeRoleNameTaken},
		"a custom name":        {"hELPERS", "", codeRoleNameTaken},
		"255 characters":       {"Fine one", long, ""},
		"256 characters":       {"Fine", long + "a", codeRoleDescription},
		"a newline":            {"Fine", "one\ntwo", codeRoleDescription},
		"an empty description": {"Fine two", "", ""},
	} {
		spec := RoleDefSpec{Name: c.name, Description: c.desc, Operations: ptrOps()}
		b, _ := json.Marshal(spec)
		_, err := r.rreq.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindDefineRole, Spec: b})
		r.runner.Wait()
		if got := refusedCode(err); got != c.code || (c.code == "" && err != nil) {
			t.Errorf("%s on define at request time: %v, want %q", name, err, c.code)
		}
		if c.code == "" {
			continue
		}
		res := r.operatorSpec(t, adminSubmitter, KindDefineRole, string(b))
		if res.job.Status != jobs.StatusFailed {
			t.Errorf("%s on define in the step: %s", name, res.job.Status)
		}
	}
	// An edit keeps its own name, in another case, and an empty description.
	if _, err := r.ask(t, adminSubmitter, KindEditRole, `{"roleId":"`+rHelp+`","name":"HELPERS","description":"","operations":[]}`); err != nil {
		t.Errorf("an edit to its own name: %v", err)
	}
	if res := r.operatorSpec(t, adminSubmitter, KindEditRole, `{"roleId":"`+rHelp+`","name":"viewer","description":"","operations":[]}`); res.job.Error != sentenceRoleNameTaken {
		t.Errorf("an edit to a built-in name in the step: %q", res.job.Error)
	}
}

// TC-1289-10: a define step run again after it committed is defined with
// the same ID, one stored row, Keycloak's create counted as present, and
// never role_name_taken.
func TestRoles_TC1289_10_Retry(t *testing.T) {
	r := newRoleRig(t)
	step := r.wfs[KindDefineRole].Steps[0]
	spec := RoleDefSpec{Name: "Again", Operations: ptrOps(opsOf("jobs.read")...)}
	var outs []string
	for range 2 {
		b, err := step.Do(roleStepCtx(t, "job-1289-10", spec))
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		outs = append(outs, string(b))
	}
	if outs[0] != outs[1] || !strings.Contains(outs[0], `"outcome":"defined"`) || !strings.Contains(outs[0], roleIDFor("job-1289-10")) {
		t.Errorf("outcomes %v", outs)
	}
	defs, _ := r.records.All(t.Context())
	if len(defs) != 1 || len(r.log.only("kc-create")) != 2 {
		t.Errorf("rows %d, creates %v", len(defs), r.log.only("kc-create"))
	}
}

// TC-1289-11: a Keycloak create that fails fails the step ERROR through
// ErrNotKept with nothing stored; a store write that fails fails with the
// save sentence and the table unchanged.
func TestRoles_TC1289_11_DefineFails(t *testing.T) {
	r := newRoleRig(t)
	r.users.createErr = errors.New("boom")
	res := r.run(t, adminSubmitter, KindDefineRole, RoleDefSpec{Name: "A", Operations: ptrOps()}, false, "")
	if res.job.Error != sentenceNotKept || len(r.log.only("store-")) != 0 || len(r.clog.AtLevel(slog.LevelError)) == 0 {
		t.Errorf("a failed create: %q, store %v, errors %d", res.job.Error, r.log.only("store-"), len(r.clog.AtLevel(slog.LevelError)))
	}
	r.users.createErr, r.store.err = nil, errors.New("disk")
	before := r.roles.Current()
	res = r.run(t, adminSubmitter, KindDefineRole, RoleDefSpec{Name: "B", Operations: ptrOps()}, false, "")
	if res.job.Error != "Rasputin couldn't save this role. Try again." || r.roles.Current() != before {
		t.Errorf("a failed store: %q, table swapped %v", res.job.Error, r.roles.Current() != before)
	}
}

// TC-1289-12: each store write returns the table read back; a failed
// transaction changes nothing; Edit keeps rows 4000 and 24; a name taken
// is ErrRoleNameTaken; Delete cascades; the times are the injected now's.
func TestRoleRecords_TC1289_12(t *testing.T) {
	r := newRoleRig(t)
	ctx := t.Context()
	at := r.designations.now()
	check := func(what string, got *authz.RoleTable) {
		t.Helper()
		defs, err := r.records.All(ctx)
		if err != nil || !reflect.DeepEqual(got.Roles(), authz.NewRoleTable(defs).Roles()) {
			t.Errorf("%s: the returned table isn't the one read after: %v", what, err)
		}
	}
	tab, err := r.records.Define(ctx, authz.RoleDef{ID: rHelp, Name: "Helpers", Ops: append(opsOf("jobs.read", "accounts.read"), 4000, 24)})
	if err != nil {
		t.Fatal(err)
	}
	check("define", tab)
	if _, err := r.records.Define(ctx, authz.RoleDef{ID: rKeep, Name: "HELPERS"}); !errors.Is(err, ErrRoleNameTaken) {
		t.Errorf("a name taken: %v", err)
	}
	tab, err = r.records.Edit(ctx, authz.RoleDef{ID: rHelp, Name: "Helpers 2", Ops: opsOf("nodes.read")})
	if err != nil {
		t.Fatal(err)
	}
	check("edit", tab)
	var ops []int64
	rows, _ := r.designations.db.QueryContext(ctx, `SELECT operation FROM role_operations WHERE role_id = ? ORDER BY operation`, rHelp)
	for rows.Next() {
		var n int64
		_ = rows.Scan(&n)
		ops = append(ops, n)
	}
	_ = rows.Close()
	if want := []int64{int64(authz.OperationNamed("nodes.read")), 24, 4000}; !slices.Equal(ops, want) {
		t.Errorf("rows after the edit %v, want %v", ops, want)
	}
	var created, updated int64
	if err := r.designations.db.QueryRowContext(ctx, `SELECT created_at, updated_at FROM roles WHERE id = ?`, rHelp).Scan(&created, &updated); err != nil ||
		created < at.UnixMilli() || updated < created {
		t.Errorf("times %d %d from %d: %v", created, updated, at.UnixMilli(), err)
	}
	// A failed transaction: the read-back inside it fails on a stored row
	// that doesn't read, and nothing the write did is kept.
	if _, err := r.designations.db.ExecContext(ctx, `CREATE TRIGGER fail_edit BEFORE UPDATE ON roles BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.records.Edit(ctx, authz.RoleDef{ID: rHelp, Name: "Helpers 3", Ops: []authz.Operation{}}); err == nil {
		t.Error("a failed edit returned no error")
	}
	if defs, _ := r.records.All(ctx); defs[0].Name != "Helpers 2" {
		t.Errorf("a failed edit changed the row: %+v", defs[0])
	}
	_, _ = r.designations.db.ExecContext(ctx, `DROP TRIGGER fail_edit`)
	tab, err = r.records.Delete(ctx, rHelp)
	if err != nil {
		t.Fatal(err)
	}
	check("delete", tab)
	var n int
	_ = r.designations.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM role_operations WHERE role_id = ?`, rHelp).Scan(&n)
	if n != 0 || tab.Has(rHelp) {
		t.Errorf("after the delete: %d rows, in the table %v", n, tab.Has(rHelp))
	}
	// A failed write never reaches Replace.
	r.store.err = errors.New("commit")
	r.seed(t, authz.RoleDef{ID: rKeep, Name: "Keep"})
	replaces := len(r.log.only("replace"))
	r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rKeep, Name: "Keep", Operations: []authz.Operation{}}, false, "")
	if len(r.log.only("replace")) != replaces {
		t.Error("Replace ran after a failed write")
	}
}

// TC-1289-17: a raising edit answers Fresh and submits nothing; a
// non-raising one is submitted; a Raises failure answers Fresh;
// FreshKinds has edit_role; the step takes the mark once.
func TestRoles_TC1289_17_Fresh(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289)
	r.holdDirect("p-1289", "pat", "Pat", rHelp)
	raise := `{"roleId":"` + rHelp + `","name":"Helpers","description":"","operations":[` + jsonInt(int(authz.OperationNamed("node.reboot"))) + `]}`
	ans, err := r.ask(t, adminSubmitter, KindEditRole, raise)
	if err != nil || ans.Fresh == nil || ans.Job != nil {
		t.Errorf("a raise: %+v, %v", ans, err)
	}
	if js, _ := r.jobs.ListJobsByKind(t.Context(), KindEditRole, 10); len(js) != 0 {
		t.Errorf("%d jobs submitted", len(js))
	}
	if ans, err := r.ask(t, adminSubmitter, KindEditRole, `{"roleId":"`+rHelp+`","name":"Helpers","description":"","operations":[]}`); err != nil || ans.Job == nil {
		t.Errorf("a removal: %+v, %v", ans, err)
	}
	rd := r.rreq.d
	rd.Raises = failingRaises{}
	q, _ := NewRequests(rd)
	if ans, err := q.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindEditRole, Spec: json.RawMessage(raise)}); err != nil || ans.Fresh == nil {
		t.Errorf("a failed Raises: %+v, %v", ans, err)
	}
	if !slices.Contains(FreshKinds, KindEditRole) {
		t.Error("FreshKinds lacks edit_role")
	}
	res := r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "Helpers", Operations: opsOf("node.reboot")}, true, "")
	if res.job.Status != jobs.StatusSucceeded || r.fresh.Take(res.job.ID) {
		t.Errorf("a marked raise: %s %q; the mark still there", res.job.Status, res.job.Error)
	}
}

type failingRaises struct{}

func (failingRaises) Raises(context.Context, authz.RoleChange) (bool, error) {
	return false, errors.New("boom")
}

// TC-1289-18: the role kinds' fields; spec_field and spec_target; sorted
// operations; no person's name in a spec.
func TestRoles_TC1289_18_Decoding(t *testing.T) {
	for kind, cases := range map[string]map[string]string{
		KindDefineRole: {
			`{"name":"A"}`:                 "",
			`{"description":"x"}`:          "spec_field",
			`{"name":"A","accountId":"x"}`: "spec_field",
			// An unknown field fails the strict decoding, as on every kind.
			`{"name":"A","colour":"red"}`:       "spec_not_json",
			`{"name":"A","operations":[2,1,2]}`: "",
		},
		KindEditRole: {
			`{"roleId":"r-128900000001","name":"A","description":"","operations":[]}`: "",
			`{"roleId":"r-128900000001","name":"A","operations":[]}`:                  "spec_field",
			`{"roleId":"","name":"A","description":"","operations":[]}`:               "spec_target",
		},
		KindDeleteRole: {
			`{"roleId":"r-128900000001"}`: "",
			`{}`:                          "spec_field",
			`{"roleId":""}`:               "spec_target",
		},
	} {
		rule := requestKinds[kind]
		for raw, want := range cases {
			s, err := decodeRequestSpec(json.RawMessage(raw), rule)
			if got := refusedCode(err); got != want {
				t.Errorf("%s %s: %v, want %q", kind, raw, err, want)
			}
			if err != nil {
				continue
			}
			b, _ := json.Marshal(rule.build(s, ""))
			if strings.Contains(raw, "[2,1,2]") && !strings.Contains(string(b), `"operations":[1,2]`) {
				t.Errorf("built %s, want sorted operations", b)
			}
			if strings.Contains(string(b), "accountId") || strings.Contains(string(b), "displayName") {
				t.Errorf("built %s carries a person", b)
			}
		}
	}
}

// TC-1289-19 (the step's half): renaming to another role's name is
// role_name_taken; to its own in another case is allowed.
func TestRoles_TC1289_19_Rename(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289, authz.RoleDef{ID: rKeep, Name: "Keep"})
	if res := r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "keep", Operations: helpers1289.Ops}, false, ""); res.job.Error != sentenceRoleNameTaken {
		t.Errorf("another role's name: %q", res.job.Error)
	}
	if res := r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "HELPERS", Operations: helpers1289.Ops}, false, ""); res.job.Status != jobs.StatusSucceeded {
		t.Errorf("its own name: %q", res.job.Error)
	}
}

// TC-1289-20 (the step's half): a delete of a role held directly, by a
// Keycloak group, by a record-only group, by an empty group, or by a
// designation, is refused role_held with the unnamed sentence, and
// nothing is written.
func TestRoles_TC1289_20_Held(t *testing.T) {
	for name, set := range map[string]func(r *roleRig){
		"directly": func(r *roleRig) { r.holdDirect("p-1289", "pat", "Pat", rHelp) },
		"by a group": func(r *roleRig) {
			r.holdDirect("p-1289", "pat", "Pat")
			r.group("g-1289", "Helpers", []string{rHelp}, "p-1289")
		},
		"by an empty group": func(r *roleRig) { r.group("g-1289", "Helpers", []string{rHelp}) },
		"by the record only": func(r *roleRig) {
			r.group("g-1289", "Helpers", nil)
			if err := r.groupRoles.Set(context.Background(), "g-1289", []string{rHelp}); err != nil {
				panic(err)
			}
		},
		"by a designation": func(r *roleRig) {
			r.holdDirect("p-1289", "pat", "Pat")
			if err := r.designations.ChooseRoles(context.Background(), "p-1289", []string{rHelp}); err != nil {
				panic(err)
			}
		},
	} {
		r := newRoleRig(t)
		r.seed(t, helpers1289)
		set(r)
		res := r.run(t, adminSubmitter, KindDeleteRole, RoleIDSpec{RoleID: rHelp}, false, "")
		if res.job.Error != authz.SentenceRoleHeld || len(r.log.only("store-", "kc-")) != 0 {
			t.Errorf("%s: %q, writes %v", name, res.job.Error, r.log.only("store-", "kc-"))
		}
	}
}

// TC-1289-21: an unheld role's delete stores, swaps, then deletes the
// console role; a store failure doesn't reach Keycloak; a Keycloak failure
// after the commit fails with its sentence and a rerun is already_deleted;
// an ID without the custom shape is no_role.
func TestRoles_TC1289_21_Delete(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289)
	res := r.run(t, adminSubmitter, KindDeleteRole, RoleIDSpec{RoleID: rHelp}, false, "")
	if got := r.log.only("store-", "replace", "kc-"); !slices.Equal(got, []string{"store-delete:" + rHelp, "replace", "kc-delete:" + rHelp}) ||
		res.outcome(t, StepChange) != outcomeRemoved || r.users.has(rHelp) {
		t.Errorf("calls %v, outcome %s", got, res.outcome(t, StepChange))
	}
	r = newRoleRig(t)
	r.seed(t, helpers1289)
	r.store.err = errors.New("disk")
	r.run(t, adminSubmitter, KindDeleteRole, RoleIDSpec{RoleID: rHelp}, false, "")
	if len(r.log.only("kc-")) != 0 {
		t.Errorf("Keycloak called after a store failure: %v", r.log.only("kc-"))
	}
	r.store.err, r.users.deleteErr = nil, errors.New("boom")
	step := r.wfs[KindDeleteRole].Steps[0]
	if _, err := step.Do(roleStepCtx(t, "job-1289-21", RoleIDSpec{RoleID: rHelp})); err == nil ||
		err.Error() != "Rasputin deleted this role but couldn't remove it from the sign-in service. Try again." || r.roles.Current().Has(rHelp) {
		t.Errorf("a Keycloak failure: %v, in the table %v", err, r.roles.Current().Has(rHelp))
	}
	r.users.deleteErr = nil
	before := len(r.log.only("kc-delete"))
	b, err := step.Do(roleStepCtx(t, "job-1289-21", RoleIDSpec{RoleID: rHelp}))
	if err != nil || !strings.Contains(string(b), outcomeAlreadyDeleted) || len(r.log.only("kc-delete")) != before+1 {
		t.Errorf("the rerun: %s, %v", b, err)
	}
	if res := r.run(t, adminSubmitter, KindDeleteRole, RoleIDSpec{RoleID: "helpers1289"}, false, ""); res.job.Error != "That role no longer exists." {
		t.Errorf("an ID without the custom shape: %q", res.job.Error)
	}
}

// TC-1289-22: the request-time refusal names the holders for a reader of
// accounts, and for anyone else gives the unnamed sentence and reads no
// name; logs carry no name; a failed read is unavailable; nothing starts.
func TestRoles_TC1289_22_Names(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289, authz.RoleDef{ID: rKeep, Name: "Deleters", Ops: opsOf("accounts.delete_role")})
	r.holdDirect("p-maya", "maya", "Maya Ross", rHelp)
	r.holdDirect("p-anon", "sam2", "", rHelp)
	r.holdDirect("p-wait", "wes", "Wes")
	r.group("g-house", "Household admins", []string{rHelp})
	if err := r.designations.ChooseRoles(t.Context(), "p-wait", []string{rHelp}); err != nil {
		t.Fatal(err)
	}
	raw := `{"roleId":"` + rHelp + `"}`
	_, err := r.ask(t, adminSubmitter, KindDeleteRole, raw)
	var dr *DefinitionRefused
	want := "Maya Ross, sam2, Wes and the Household admins group still hold this role, or are waiting to be given it. Remove it from them first."
	if !errors.As(err, &dr) || dr.Code != authz.CodeRoleHeld || dr.Sentence != want {
		t.Errorf("a reader of accounts: %v %q", err, sentenceOf(err))
	}
	if heldSentence([]string{"Maya Ross"}, nil, false) != "Maya Ross still holds this role. Remove it from them first." {
		t.Errorf("one name: %q", heldSentence([]string{"Maya Ross"}, nil, false))
	}
	r.names.n = 0
	deleter := authz.Person(authz.Subject{Sub: "p-del", Roles: []string{rKeep}, Table: r.roles.Current()})
	if _, err := r.ask(t, deleter, KindDeleteRole, raw); sentenceOf(err) != authz.SentenceRoleHeld || r.names.n != 0 {
		t.Errorf("a deleter who can't read accounts: %q, names read %d", sentenceOf(err), r.names.n)
	}
	for _, name := range []string{"Maya", "sam2", "Wes", "Household"} {
		if strings.Contains(r.clog.Text(), name) {
			t.Errorf("a log line names %s", name)
		}
	}
	r.names.err = errors.New("boom")
	if _, err := r.ask(t, adminSubmitter, KindDeleteRole, raw); !errors.Is(err, ErrIdentityUnavailable) {
		t.Errorf("a failed read: %v", err)
	}
	if js, _ := r.jobs.ListJobsByKind(t.Context(), KindDeleteRole, 10); len(js) != 0 {
		t.Errorf("%d jobs started", len(js))
	}
}

func sentenceOf(err error) string {
	var dr *DefinitionRefused
	if errors.As(err, &dr) {
		return dr.Sentence
	}
	return ""
}

// TC-1289-23: RoleHolders reads each source; direct holders are exactly
// those holding R; with no records it is an error, and edit and delete
// are refused; a failed read refuses.
func TestRoleHolders_TC1289_23(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289, authz.RoleDef{ID: rKeep, Name: "Other"})
	r.holdDirect("p-a", "a", "A", rHelp)
	r.holdDirect("p-other", "o", "O", rKeep)
	r.holdDirect("p-b", "b", "B")
	r.group("g-kc", "KC", []string{rHelp}, "p-b")
	r.group("g-rec", "Rec", nil, "p-b")
	if err := r.groupRoles.Set(t.Context(), "g-rec", []string{rHelp}); err != nil {
		t.Fatal(err)
	}
	if err := r.designations.ChooseRoles(t.Context(), "p-c", []string{rHelp, "viewer"}); err != nil {
		t.Fatal(err)
	}
	ra := r.ra.WithRecords(r.designations, r.groupRoles)
	h, err := ra.RoleHolders(t.Context(), rHelp)
	if err != nil {
		t.Fatal(err)
	}
	var gids []string
	for _, g := range h.Groups {
		gids = append(gids, g.ID)
	}
	if !slices.Equal(h.Direct, []string{"p-a"}) || !slices.Equal(gids, []string{"g-kc", "g-rec"}) || !slices.Equal(h.Designated["p-c"], []string{rHelp, "viewer"}) {
		t.Errorf("holders %+v", h)
	}
	if _, err := r.ra.RoleHolders(t.Context(), rHelp); err == nil {
		t.Error("no records: no error")
	}
	g, err := authz.NewRoleGuard(r.ra, r.lock, r.roles)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range []authz.RoleChange{{Op: authz.OpEditRole, RoleID: rHelp, Ops: []authz.Operation{}}, {Op: authz.OpDeleteRole, RoleID: rHelp}} {
		if _, err := g.Change(t.Context(), adminA, ch, func(context.Context, authz.Decision) error { return nil }); err == nil {
			t.Errorf("op %d with no records was allowed", ch.Op)
		}
	}
	r.kc.fail = func(method, path string) error {
		if strings.Contains(path, "/members") {
			return errors.New("boom")
		}
		return nil
	}
	if _, err := ra.RoleHolders(t.Context(), rHelp); err == nil {
		t.Error("a failed members read: no error")
	}
}

// eventsOf is job id's events of type typ, decoded into out's element.
func eventsOf[T any](t *testing.T, r *roleRig, id string, typ string) []T {
	t.Helper()
	evs, err := r.jobs.ListEvents(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	for _, e := range evs {
		if e.Type == typ {
			var v T
			if err := json.Unmarshal(e.Data, &v); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
	}
	return out
}

// TC-1289-24 (the job events' half): define, edit and delete each write
// one role_definition event with the role, the change, and sorted
// before and after; none names a role or a person.
func TestRoles_TC1289_24_Events(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289)
	ops := opsOf("node.reboot", "jobs.read")
	def := r.run(t, adminSubmitter, KindDefineRole, RoleDefSpec{Name: "Secret name", Operations: ptrOps(ops...)}, false, "")
	edit := r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "Helpers", Operations: opsOf("jobs.read")}, false, "")
	del := r.run(t, adminSubmitter, KindDeleteRole, RoleIDSpec{RoleID: rHelp}, false, "")
	for change, c := range map[string]struct {
		res    result
		id     string
		before []authz.Operation
		after  []authz.Operation
	}{
		"define": {def, roleIDFor(def.job.ID), []authz.Operation{}, sortedOps(ops)},
		"edit":   {edit, rHelp, sortedOps(helpers1289.Ops), opsOf("jobs.read")},
		"delete": {del, rHelp, opsOf("jobs.read"), []authz.Operation{}},
	} {
		evs := eventsOf[audit.RoleDefinition](t, r, c.res.job.ID, string(audit.EventRoleDefinition))
		if len(evs) != 1 {
			t.Fatalf("%s: %d events (%s %q)", change, len(evs), c.res.job.Status, c.res.job.Error)
		}
		e := evs[0]
		if e.Role != c.id || e.Change != change || !slices.Equal(numbersOf(e.Before), c.before) || !slices.Equal(numbersOf(e.After), c.after) {
			t.Errorf("%s: %+v", change, e)
		}
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "Secret name") || strings.Contains(string(b), "Helpers") || strings.Contains(string(b), "admina") {
			t.Errorf("%s: names a role or a person: %s", change, b)
		}
	}
}

func sortedOps(ops []authz.Operation) []authz.Operation { return slices.Sorted(slices.Values(ops)) }

func numbersOf(refs []authz.OperationRef) []authz.Operation {
	out := []authz.Operation{}
	for _, r := range refs {
		out = append(out, r.No)
	}
	return out
}

// TC-1289-26: an edit writes one role_effective per holder whose operations
// changed, with cause role_edit, the role and the operations, and its role
// lists unchanged; a holder whose operations didn't change gets none.
func TestRoles_TC1289_26_Effective(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289)
	r.holdDirect("p-a", "a", "A", rHelp)
	r.holdDirect("p-b", "b", "B", rHelp, "operator")
	// jobs.read is Operator's too: dropping accounts.read changes A and B,
	// and dropping only jobs.read changes A alone.
	res := r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "Helpers", Operations: opsOf("accounts.read")}, false, "")
	evs := eventsOf[audit.RoleEffective](t, r, res.job.ID, string(audit.EventRoleEffective))
	if len(evs) != 1 || evs[0].Account != "p-a" || evs[0].Cause != causeRoleEdit || evs[0].RoleID != rHelp ||
		!slices.Equal(evs[0].Before, evs[0].After) || slices.Equal(numbersOf(evs[0].OpsBefore), numbersOf(evs[0].OpsAfter)) {
		t.Errorf("events %+v (%s %q)", evs, res.job.Status, res.job.Error)
	}
	if out := res.out(StepChange); out["accounts"] == nil || len(out["accounts"].([]any)) != 1 {
		t.Errorf("the recorded accounts %v", out["accounts"])
	}
}

// TC-1289-27 (the step's half): saml_sessions ends each recorded account's
// SAML sessions; a rename records none and calls nothing; a failure fails
// the job with its sentence and one WARN with err_kind and a count, and no
// subject.
func TestRoles_TC1289_27_SAMLStep(t *testing.T) {
	r := newRoleRig(t)
	r.seed(t, helpers1289)
	r.holdDirect("p-a", "a", "A", rHelp)
	r.holdDirect("p-b", "b", "B", rHelp)
	r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "Helpers", Operations: opsOf("jobs.read")}, false, "")
	if got := r.saml.called(); !slices.Equal(slices.Sorted(slices.Values(got)), []string{"p-a", "p-b"}) {
		t.Errorf("ended %v", got)
	}
	r.saml.subs = nil
	r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "Renamed", Operations: opsOf("jobs.read")}, false, "")
	if got := r.saml.called(); len(got) != 0 {
		t.Errorf("a rename ended %v", got)
	}
	r.saml.err = errors.New("boom")
	res := r.run(t, adminSubmitter, KindEditRole, RoleEditSpec{RoleID: rHelp, Name: "Renamed", Operations: []authz.Operation{}}, false, "")
	if res.job.Error != "Rasputin changed this role but couldn't sign its holders out of outside servers. Sign them out from Accounts." {
		t.Errorf("a failure: %q", res.job.Error)
	}
	var found bool
	for _, rec := range r.clog.AtLevel(slog.LevelWarn) {
		if ev, _ := logkittest.Attr(rec, "event"); ev == KindEditRole+".saml_failed" {
			found = true
			kind, okKind := logkittest.Attr(rec, "err_kind")
			count, _ := logkittest.Attr(rec, "count")
			if !okKind || kind == "" || count != "2" {
				t.Errorf("the WARN: err_kind %q, count %q", kind, count)
			}
			for _, k := range []string{"sub", "account", "subject"} {
				if v, ok := logkittest.Attr(rec, k); ok {
					t.Errorf("the WARN carries %s=%s", k, v)
				}
			}
		}
	}
	if !found {
		t.Error("no saml_failed WARN")
	}
}
