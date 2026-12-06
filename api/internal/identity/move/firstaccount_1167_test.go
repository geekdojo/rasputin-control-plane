package move

import (
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// The one pre-update operator is the cluster's first account,
// administrator from the move's import (geekdojo/geekdojo-brain#1167;
// Bryce, 2026-11-30: "Plan around there only ever being one account").

// callNames is the world's calls cut at their first ":".
func (w *world) callNames() []string {
	var out []string
	for _, c := range w.log1() {
		n, _, _ := strings.Cut(c, ":")
		out = append(out, n)
	}
	return out
}

func (w *world) firstRow(t *testing.T) (auth.FirstAdminRow, bool) {
	t.Helper()
	row, ok, err := w.admins.FirstAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return row, ok
}

// TC-1167-14 (one operator): in order under the one lock, the operator is
// recorded in first_admin and read back before partialImport; its import
// user carries the recovery-codes action and it gets no designation; after
// the import and read-back it is given administrator and the fact is set;
// no given fact is cleared; the step succeeds.
func TestMove_TC1167_14_FirstAccountAtImport(t *testing.T) {
	w := newWorld(t)
	h := w.addOld(t, 1, "bryce", 1)
	sub := auth.MovedAccountID(h)
	if _, err := w.run(t, Spec{}); err != nil {
		t.Fatal(err)
	}
	calls := w.callNames()
	rec, read, imp, back, give := slices.Index(calls, "record-first"), slices.Index(calls, "first-read"), slices.Index(calls, "import"),
		slices.Index(calls, "read"), slices.Index(calls, "give")
	if rec < 0 || !(rec < read && read < imp && imp < back && back < give) {
		t.Errorf("calls %v: want record-first, first-read, import, read, give", w.log1())
	}
	if !slices.Contains(w.log1(), "record-first:"+sub) || !slices.Contains(w.log1(), "give:"+sub) {
		t.Errorf("calls %v: not the operator", w.log1())
	}
	if slices.Contains(calls, "clear-given") || slices.Contains(calls, "designate") {
		t.Errorf("calls %v", w.log1())
	}
	if u := w.imports[0].Users[0]; !slices.Equal(u.RequiredActions, []string{flows.ActionRecoveryCodes}) {
		t.Errorf("import user %+v", u)
	}
	if row, ok := w.firstRow(t); !ok || row.Sub != sub || !row.Given {
		t.Errorf("first account %+v %v", row, ok)
	}
}

// TC-1167-15 (F-1167-19): a move with no operator to map makes no
// first-account call and does not panic.
func TestMove_TC1167_15_NoAccount(t *testing.T) {
	w := newWorld(t)
	if first, give, err := w.mover.recordFirst(t.Context(), nil); err != nil || first != "" || give {
		t.Fatal(err)
	}
	if calls := w.log1(); len(calls) != 0 {
		t.Errorf("calls %v", calls)
	}
}

// TC-1167-16 (one operator): RecordFirstAdmin or the read-back failing fails the step with sentenceMove and cause designation,
// before any partialImport and with no move row; a give failing after the
// import fails the same with the fact unset, and a re-run gives once.
func TestMove_TC1167_16_Failures(t *testing.T) {
	for _, at := range []string{"record-first", "first-read", "give"} {
		w := newWorld(t)
		w.addOld(t, 1, "bryce", 1)
		w.fail[at] = errDown
		_, err := w.run(t, Spec{})
		if err == nil || err.Error() != sentenceMove || w.rowCount(t) != 0 {
			t.Errorf("%s: err %v, rows %d", at, err, w.rowCount(t))
		}
		if at != "give" && len(w.imports) != 0 {
			t.Errorf("%s: imported before the failure", at)
		}
		if row, ok := w.firstRow(t); ok && row.Given {
			t.Errorf("%s: the fact was set", at)
		}
		delete(w.fail, at)
		if _, err := w.run(t, Spec{}); err != nil {
			t.Fatalf("%s: re-run: %v", at, err)
		}
		gives := 0
		for _, c := range w.callNames() {
			if c == "give" {
				gives++
			}
		}
		if row, _ := w.firstRow(t); !row.Given || (at != "give" && gives != 1) || (at == "give" && gives != 2) {
			t.Errorf("%s: after the re-run: given %v, gives %d", at, row.Given, gives)
		}
	}
}

// TC-1167-28: a re-run after a first attempt that gave and then failed at a
// later read-back sends partialImport with SKIP and makes no give call, so
// a role changed between the attempts stays.
func TestMove_TC1167_28_SkipRerun(t *testing.T) {
	w := newWorld(t)
	w.addOld(t, 1, "bryce", 1)
	w.fail["record"] = errDown
	if _, err := w.run(t, Spec{}); err == nil {
		t.Fatal("the first attempt succeeded")
	}
	if row, _ := w.firstRow(t); !row.Given {
		t.Fatal("the first attempt did not give")
	}
	delete(w.fail, "record")
	w.calls = nil
	if _, err := w.run(t, Spec{}); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(w.callNames(), "give") {
		t.Errorf("the re-run gave again: %v", w.log1())
	}
	if body := w.imports[len(w.imports)-1]; body.IfResourceExists != "SKIP" {
		t.Errorf("the re-run's import %+v", body)
	}
}
