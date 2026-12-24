package accounts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// geekdojo/geekdojo-brain#1289: the new-operation notice at start.

// recAlerts records each raise's operations, or fails.
type recAlerts struct {
	raised [][]authz.Operation
	err    error
}

func (a *recAlerts) RaiseOperationsAdded(_ context.Context, _ string, added []authz.OperationView, _ time.Time) error {
	if a.err != nil {
		return a.err
	}
	var nos []authz.Operation
	for _, o := range added {
		nos = append(nos, o.No)
	}
	a.raised = append(a.raised, nos)
	return nil
}

// failAdd is a seen record whose Add fails while err is set.
type failAdd struct {
	*OperationsSeenRecord
	err error
}

func (f *failAdd) Add(ctx context.Context, ops []authz.Operation) error {
	if f.err != nil {
		return f.err
	}
	return f.OperationsSeenRecord.Add(ctx, ops)
}

func openSeen(t *testing.T) (*Designations, *OperationsSeenRecord) {
	t.Helper()
	d, err := OpenDesignations(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, d.OperationsSeen()
}

// liveAssignable is the live table's assignable operations.
func liveAssignable() []authz.Operation {
	var out []authz.Operation
	for _, v := range authz.OperationList() {
		if v.Assignable {
			out = append(out, v.No)
		}
	}
	return out
}

func seenOf(t *testing.T, s OperationsSeen) []authz.Operation {
	t.Helper()
	got, err := s.Seen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TC-1289-28: a first start, with no table or an empty one, records the
// live assignable set, no self or repair operation, and raises nothing.
func TestNoteNewOperations_TC1289_28(t *testing.T) {
	_, seen := openSeen(t)
	a := &recAlerts{}
	log, _ := logkittest.New()
	if err := NoteNewOperations(t.Context(), seen, a, authz.OperationList(), "v1", time.Now(), log); err != nil {
		t.Fatal(err)
	}
	got := seenOf(t, seen)
	if !slices.Equal(got, liveAssignable()) || len(a.raised) != 0 {
		t.Errorf("seen %v, raised %v", got, a.raised)
	}
	for _, o := range []string{"me.edit", "repair"} {
		if n := authz.OperationNamed(o); n != 0 && slices.Contains(got, n) {
			t.Errorf("%s is recorded", o)
		}
	}
}

// TC-1289-29: an update adding two assignable operations and a self one
// raises one alert with the two, whether or not a custom role exists, and
// records the union; a second run, a smaller live set and the next update
// raise nothing; the role tables are untouched; INFO carries the count.
func TestNoteNewOperations_TC1289_29(t *testing.T) {
	d, seen := openSeen(t)
	if _, err := d.RoleRecords().Define(t.Context(), authz.RoleDef{ID: "r-128900000001", Name: "Helpers", Ops: opsOf("jobs.read")}); err != nil {
		t.Fatal(err)
	}
	dump := func() string {
		var out string
		for _, q := range []string{`SELECT id, name, description, created_at, updated_at FROM roles ORDER BY id`,
			`SELECT role_id, operation FROM role_operations ORDER BY role_id, operation`} {
			rows, err := d.db.QueryContext(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			cols, _ := rows.Columns()
			for rows.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				_ = rows.Scan(ptrs...)
				out += fmt.Sprint(vals...) + "\n"
			}
			_ = rows.Close()
		}
		return out
	}
	before := dump()
	live := liveAssignable()
	newA, newB := live[len(live)-1], live[len(live)-2]
	var old []authz.Operation
	for _, o := range live {
		if o != newA && o != newB {
			old = append(old, o)
		}
	}
	if err := seen.Add(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	a := &recAlerts{}
	log, rec := logkittest.New()
	run := func(ops []authz.OperationView) {
		t.Helper()
		if err := NoteNewOperations(t.Context(), seen, a, ops, "v2", time.Now(), log); err != nil {
			t.Fatal(err)
		}
	}
	run(authz.OperationList())
	if len(a.raised) != 1 || !slices.Equal(a.raised[0], slices.Sorted(slices.Values([]authz.Operation{newA, newB}))) {
		t.Fatalf("raised %v, want %d and %d", a.raised, newB, newA)
	}
	if !slices.Equal(seenOf(t, seen), live) {
		t.Errorf("seen %v", seenOf(t, seen))
	}
	info := rec.AtLevel(slog.LevelInfo)
	if len(info) != 1 {
		t.Fatalf("%d INFO records", len(info))
	}
	if ev, _ := logkittest.Attr(info[0], "event"); ev != "accounts.operations.added" {
		t.Errorf("event %q", ev)
	}
	if n, _ := logkittest.Attr(info[0], "count"); n != "2" {
		t.Errorf("count %q", n)
	}
	run(authz.OperationList())
	var smaller []authz.OperationView
	for _, v := range authz.OperationList() {
		if v.No != newA {
			smaller = append(smaller, v)
		}
	}
	run(smaller)
	run(authz.OperationList())
	if len(a.raised) != 1 || !slices.Equal(seenOf(t, seen), live) {
		t.Errorf("later runs raised %v, seen %v", a.raised, seenOf(t, seen))
	}
	if dump() != before {
		t.Error("the role tables changed")
	}
}

// TC-1289-30: a failed raise logs ERROR accounts.operations.unseen with
// err_kind, records nothing and is returned; the next run raises once. A
// failed record after a raise raises the same operations again, which the
// alert keeps as one row (TC-1289-31's repeated raise).
func TestNoteNewOperations_TC1289_30(t *testing.T) {
	_, inner := openSeen(t)
	live := liveAssignable()
	if err := inner.Add(t.Context(), live[:len(live)-1]); err != nil {
		t.Fatal(err)
	}
	seen := &failAdd{OperationsSeenRecord: inner}
	a := &recAlerts{err: errors.New("boom")}
	log, rec := logkittest.New()
	if err := NoteNewOperations(t.Context(), seen, a, authz.OperationList(), "v2", time.Now(), log); err == nil {
		t.Error("a failed raise returned nil")
	}
	errs := rec.AtLevel(slog.LevelError)
	if len(errs) != 1 {
		t.Fatalf("%d ERROR records", len(errs))
	}
	ev, _ := logkittest.Attr(errs[0], "event")
	kind, ok := logkittest.Attr(errs[0], "err_kind")
	if ev != "accounts.operations.unseen" || !ok || kind == "" {
		t.Errorf("event %q err_kind %q", ev, kind)
	}
	if got := seenOf(t, seen); len(got) != len(live)-1 {
		t.Errorf("seen advanced to %d", len(got))
	}
	a.err, seen.err = nil, errors.New("disk")
	if err := NoteNewOperations(t.Context(), seen, a, authz.OperationList(), "v2", time.Now(), log); err == nil {
		t.Error("a failed record returned nil")
	}
	seen.err = nil
	if err := NoteNewOperations(t.Context(), seen, a, authz.OperationList(), "v2", time.Now(), log); err != nil {
		t.Fatal(err)
	}
	if len(a.raised) != 2 || !slices.Equal(a.raised[0], a.raised[1]) || !slices.Equal(seenOf(t, seen), live) {
		t.Errorf("raised %v, seen %d", a.raised, len(seenOf(t, seen)))
	}
	if err := NoteNewOperations(t.Context(), seen, a, authz.OperationList(), "v2", time.Now(), log); err != nil || len(a.raised) != 2 {
		t.Errorf("a run after the record: %v, raised %d", err, len(a.raised))
	}
}
