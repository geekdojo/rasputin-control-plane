package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
)

// nopAudit takes every record and keeps none.
type nopAudit struct{}

func (nopAudit) Record(context.Context, audit.Record) error { return nil }

// TC-322-27 (the wiring half): main builds its one runner with
// NewRecordedRunner over the Recorder, and no unrecorded runner.
func TestMainBuildsTheRecordedRunner_TC322_27(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	code := string(src)
	if !strings.Contains(code, "jobs.NewRecordedRunner(jobStore, busSrv.Conn(), kindPolicy, auditRec, logger)") {
		t.Error("main does not build its runner with NewRecordedRunner over the Recorder")
	}
	for _, other := range []string{"jobs.NewAuthorizedRunner(", "jobs.NewRunner("} {
		if strings.Contains(code, other) {
			t.Errorf("main builds an unrecorded runner: %s", other)
		}
	}
}

// TC-322-40 (the wiring half, F-322-19): in main, the Recorder is opened on
// rasputin.db before storage.RecordAppliedRestore runs, and the branch taken
// when it returns a report writes the restored record first, with
// recordRestored(ctx, auditRec, rep), before anything else in that branch.
func TestMainRecordsTheRestore_TC322_40(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	src := func(n ast.Node) string {
		var b bytes.Buffer
		if err := printer.Fprint(&b, fset, n); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		blk, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		opened := false
		for i, st := range blk.List {
			if strings.Contains(src(st), "openAudit(ctx, dbPath, logger)") {
				opened = true
			}
			if src(st) != "rep, err := storage.RecordAppliedRestore(ctx, backupStore, dataDir)" {
				continue
			}
			found = true
			if !opened {
				t.Error("the Recorder is not opened before RecordAppliedRestore")
			}
			if i+1 >= len(blk.List) {
				t.Fatal("nothing follows RecordAppliedRestore")
			}
			ifs, ok := blk.List[i+1].(*ast.IfStmt)
			if !ok {
				t.Fatalf("RecordAppliedRestore is followed by %s, want its if", src(blk.List[i+1]))
			}
			branch, ok := ifs.Else.(*ast.IfStmt)
			if !ok || src(branch.Cond) != "rep != nil" {
				t.Fatalf("no else-if rep != nil after RecordAppliedRestore")
			}
			// Only the branch's log line may come before the restored record.
			wrote := false
			for _, bs := range branch.Body.List {
				line := src(bs)
				if line == "recordRestored(ctx, auditRec, rep)" {
					wrote = true
					break
				}
				if !strings.HasPrefix(line, "log.Printf(") {
					t.Errorf("%q runs before the restored record is written", line)
				}
			}
			if !wrote {
				t.Error("the report branch does not call recordRestored(ctx, auditRec, rep)")
			}
		}
		return true
	})
	if !found {
		t.Fatal("main does not call storage.RecordAppliedRestore(ctx, backupStore, dataDir)")
	}
}

// TC-322-40: the restore step writes one restored record, at now, under the
// system, in actions, with the generation and the restore; a second run adds
// nothing; a failing record lets the boot go on and logs ERROR.
func TestRecordRestored_TC322_40(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	st, rec, err := openAudit(ctx, path, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	created := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	rep := &storage.RestoreReport{ID: "rs-1", GenerationID: "gen-7", GenerationCreatedAt: created}
	before := time.Now().UnixMilli()
	recordRestored(ctx, rec, rep)
	recordRestored(ctx, rec, rep)
	recordRestored(ctx, rec, nil)

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM audit_records`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d records (%v), want 1", n, err)
	}
	var id, class, actor, budget, detail string
	var at int64
	if err := db.QueryRow(`SELECT id, class, actor, budget, detail, at FROM audit_records`).Scan(&id, &class, &actor, &budget, &detail, &at); err != nil {
		t.Fatal(err)
	}
	if id != "restore:rs-1" || class != "restored" || actor != audit.ActorSystem || budget != audit.BudgetActions {
		t.Errorf("record %s %s %s %s", id, class, actor, budget)
	}
	for _, want := range []string{`"generation":"gen-7"`, `"restoreId":"rs-1"`} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail %s lacks %s", detail, want)
		}
	}
	if !strings.Contains(detail, fmt.Sprintf(`"generationCreatedAt":%d`, created.UnixMilli())) {
		t.Errorf("detail %s lacks the generation's time", detail)
	}
	if at < before || at > time.Now().UnixMilli() {
		t.Errorf("at %d is not now", at)
	}

	_ = st.Close()
	recordRestored(ctx, rec, &storage.RestoreReport{ID: "rs-2", GenerationID: "gen-8", GenerationCreatedAt: created})
	if !strings.Contains(logs.String(), `"level":"ERROR"`) || !strings.Contains(logs.String(), "audit: record not written") {
		t.Errorf("no ERROR for the failed restored record:\n%s", logs.String())
	}
}

// TC-322-41 (the wiring half): one gauge per fixed class, labelled with the
// class only, reading the Recorder's count.
func TestHistoryGauges_TC322_41(t *testing.T) {
	ctx := context.Background()
	st, rec, err := openAudit(ctx, filepath.Join(t.TempDir(), "rasputin.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	recordRestored(ctx, rec, &storage.RestoreReport{ID: "rs-1", GenerationID: "g"})
	gs := historyGauges(rec)
	if len(gs) != len(audit.Classes) {
		t.Fatalf("%d gauges, want %d", len(gs), len(audit.Classes))
	}
	seen := map[string]bool{}
	for _, g := range gs {
		if g.Name != obs.MetricIdentityHistoryEvents || len(g.Labels) != 1 || g.Labels[0].Name != "class" {
			t.Fatalf("gauge %+v", g)
		}
		class := g.Labels[0].Value
		seen[class] = true
		v, ok := g.Read()
		want := 0.0
		if class == string(audit.ClassRestored) {
			want = 1
		}
		if !ok || v != want {
			t.Errorf("%s = %v, %v; want %v", class, v, ok, want)
		}
	}
	for _, c := range audit.Classes {
		if !seen[string(c)] {
			t.Errorf("no gauge for %s", c)
		}
	}
}
