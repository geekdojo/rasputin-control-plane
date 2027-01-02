package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
)

// TC-1229-29 (Part A of geekdojo/geekdojo-brain#1229): the composition
// root wires the reservation ledger and the holds. newRunnerPoolService
// builds the real ledger (a 10 s Hold, ULIDs, time.Now) and the holds, with
// the preloader (geekdojo/geekdojo-brain#1230) and the configured BMC host; main hands the holds to every
// updater config, to the BMC change and to the api.
func TestRunnerPoolWiring_TC1229_29(t *testing.T) {
	w, err := os.ReadFile("runnerpool_wiring.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"runnerpools.NewLedger(runnerpools.LedgerDeps{Store: d.Store, Held: holds, NewID: newID, Now: time.Now, Hold: ledgerHold, Log: d.Log})",
		"runnerpools.NewHolds(runnerpools.HoldsDeps{Store: d.Store, Apps: d.Apps, BMC: bmcHost, Grant: d.Grant, Stop: cleanup, Log: d.Log})",
		"runnerpools.NewCleanup(runnerpools.CleanupDeps{Ledger: d.Store, Jobs: d.Runner, JobStatus: d.Jobs, Teardown: starter, Log: d.Log})",
		"runnerpools.NewRecoverer(runnerpools.RecovererDeps{Recover: forgetThenRecover(preloader, cleanup.Recover), Ctx: ctx, Log: d.Log})",
		"runnerpools.NewPreloader(runnerpools.PreloaderDeps{Sender: starter, Ctx: ctx, Now: time.Now, Log: d.Log})",
		"Cleanup: cleanup,", "cleanup.Workflows()",
		"Workers: preloader,", "BMC: bmcHost,", "bmcHostSetting{store: d.Setup}", "ulid.Make().String()",
	} {
		if !strings.Contains(string(w), want) {
			t.Errorf("TC-1229-29 runnerpool_wiring.go has no %q", want)
		}
	}
	if ledgerHold.Seconds() != 10 {
		t.Errorf("TC-1229-29 ledgerHold %s, want 10s", ledgerHold)
	}

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	configs, claims, bmcHolds := 0, 0, 0
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			sel, ok := x.Type.(*ast.SelectorExpr)
			if !ok || ident(sel.X) != "updater" || (sel.Sel.Name != "SystemUpdateConfig" && sel.Sel.Name != "Config") {
				return true
			}
			configs++
			if !hasField(x, "Holds", "runnerPoolHolds") {
				t.Errorf("TC-1229-29 main.go's updater.%s at %s has no Holds: runnerPoolHolds", sel.Sel.Name, fset.Position(x.Pos()))
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch {
			case ident(sel.X) == "srv" && sel.Sel.Name == "SetNodeClaims" && len(x.Args) == 1 && ident(x.Args[0]) == "runnerPoolHolds":
				claims++
			case ident(sel.X) == "bmc" && sel.Sel.Name == "ConfigureWorkflow":
				if len(x.Args) >= 2 && ident(x.Args[len(x.Args)-2]) == "runnerPoolHolds" {
					bmcHolds++
				}
			}
		}
		return true
	})
	if configs < 2 || claims != 1 || bmcHolds != 1 {
		t.Errorf("TC-1229-29 main.go: %d updater configs, %d SetNodeClaims(runnerPoolHolds), %d ConfigureWorkflow(..., runnerPoolHolds)", configs, claims, bmcHolds)
	}
	src, _ := os.ReadFile("main.go")
	if n := strings.Count(string(src), "SetOnRegistered("); n != 1 {
		t.Errorf("TC-1229-29 main.go has %d SetOnRegistered calls, want 1", n)
	}
	// Part B: the one registration closure calls the recoverer last.
	hook := string(src)[strings.Index(string(src), "SetOnRegistered("):]
	hook = hook[:strings.Index(hook, "\n\t})")]
	if !strings.HasSuffix(strings.TrimSpace(hook), "runnerPool.Recoverer.OnRegistered(hookCtx, n)") {
		t.Errorf("TC-1229-29 the registration hook does not call the recoverer last:\n%s", hook)
	}
	// TC-1229-60 (d): the relay's pool endpoint starts after runner.Recover.
	if i, j := strings.Index(string(src), "runner.Recover(ctx)"), strings.Index(string(src), "startRunnerPools(ctx, runnerPool,"); i < 0 || j < 0 || i > j {
		t.Errorf("TC-1229-60 (d) runner.Recover at %d, startRunnerPools at %d", i, j)
	}
	// startRunnerPools: ReconcileStarts, the start pass, the recoverer
	// started, the exit subscription, then the relay handler.
	order := []string{"rp.Service.ReconcileStarts(ctx)", "rp.Cleanup.RecoverAll(ctx)", "rp.Recoverer.Start()",
		"conn.Subscribe(proto.RunnerWorkerExitedFilter", "h.Subscribe(conn)"}
	start := string(w)[strings.Index(string(w), "func startRunnerPools("):]
	last := -1
	for _, step := range order {
		i := strings.Index(start, step)
		if i <= last {
			t.Errorf("TC-1229-29 startRunnerPools: %q is missing or out of order", step)
		}
		last = i
	}
	if strings.Contains(start, "Reconcile(ctx)") {
		t.Error("TC-1229-29 startRunnerPools runs a Reconcile")
	}
	// No alert of the fleet wait's own (F-1229-44), and no step without a
	// bound.
	if _, ok := reflect.TypeOf(updater.SystemUpdateConfig{}).FieldByName("Alerts"); ok {
		t.Error("TC-1229-29 SystemUpdateConfig has an Alerts field")
	}
	if _, ok := reflect.TypeOf(jobs.WorkflowStep{}).FieldByName("NoTimeout"); ok {
		t.Error("TC-1229-29 jobs.WorkflowStep has a NoTimeout field")
	}
}

func ident(e ast.Expr) string {
	if i, ok := e.(*ast.Ident); ok {
		return i.Name
	}
	return ""
}

func hasField(lit *ast.CompositeLit, name, value string) bool {
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok && ident(kv.Key) == name && ident(kv.Value) == value {
			return true
		}
	}
	return false
}
