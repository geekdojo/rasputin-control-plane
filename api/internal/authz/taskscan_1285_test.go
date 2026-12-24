package authz

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// TC-1285-06: no check reads the task table (capabilities.md §1.2). The scan
// reads every non-test package of the api module and reports each use of
// Task, a Task constant, tasks, tasksSet, TaskOperations or an operation's
// Task field outside the allowlist, by the top-level declaration it sits in.

const authzPath = "github.com/geekdojo/rasputin-control-plane/api/internal/authz"

// taskAllowlist is the declarations that may read the task table: authz's
// table and its row type, its index, the task list itself, the built-in
// roles' expansion and the self and repair sets, TaskOperations, and the
// ROLES matrix (accounts.RoleMatrix, display only until 11.6), and the
// operation and task lists GET /api/roles/operations answers for the role
// editor (geekdojo/geekdojo-brain#1286: OperationList, OperationView,
// TaskList, TaskInfo, taskTitles; display only). #1286's role table reads no
// task: a custom role is its stored numbers, kept to the assignable ones.
var taskAllowlist = map[string]bool{
	"authz.operationTable": true, "authz.operationInfo": true, "authz.operations": true, "authz.indexOperations": true,
	"authz.Task": true, "authz.tasks": true, "authz.tasksSet": true, "authz.builtinRoles": true, "authz.roleSets": true,
	"authz.selfSet": true, "authz.repairSet": true, "authz.TaskOperations": true,
	"accounts.RoleMatrix": true,
	"authz.OperationList": true, "authz.OperationView": true, "authz.TaskList": true, "authz.TaskInfo": true, "authz.taskTitles": true,
}

// taskObject reports whether obj is part of the task table.
func taskObject(obj types.Object) bool {
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != authzPath {
		return false
	}
	switch o := obj.(type) {
	case *types.TypeName:
		return o.Name() == "Task"
	case *types.Const:
		n, ok := o.Type().(*types.Named)
		return ok && n.Obj().Name() == "Task"
	case *types.Func:
		return o.Name() == "tasks" || o.Name() == "tasksSet" || o.Name() == "TaskOperations"
	case *types.Var:
		return o.IsField() && o.Name() == "Task"
	}
	return false
}

// declNames is the names a top-level declaration declares, each qualified by
// its package's name; the task constants are the task type's own.
func declNames(pkg string, d ast.Decl) []string {
	switch d := d.(type) {
	case *ast.FuncDecl:
		return []string{pkg + "." + d.Name.Name}
	case *ast.GenDecl:
		var out []string
		for _, sp := range d.Specs {
			switch sp := sp.(type) {
			case *ast.TypeSpec:
				out = append(out, pkg+"."+sp.Name.Name)
			case *ast.ValueSpec:
				for _, n := range sp.Names {
					name := n.Name
					if d.Tok == token.CONST && strings.HasPrefix(name, "Task") && pkg == "authz" {
						name = "Task" // a task constant is the task type's definition
					}
					out = append(out, pkg+"."+name)
				}
			}
		}
		return out
	}
	return nil
}

func taskScan(t *testing.T, patterns ...string) []string {
	t.Helper()
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo,
		Dir:  ".",
	}, patterns...)
	if err != nil {
		t.Fatalf("load %v: %v", patterns, err)
	}
	if n := packages.PrintErrors(pkgs); n > 0 {
		t.Fatalf("load %v: %d package errors", patterns, n)
	}
	var out []string
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				allowed := false
				for _, n := range declNames(p.Name, d) {
					allowed = allowed || taskAllowlist[n]
				}
				if allowed {
					continue
				}
				ast.Inspect(d, func(n ast.Node) bool {
					id, ok := n.(*ast.Ident)
					if ok && taskObject(p.TypesInfo.Uses[id]) {
						out = append(out, fmt.Sprintf("%s: %s reads the task table (%s)", p.Fset.Position(id.Pos()), strings.Join(declNames(p.Name, d), ","), id.Name))
					}
					return true
				})
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestTaskScan_TC1285_06_Tree(t *testing.T) {
	for _, p := range taskScan(t, "github.com/geekdojo/rasputin-control-plane/api/...") {
		t.Error(p)
	}
}

func TestTaskScan_TC1285_06_Fixture(t *testing.T) {
	got := taskScan(t, "./testdata/taskscan/api")
	if len(got) != 2 || !strings.Contains(got[0], "api.go:8") || !strings.Contains(got[0], "api.mayManageNodes") {
		t.Errorf("problems %q, want the fixture's two task reads, at its position", got)
	}
}
