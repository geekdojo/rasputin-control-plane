package api

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"golang.org/x/tools/go/packages"
)

// The route scan (geekdojo/geekdojo-brain#1285, TC-1285-05): a route's
// declared operation is the kind its handler submits, held by reading the
// handler code rather than a hand-written table. For each gate(pattern,
// rule, handler) call in routes(), the scan collects every constant
// person-submittable kind name (authz.KindOperation != 0) the handler, and
// every function of the same package it reaches, use; the kind argument of
// (*jobs.Runner).Submit, the system's own submission, is not counted. When
// that set is not empty, its kinds' operations must equal the operations the
// rule declares, but for three exemptions, each a rule (capabilities.md
// §1.3):
//
//   - a route declaring me.edit may submit only selfOrOthers kinds, which it
//     does on the caller's own account (F-1285-03);
//   - a repair route declares repair;
//   - PUT /api/console/root-password stores the hash itself, then submits
//     console.root_push, so it declares console.set_root_password
//     (F-1285-02).
//
// What it can't see: a kind submitted from outside the scanned package, and
// one chosen from a body at run time. The runner still checks each kind's own
// operation.

const (
	rootPasswordPattern = "PUT /api/console/root-password"
	modulePath          = "github.com/geekdojo/rasputin-control-plane/api"
)

// scannedRoute is one gate call: its pattern, the operations its rule
// declares, whether it is a repair rule, and the person kinds its handler
// reaches.
type scannedRoute struct {
	pattern  string
	declared []string
	repair   bool
	kinds    []string
	pos      string
}

func loadRouteScan(t *testing.T, patterns ...string) []*packages.Package {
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
	if len(pkgs) != 1 {
		t.Fatalf("load %v: %d packages, want 1", patterns, len(pkgs))
	}
	return pkgs
}

// scanRoutes reads every gate call in p's routes().
func scanRoutes(p *packages.Package) ([]scannedRoute, []string) {
	decls := map[*types.Func]*ast.FuncDecl{}
	var routesDecl *ast.FuncDecl
	for _, f := range p.Syntax {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fn, ok := p.TypesInfo.Defs[fd.Name].(*types.Func); ok {
				decls[fn] = fd
			}
			if fd.Name.Name == "routes" {
				routesDecl = fd
			}
		}
	}
	if routesDecl == nil {
		return nil, []string{"no routes() in " + p.PkgPath}
	}
	var out []scannedRoute
	var problems []string
	ast.Inspect(routesDecl.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 3 {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "gate" {
			return true
		}
		pattern, ok := constStr(p, call.Args[0])
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: a gate call whose pattern is not a constant", p.Fset.Position(call.Pos())))
			return true
		}
		declared, repair, err := declaredOps(p, call.Args[1])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s: %v", p.Fset.Position(call.Pos()), pattern, err))
			return true
		}
		out = append(out, scannedRoute{pattern: pattern, declared: declared, repair: repair,
			kinds: reachedKinds(p, decls, call.Args[2]), pos: p.Fset.Position(call.Pos()).String()})
		return true
	})
	return out, problems
}

// declaredOps reads a rule expression: needs(name), job(kinds...), anyJob(),
// repairNeeds() or repairJob(kinds...), with any marker methods after it.
func declaredOps(p *packages.Package, e ast.Expr) ([]string, bool, error) {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return nil, false, fmt.Errorf("a rule that is not a call")
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && len(call.Args) == 0 {
		return declaredOps(p, sel.X) // .selfRecorded(), .recordedRead()
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return nil, false, fmt.Errorf("a rule the scan can't read")
	}
	var args []string
	for _, a := range call.Args {
		s, ok := constStr(p, a)
		if !ok {
			return nil, false, fmt.Errorf("a rule argument that is not a constant")
		}
		args = append(args, s)
	}
	switch id.Name {
	case "needs", "job":
		return args, false, nil
	case "anyJob":
		return []string{"jobs.submit"}, false, nil
	case "repairNeeds", "repairJob":
		return []string{"repair"}, true, nil
	}
	return nil, false, fmt.Errorf("an unknown rule constructor %s", id.Name)
}

// reachedKinds is every constant person kind the handler expression h, and
// every function of p it reaches, use, sorted.
func reachedKinds(p *packages.Package, decls map[*types.Func]*ast.FuncDecl, h ast.Expr) []string {
	kinds := map[string]bool{}
	seen := map[*types.Func]bool{}
	var walk func(n ast.Node)
	walk = func(root ast.Node) {
		skip := map[ast.Expr]bool{}
		ast.Inspect(root, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if isRunnerSubmit(p, n) && len(n.Args) > 1 {
					skip[n.Args[1]] = true
				}
			case ast.Expr:
				if skip[n] {
					return false
				}
				if s, ok := constStr(p, n); ok {
					if authz.KindOperation(s) != 0 {
						kinds[s] = true
					}
					return false
				}
				if id, ok := n.(*ast.Ident); ok {
					if fn, ok := p.TypesInfo.Uses[id].(*types.Func); ok && !seen[fn] {
						seen[fn] = true
						if d := decls[fn]; d != nil {
							walk(d.Body)
						}
					}
				}
			}
			return true
		})
	}
	walk(h)
	out := make([]string, 0, len(kinds))
	for k := range kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// isRunnerSubmit reports whether call is (*jobs.Runner).Submit.
func isRunnerSubmit(p *packages.Package, call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	fn, ok := p.TypesInfo.Uses[sel.Sel].(*types.Func)
	if !ok || fn.Name() != "Submit" || fn.Pkg() == nil || fn.Pkg().Path() != modulePath+"/internal/jobs" {
		return false
	}
	recv := fn.Signature().Recv()
	return recv != nil && strings.HasSuffix(recv.Type().String(), "jobs.Runner")
}

func constStr(p *packages.Package, e ast.Expr) (string, bool) {
	tv, ok := p.TypesInfo.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// selfOrOthersKind reports whether kind is of the selfOrOthers shape, read
// through authz's exports: a person holding only the self task passes its
// floor, and its operation, unlike a self kind's, is not a self operation.
func selfOrOthersKind(kind string) bool {
	_, self := authz.OperationFlags(authz.KindOperation(kind))
	return !self && authz.For(authz.Subject{Sub: "s"}).PermitsKindRoute(kind) == nil
}

// routeScanProblems is every route whose declared operations are not the
// operations of the kinds its handler reaches, and no exemption covers.
func routeScanProblems(routes []scannedRoute) []string {
	var out []string
	for _, r := range routes {
		if len(r.kinds) == 0 {
			continue
		}
		decl := slices.Sorted(slices.Values(r.declared))
		switch {
		case slices.Equal(decl, r.kinds):
		case slices.Equal(decl, []string{"me.edit"}) && !slices.ContainsFunc(r.kinds, func(k string) bool { return !selfOrOthersKind(k) }):
		case r.repair && slices.Equal(decl, []string{"repair"}):
		case r.pattern == rootPasswordPattern && slices.Equal(decl, []string{"console.set_root_password"}) && slices.Equal(r.kinds, []string{"console.root_push"}):
		default:
			out = append(out, fmt.Sprintf("%s: declares %v, its handler submits %v (%s)", r.pattern, decl, r.kinds, r.pos))
		}
	}
	return out
}

// TC-1285-05: on the tree, every route declares the kind its handler
// submits. The scan is not vacuous: it finds the kinds of a route that
// declares through needs, of the compose route, and of each exemption.
func TestRouteScan_TC1285_05_Tree(t *testing.T) {
	routes, problems := scanRoutes(loadRouteScan(t, modulePath+"/internal/api")[0])
	for _, p := range problems {
		t.Error(p)
	}
	byPattern := map[string]scannedRoute{}
	for _, r := range routes {
		byPattern[r.pattern] = r
	}
	for pattern, want := range map[string][]string{
		"PUT /api/apps/{id}/compose":     {"app.edit", "app.revert", "app.upgrade"},
		"PATCH /api/me":                  {"accounts.set_display_name"},
		"PUT /api/console/root-password": {"console.root_push"},
		"POST /api/repair/restart":       {"identity.restart"},
	} {
		if got := byPattern[pattern].kinds; !slices.Equal(got, want) {
			t.Errorf("the scan found %v for %s, want %v; it proves nothing", got, pattern, want)
		}
	}
	if len(routes) < 150 {
		t.Errorf("the scan read %d gate calls, want every one", len(routes))
	}
	for _, p := range routeScanProblems(routes) {
		t.Error(p)
	}
}

// TC-1285-05: a route declaring node.reboot whose handler submits bmc.power
// fails the scan, and so does a me.edit route that submits a self kind; each
// is named.
func TestRouteScan_TC1285_05_Fixtures(t *testing.T) {
	for dir, pattern := range map[string]string{
		"./testdata/routescan/wrongkind":  "POST /api/fixture/reboot",
		"./testdata/routescan/meeditself": "DELETE /api/fixture/me/credential",
	} {
		routes, problems := scanRoutes(loadRouteScan(t, dir)[0])
		got := append(problems, routeScanProblems(routes)...)
		if len(got) != 1 || !strings.HasPrefix(got[0], pattern+":") {
			t.Errorf("%s: problems %q, want one naming %s", dir, got, pattern)
		}
	}
}
