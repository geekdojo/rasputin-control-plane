package tileschema

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The dependency guard (geekdojo/geekdojo-brain#1026, grant condition 1).
//
// proto and backupxfer require tileschema, and the catalog builds against it,
// so anything tileschema imports reaches all of them. It may import the
// standard library and nothing else. This runs the real `go list -deps`, with
// -test so a test-only import counts too, under GOWORK=off: in workspace mode
// go.work could supply proto or the api without a require line, and the
// module would look clean while the build resolved something else.
//
// It has no skip path. A missing go binary or a failing go list fails it.

const modulePath = "github.com/geekdojo/rasputin-control-plane/tileschema"

// TC-1026-32: tileschema resolves no package outside its own module and the
// standard library.
func TestTileschemaDependsOnlyOnTheStandardLibrary(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go binary is not on PATH, so the dependency guard cannot run: %v", err)
	}
	cmd := exec.Command(goBin, "list", "-deps", "-test",
		"-f", "{{if not .Standard}}{{.ImportPath}}{{if .Module}} {{.Module.Path}}{{end}}{{end}}", "./...")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("go list -deps failed: %v\n%s", err, stderr)
	}
	var outside []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// The module path is the last field; a test variant's import path
		// carries a bracketed suffix before it, and a package with no
		// module prints none, which counts as outside.
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[len(fields)-1] == modulePath {
			continue
		}
		outside = append(outside, line)
	}
	if len(outside) > 0 {
		t.Fatalf("tileschema must depend only on the standard library, and it resolves these packages (package, then module):\n%s",
			strings.Join(outside, "\n"))
	}
}
