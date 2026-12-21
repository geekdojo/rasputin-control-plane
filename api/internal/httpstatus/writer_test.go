package httpstatus

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// flushRecorder is an inner writer that records a flush.
type flushRecorder struct {
	*httptest.ResponseRecorder
	flushed bool
}

func (f *flushRecorder) Flush() { f.flushed = true }

// TC-322-45: Status is 200 with no WriteHeader and the first status after
// two; Unwrap is the inner writer, and a ResponseController flush reaches
// it; no other status-capturing writer is in api/, and the door uses this one.
func TestWriter_TC322_45(t *testing.T) {
	inner := &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
	w := Wrap(inner)
	if got := w.Status(); got != http.StatusOK {
		t.Errorf("Status with no WriteHeader = %d, want 200", got)
	}
	w.WriteHeader(http.StatusConflict)
	w.WriteHeader(http.StatusInternalServerError)
	if got := w.Status(); got != http.StatusConflict {
		t.Errorf("Status = %d, want 409", got)
	}
	if w.Unwrap() != http.ResponseWriter(inner) {
		t.Error("Unwrap is not the inner writer")
	}
	if err := http.NewResponseController(w).Flush(); err != nil || !inner.flushed {
		t.Errorf("flush: %v, reached the inner writer %v", err, inner.flushed)
	}

	// Every WriteHeader method in api/'s non-test code is this package's.
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	var others []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Name.Name == "WriteHeader" &&
				filepath.Base(filepath.Dir(path)) != "httpstatus" {
				others = append(others, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(others) != 0 {
		t.Errorf("status-capturing writers besides httpstatus.Writer: %v", others)
	}
	door, err := os.ReadFile(filepath.Join(root, "internal", "api", "door", "door.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(door), "httpstatus.Wrap(w)") {
		t.Error("door.go does not wrap its writer in httpstatus.Writer")
	}
}
