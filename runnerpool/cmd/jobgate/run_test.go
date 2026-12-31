package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// events is the shared event fixtures (proto/testdata/events).
const events = "../../../proto/testdata/events"

// gate is one run's fakes, recording the order of writes and kills.
type gate struct {
	env      map[string]string
	files    map[string][]byte
	openErr  error
	order    []string
	written  bytes.Buffer
	writeErr error
	killErr  error
}

func (g *gate) Write(p []byte) (int, error) {
	g.order = append(g.order, "write")
	if g.writeErr != nil {
		return 0, g.writeErr
	}
	return g.written.Write(p)
}

func (g *gate) run(t *testing.T) int {
	t.Helper()
	open := func(p string) (io.ReadCloser, error) {
		if g.openErr != nil {
			return nil, g.openErr
		}
		b, ok := g.files[p]
		if !ok {
			return nil, os.ErrNotExist
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	kill := func() error { g.order = append(g.order, "kill"); return g.killErr }
	var code int
	out := captureStdout(t, func() { code = run(func(k string) string { return g.env[k] }, open, g, kill) })
	if out != "" {
		t.Errorf("stdout %q, want nothing", out)
	}
	return code
}

// captureStdout is what f writes to os.Stdout.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	f()
	os.Stdout = old
	_ = w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

// fixture is a gate for a fixture payload with event and ref, in the image.
func fixture(t *testing.T, event, ref, payload string) *gate {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(events, payload))
	if err != nil {
		t.Fatal(err)
	}
	return &gate{env: map[string]string{envEventName: event, envRef: ref, envEventPath: "/e.json", envGuard: "1"},
		files: map[string][]byte{"/e.json": b}}
}

// TC-1224-48: admitted runs exit 0 with no write and no kill; refused ones
// write the line, then kill, then exit 1; a failed write still kills; an
// unguarded run refuses without killing; a kill error exits 1; nothing
// reaches stdout.
func TestRun_TC1224_48(t *testing.T) {
	g := fixture(t, "push", "refs/heads/develop", "push.json")
	if code := g.run(t); code != exitAdmitted || len(g.order) != 0 {
		t.Errorf("admitted: exit %d, calls %v, want 0 and none", code, g.order)
	}

	g = fixture(t, "pull_request", "refs/pull/4/merge", "pull_request.json")
	if code := g.run(t); code != exitRefused || strings.Join(g.order, ",") != "write,kill" {
		t.Errorf("refused: exit %d, calls %v, want 1 and write then kill", code, g.order)
	}
	if got := g.written.String(); got != "rasputin-jobgate: refused reason=event_refused event=pull_request\n" {
		t.Errorf("line %q", got)
	}

	g = fixture(t, "pull_request", "refs/pull/4/merge", "pull_request.json")
	g.writeErr = errors.New("EPIPE")
	if code := g.run(t); code != exitRefused || strings.Join(g.order, ",") != "write,kill" {
		t.Errorf("failed write: exit %d, calls %v, want the kill anyway", code, g.order)
	}

	g = fixture(t, "push", "refs/heads/develop", "push.json")
	delete(g.env, envGuard)
	if code := g.run(t); code != exitRefused || strings.Join(g.order, ",") != "write" {
		t.Errorf("unguarded: exit %d, calls %v, want a written refusal and no kill", code, g.order)
	}
	if got := g.written.String(); got != "rasputin-jobgate: refused reason=gate_error event=push\n" {
		t.Errorf("unguarded line %q", got)
	}

	g = fixture(t, "issue_comment", "refs/heads/develop", "issue_comment.json")
	g.killErr = errors.New("EPERM")
	if code := g.run(t); code != exitRefused {
		t.Errorf("kill error: exit %d, want 1", code)
	}
}

// TC-1224-49: unreadable inputs refuse as event_unreadable and kill; every
// fixture payload decodes its visibility and default branch.
func TestInputs_TC1224_49(t *testing.T) {
	for name, set := range map[string]func(g *gate){
		"no event path": func(g *gate) { delete(g.env, envEventPath) },
		"file absent":   func(g *gate) { g.files = nil },
		"unreadable":    func(g *gate) { g.openErr = os.ErrPermission },
		"over 8 MiB": func(g *gate) {
			g.files["/e.json"] = append([]byte(`{"repository":{"private":true},"x":"`), bytes.Repeat([]byte("a"), maxEventBytes)...)
		},
		"not JSON": func(g *gate) { g.files["/e.json"] = []byte("not json") },
		"private string": func(g *gate) {
			g.files["/e.json"] = []byte(`{"repository":{"private":"true","default_branch":"develop"}}`)
		},
		"private number": func(g *gate) { g.files["/e.json"] = []byte(`{"repository":{"private":1,"default_branch":"develop"}}`) },
		"no event name":  func(g *gate) { delete(g.env, envEventName) },
		"no ref":         func(g *gate) { delete(g.env, envRef) },
	} {
		t.Run(name, func(t *testing.T) {
			g := fixture(t, "push", "refs/heads/develop", "push.json")
			set(g)
			if code := g.run(t); code != exitRefused || strings.Join(g.order, ",") != "write,kill" {
				t.Errorf("exit %d, calls %v, want a refusal and the kill", code, g.order)
			}
			if r, ok := proto.ParseJobRefusal(strings.TrimSuffix(g.written.String(), "\n")); !ok || r.Reason != proto.JobEventUnreadable {
				t.Errorf("line %q, want event_unreadable", g.written.String())
			}
		})
	}

	entries, err := os.ReadDir(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") || e.Name() == "cases.json" {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(events, e.Name()))
		env := map[string]string{envEventName: "push", envRef: "refs/heads/x", envEventPath: "/e.json"}
		f, err := readFacts(func(k string) string { return env[k] }, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
		if err != nil {
			t.Errorf("%s: %v", e.Name(), err)
			continue
		}
		switch e.Name() {
		case "schedule-norepo.json":
			if f.RepositoryPrivate != nil || f.DefaultBranch != "" {
				t.Errorf("%s: %+v, want no visibility and no branch", e.Name(), f)
			}
		case "push-nobranch.json":
			if f.RepositoryPrivate == nil || *f.RepositoryPrivate || f.DefaultBranch != "" {
				t.Errorf("%s: %+v, want public and no branch", e.Name(), f)
			}
		default:
			if f.RepositoryPrivate == nil || *f.RepositoryPrivate || f.DefaultBranch != "develop" {
				t.Errorf("%s: %+v, want public on develop", e.Name(), f)
			}
		}
	}
}
