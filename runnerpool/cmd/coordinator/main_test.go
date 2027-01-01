package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/logkit"
)

// syncBuffer is a bytes.Buffer safe to read while run writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// record is one parsed key=value log line.
type record map[string]string

// parse reads logkit's text records: key=value pairs, values optionally
// double-quoted with Go escapes.
func parse(t *testing.T, out string) []record {
	t.Helper()
	var recs []record
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		r := record{}
		for len(line) > 0 {
			eq := strings.IndexByte(line, '=')
			if eq < 0 {
				t.Fatalf("unparseable record tail %q", line)
			}
			key := line[:eq]
			line = line[eq+1:]
			var val string
			if strings.HasPrefix(line, `"`) {
				q, err := strconv.QuotedPrefix(line)
				if err != nil {
					t.Fatalf("bad quoted value in %q: %v", line, err)
				}
				val, _ = strconv.Unquote(q)
				line = line[len(q):]
			} else {
				sp := strings.IndexByte(line, ' ')
				if sp < 0 {
					sp = len(line)
				}
				val = line[:sp]
				line = line[sp:]
			}
			r[key] = val
			line = strings.TrimLeft(line, " ")
		}
		recs = append(recs, r)
	}
	return recs
}

const (
	arm = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	amd = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	old = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

func policyDirWith(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if body != "" {
		if err := os.WriteFile(filepath.Join(dir, policyName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// noRelay is the production wiring over an empty relay directory: no CA and
// no socket, so setup is required.
func noRelay(t *testing.T) deps {
	t.Helper()
	d := productionDeps()
	dir := t.TempDir()
	d.open = func(log *slog.Logger, bi *debug.BuildInfo) (parts, string) {
		return openRelay(log, bi, dir, &url.URL{Scheme: "https", Host: "github.com"})
	}
	return d
}

func noSetupRequired(t *testing.T, recs []record) {
	t.Helper()
	for _, r := range recs {
		if strings.HasPrefix(r["msg"], "setup required") {
			t.Fatalf("a failed load still logged %q", r["msg"])
		}
	}
}

// TC-1222-12: a missing policy is one FATAL "unavailable" record and exit 1.
func TestRun_PolicyMissing(t *testing.T) {
	var buf syncBuffer
	code := run(context.Background(), logkit.New(&buf), os.DirFS(policyDirWith(t, "")), nil, noRelay(t))
	if code != 1 {
		t.Fatalf("run = %d, want 1", code)
	}
	recs := parse(t, buf.String())
	if len(recs) != 1 {
		t.Fatalf("got %d records, want exactly one: %q", len(recs), buf.String())
	}
	r := recs[0]
	if r["level"] != "FATAL" || r["msg"] != "worker image policy unavailable" || r["path"] != "/etc/rasputin-runner-pool/worker-images.json" || r["error"] == "" {
		t.Fatalf("record = %v, want FATAL worker image policy unavailable with path and error", r)
	}
	noSetupRequired(t, recs)
}

// TC-1222-13: an invalid policy is FATAL "refused", naming the failure.
func TestRun_PolicyInvalid(t *testing.T) {
	var buf syncBuffer
	dir := policyDirWith(t, `{"current":{"aarch64":"`+arm+`"}}`)
	if code := run(context.Background(), logkit.New(&buf), os.DirFS(dir), nil, noRelay(t)); code != 1 {
		t.Fatalf("run = %d, want 1", code)
	}
	recs := parse(t, buf.String())
	if len(recs) != 1 || recs[0]["level"] != "FATAL" || recs[0]["msg"] != "worker image policy refused" {
		t.Fatalf("records = %v, want one FATAL worker image policy refused", recs)
	}
	if !strings.Contains(recs[0]["error"], `arch "aarch64"`) {
		t.Fatalf("error %q does not name the validation failure", recs[0]["error"])
	}
	noSetupRequired(t, recs)
}

// TC-1222-14: a valid policy is reported, then run waits for the context and
// returns 0 after logging that it is stopping.
func TestRun_ValidUntilCancel(t *testing.T) {
	var buf syncBuffer
	dir := policyDirWith(t, `{"current":{"arm64":"`+arm+`","amd64":"`+amd+`"},"retired":[{"digest":"`+old+`","status":"deprecated"}]}`)
	bi := &debug.BuildInfo{Deps: []*debug.Module{{Path: "github.com/actions/scaleset", Version: "v0.5.0"}}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- run(ctx, logkit.New(&buf), os.DirFS(dir), bi, noRelay(t)) }()

	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(buf.String(), "setup required") {
		select {
		case code := <-done:
			t.Fatalf("run returned %d before the context was cancelled: %q", code, buf.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no setup required record within 10s: %q", buf.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case code := <-done:
		t.Fatalf("run returned %d before the context was cancelled", code)
	case <-time.After(50 * time.Millisecond):
	}

	recs := parse(t, buf.String())
	if len(recs) != 2 {
		t.Fatalf("got %d records before cancel, want 2: %q", len(recs), buf.String())
	}
	loaded, setup := recs[0], recs[1]
	if loaded["level"] != "INFO" || loaded["msg"] != "worker image policy loaded" ||
		loaded["current_arm64"] != arm || loaded["current_amd64"] != amd ||
		loaded["retired"] != "1" || loaded["scaleset_client"] != "v0.5.0" {
		t.Fatalf("loaded record = %v", loaded)
	}
	// Since geekdojo/geekdojo-brain#1225 the wait names its reason (no relay
	// mounted) at WARN (TC-1225-28).
	if setup["level"] != "WARN" || !strings.HasPrefix(setup["msg"], "setup required: no app relay CA at ") ||
		!strings.Contains(setup["msg"], "no GitHub App binding") {
		t.Fatalf("setup record = %v", setup)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run = %d after cancel, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return within 10s of the cancel")
	}
	recs = parse(t, buf.String())
	last := recs[len(recs)-1]
	if len(recs) != 3 || last["level"] != "INFO" || last["msg"] != "coordinator stopping" {
		t.Fatalf("records after cancel = %v, want a final INFO coordinator stopping", recs)
	}
}
