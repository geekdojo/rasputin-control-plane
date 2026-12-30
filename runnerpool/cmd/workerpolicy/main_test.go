package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/workerimage"
)

const (
	dA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	dR = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	dU = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

func cli(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(append([]string{"workerpolicy"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

// sentence asserts ERR-MESSAGE: a capital first letter and a closing full stop.
func sentence(t *testing.T, s string) {
	t.Helper()
	s = strings.TrimSpace(s)
	if s == "" {
		t.Fatal("no message on stderr")
	}
	if r := []rune(s)[0]; !unicode.IsUpper(r) || !strings.HasSuffix(s, ".") {
		t.Fatalf("message %q is not a sentence (capital first, full stop last)", s)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// TC-1222-15: generate writes a policy Parse accepts; every failure exits 2
// with a sentence, writes nothing and leaves no temporary file.
func TestGenerate(t *testing.T) {
	dir := t.TempDir()
	retired := filepath.Join(dir, "retired.json")
	writeFile(t, retired, `[{"digest":"`+dA+`","status":"deprecated","note":"v1"},{"digest":"`+dR+`","status":"revoked"}]`)
	out := filepath.Join(dir, "out", "worker-images.json")
	if err := os.Mkdir(filepath.Dir(out), 0o700); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := cli("generate", "--retired", retired, "--current", "arm64="+dB, "--current", "amd64="+dU, "--out", out)
	if code != 0 {
		t.Fatalf("generate = %d: %s", code, stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	p, err := workerimage.Parse(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("generated policy does not parse: %v\n%s", err, b)
	}
	if p.Current("arm64") != dB || p.Current("amd64") != dU || len(p.Retired()) != 2 ||
		p.Retired()[0].Digest != dA || p.Retired()[1].Status != workerimage.StatusRevoked {
		t.Fatalf("generated policy = %s", b)
	}

	badRetired := filepath.Join(dir, "bad.json")
	writeFile(t, badRetired, `[{"digest":"`+dA+`","status":"gone"}]`)
	failures := []struct {
		name string
		args []string
	}{
		{"missing retired file", []string{"--retired", filepath.Join(dir, "nope.json"), "--current", "arm64=" + dB, "--out", out}},
		{"invalid retired file", []string{"--retired", badRetired, "--current", "arm64=" + dB, "--out", out}},
		{"malformed current", []string{"--retired", retired, "--current", "arm64=sha256:abc", "--out", out}},
		{"current without =", []string{"--retired", retired, "--current", "arm64", "--out", out}},
		{"unknown arch", []string{"--retired", retired, "--current", "riscv64=" + dB, "--out", out}},
		{"duplicate arch", []string{"--retired", retired, "--current", "arm64=" + dB, "--current", "arm64=" + dU, "--out", out}},
		{"missing out", []string{"--retired", retired, "--current", "arm64=" + dB}},
		{"current is retired", []string{"--retired", retired, "--current", "arm64=" + dA, "--out", out}},
		{"output directory missing", []string{"--retired", retired, "--current", "arm64=" + dB, "--out", filepath.Join(dir, "none", "x.json")}},
	}
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			before := listDir(t, filepath.Dir(out))
			code, _, stderr := cli(append([]string{"generate"}, f.args...)...)
			if code != 2 {
				t.Fatalf("generate = %d, want 2: %s", code, stderr)
			}
			sentence(t, stderr)
			after, err := os.ReadFile(out)
			if err != nil || !bytes.Equal(after, b) {
				t.Fatalf("a failed generate changed the existing output (%v)", err)
			}
			if got := listDir(t, filepath.Dir(out)); strings.Join(got, ",") != strings.Join(before, ",") {
				t.Fatalf("output directory went from %v to %v", before, got)
			}
		})
	}

	// A failed write into a fresh directory leaves no file and no temp file.
	t.Run("no output on failure", func(t *testing.T) {
		fresh := t.TempDir()
		code, _, _ := cli("generate", "--retired", badRetired, "--current", "arm64="+dB, "--out", filepath.Join(fresh, "p.json"))
		if code != 2 || len(listDir(t, fresh)) != 0 {
			t.Fatalf("generate = %d and left %v", code, listDir(t, fresh))
		}
	})
}

// TC-1222-16: check's exit codes and sentences, with absolute and relative
// policy paths.
func TestCheck(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "p.json")
	writeFile(t, policy, `{"current":{"arm64":"`+dB+`"},"retired":[{"digest":"`+dA+`","status":"deprecated"},{"digest":"`+dR+`","status":"revoked"}]}`)
	invalid := filepath.Join(dir, "invalid.json")
	writeFile(t, invalid, `{"current":{}}`)

	code, stdout, _ := cli("check", "--policy", policy, "--arch", "arm64", "--digest", dB)
	if code != 0 || !strings.Contains(stdout, "admitted") {
		t.Fatalf("check of the current digest = %d %q, want 0 admitted", code, stdout)
	}

	t.Run("relative path", func(t *testing.T) {
		t.Chdir(dir)
		if code, _, stderr := cli("check", "--policy", "p.json", "--arch", "arm64", "--digest", dB); code != 0 {
			t.Fatalf("check with a relative path = %d: %s", code, stderr)
		}
	})

	refusals := []struct{ digest, arch, reason string }{
		{dR, "arm64", "worker_image.revoked"},
		{dA, "arm64", "worker_image.deprecated"},
		{dU, "arm64", "worker_image.unknown"},
		{dB, "amd64", "worker_image.unknown"},
		{"sha256:XYZ", "arm64", "worker_image.malformed"},
	}
	for _, r := range refusals {
		code, _, stderr := cli("check", "--policy", policy, "--arch", r.arch, "--digest", r.digest)
		if code != 1 {
			t.Fatalf("check %s = %d, want 1", r.reason, code)
		}
		sentence(t, stderr)
		if !strings.Contains(stderr, r.digest) || !strings.Contains(stderr, r.reason) {
			t.Fatalf("refusal %q does not name %s and %s", stderr, r.digest, r.reason)
		}
	}

	usage := [][]string{
		{},
		{"frobnicate"},
		{"check", "--policy", policy, "--arch", "arm64"},
		{"check", "--policy", policy, "--arch", "arm64", "--digest", dB, "extra"},
		{"check", "--bogus"},
		{"check", "--policy", filepath.Join(dir, "missing.json"), "--arch", "arm64", "--digest", dB},
		{"check", "--policy", invalid, "--arch", "arm64", "--digest", dB},
	}
	for _, a := range usage {
		code, _, stderr := cli(a...)
		if code != 2 {
			t.Fatalf("workerpolicy %v = %d, want 2", a, code)
		}
		sentence(t, stderr)
	}
}
