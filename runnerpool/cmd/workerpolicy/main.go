// Command workerpolicy is the build-side tool for the worker image policy
// (runnerpool/internal/workerimage).
//
//	workerpolicy generate --retired FILE --current arm64=DIGEST [--current amd64=DIGEST] --out FILE
//	workerpolicy check --policy FILE --arch ARCH --digest DIGEST
//
// generate validates the policy it would write, then writes it to a temporary
// file in the output's directory and renames it into place, so a failed run
// leaves any existing output untouched and no temporary file behind.
//
// check exits 0 when the policy admits the digest for the arch, 1 when it
// refuses it (with a sentence naming the digest and the reason on stderr), and
// 2 for a usage error or a policy file that cannot be read or is invalid.
// runnerpool/scripts/build.sh runs it per arch before it builds a coordinator,
// and geekdojo/geekdojo-brain#1237 runs it against a tile's digests.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/workerimage"
)

// Exit codes.
const (
	exitOK      = 0
	exitRefused = 1
	exitUsage   = 2
)

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

// run executes the command line args (args[0] is the program name) and
// returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		return say(stderr, exitUsage, "Name a subcommand: generate or check.")
	}
	switch args[1] {
	case "generate":
		return generate(args[2:], stderr)
	case "check":
		return check(args[2:], stdout, stderr)
	default:
		return say(stderr, exitUsage, fmt.Sprintf("The subcommand %q is not known; use generate or check.", args[1]))
	}
}

// say writes one sentence to w and returns code.
func say(w io.Writer, code int, sentence string) int {
	_, _ = fmt.Fprintln(w, sentence)
	return code
}

// currents collects repeated --current arch=digest flags.
type currents map[string]string

func (c currents) String() string { return fmt.Sprint(map[string]string(c)) }

func (c currents) Set(v string) error {
	arch, digest, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("the --current value %q is not arch=digest", v)
	}
	if !workerimage.ValidArch(arch) {
		return fmt.Errorf("the --current arch %q is not one of %s", arch, strings.Join(workerimage.Arches, " or "))
	}
	if !workerimage.ValidDigest(digest) {
		return fmt.Errorf("the --current digest %q is not sha256: and 64 lowercase hex characters", digest)
	}
	if _, dup := c[arch]; dup {
		return fmt.Errorf("--current names %s twice", arch)
	}
	c[arch] = digest
	return nil
}

// parseFlags parses args into fs and turns a flag error into a sentence.
func parseFlags(fs *flag.FlagSet, args []string, stderr io.Writer) bool {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		say(stderr, exitUsage, fmt.Sprintf("The %s arguments are not valid: %v.", fs.Name(), err))
		return false
	}
	if fs.NArg() > 0 {
		say(stderr, exitUsage, fmt.Sprintf("The %s subcommand takes no positional arguments, but was given %q.", fs.Name(), fs.Args()))
		return false
	}
	return true
}

func generate(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	retiredPath := fs.String("retired", "", "the retired list (worker-images.retired.json)")
	out := fs.String("out", "", "the policy file to write")
	cur := currents{}
	fs.Var(cur, "current", "arch=digest of a current worker image; repeat per arch")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}
	if *retiredPath == "" || *out == "" || len(cur) == 0 {
		return say(stderr, exitUsage, "The generate subcommand needs --retired, --out and at least one --current.")
	}
	b, err := os.ReadFile(filepath.Clean(*retiredPath))
	if err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The retired list could not be read: %v.", err))
	}
	retired, err := workerimage.ParseRetired(bytes.NewReader(b))
	if err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The retired list %s is not valid: %v.", *retiredPath, err))
	}
	p, err := workerimage.New(cur, retired)
	if err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The policy would not be valid: %v.", err))
	}
	doc, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The policy could not be encoded: %v.", err))
	}
	// Round-trip through Parse: what is written is exactly what the
	// coordinator will accept.
	if _, err := workerimage.Parse(bytes.NewReader(doc)); err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The encoded policy does not parse: %v.", err))
	}
	if err := writeAtomic(*out, append(doc, '\n')); err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The policy could not be written to %s: %v.", *out, err))
	}
	return exitOK
}

// writeAtomic writes b to a temporary file beside path and renames it into
// place. On any failure the temporary file is removed and path is untouched.
func writeAtomic(path string, b []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".workerpolicy-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			// The write already failed; the removal is cleanup, and its own
			// error would only hide the one being returned.
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(b); err != nil {
		_ = tmp.Close() // the write error is the one that matters
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close() // the sync error is the one that matters
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func check(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "the policy file")
	arch := fs.String("arch", "", "the worker's architecture")
	digest := fs.String("digest", "", "the worker image's manifest digest")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}
	if *policyPath == "" || *arch == "" || *digest == "" {
		return say(stderr, exitUsage, "The check subcommand needs --policy, --arch and --digest.")
	}
	b, err := os.ReadFile(filepath.Clean(*policyPath))
	if err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The policy file could not be read: %v.", err))
	}
	p, err := workerimage.Parse(bytes.NewReader(b))
	if err != nil {
		return say(stderr, exitUsage, fmt.Sprintf("The policy file %s is not valid: %v.", *policyPath, err))
	}
	if err := p.Admit(*arch, *digest); err != nil {
		var r *workerimage.Refusal
		if errors.As(err, &r) {
			return say(stderr, exitRefused, fmt.Sprintf("Worker image %s for %s is refused: %s.", r.Digest, r.Arch, r.Reason))
		}
		return say(stderr, exitRefused, fmt.Sprintf("Worker image %s for %s is refused: %v.", *digest, *arch, err))
	}
	return say(stdout, exitOK, fmt.Sprintf("Worker image %s for %s is admitted.", *digest, *arch))
}
