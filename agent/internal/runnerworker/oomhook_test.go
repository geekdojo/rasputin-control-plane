package runnerworker

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// completedHook is the runner image's job-completed hook
// (geekdojo/geekdojo-brain#1230), which the image copies from this path.
const completedHook = "../../../runnerpool/images/runner/hooks/job-completed.sh"

// TC-1230-37: the completed hook only reports and never changes the job's
// result. It runs under the runner's own command line for a hook,
// `bash --noprofile --norc -e -o pipefail <script>`, with the cgroup
// directory as its argument; stdout, stderr and the exit code are compared
// exactly. It does not prove the hook on a real kernel's cgroup
// (TC-1230-36) or the annotation's place in GitHub's UI (TC-1230-35).
func TestJobCompletedHook_TC1230_37(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatal("bash is not on PATH; the hook's contract cannot be checked")
	}
	const (
		max       = "3650722201\n" // 3481 MiB, rounded down
		jobLimit  = "::error title=Out of memory::A process in this job was killed because the job used all of its memory limit of 3481 MiB on this board.\n"
		boardOut  = "::error title=Out of memory::A process in this job was killed because the board ran out of memory. The job's memory limit on this board is 3481 MiB.\n"
		noLimit   = "::error title=Out of memory::A process in this job was killed because the job used all of its memory limit on this board.\n"
		unread    = "rasputin-runner-pool: could not read this job's memory events, so an out-of-memory kill cannot be reported.\n"
		noEvents  = "\x00" // marks a case with no memory.events
		noMaxFile = "\x00"
	)
	events := func(oom, kills string) string {
		return "low 0\nhigh 0\nmax 4\noom " + oom + "\noom_kill " + kills + "\noom_group_kill 0\n"
	}
	for _, c := range []struct {
		name, events, max, stdout, stderr string
	}{
		{"no kill", events("0", "0"), max, "", ""},
		{"the job's own limit", events("1", "2"), max, jobLimit, ""},
		{"the board ran out", events("0", "1"), max, boardOut, ""},
		{"memory.events missing", noEvents, max, "", unread},
		{"no oom_kill line", "low 0\nhigh 0\nmax 0\noom 1\n", max, "", unread},
		{"a non-numeric oom_kill", events("1", "lots"), max, "", unread},
		{"memory.max is max", events("1", "1"), "max\n", noLimit, ""},
		{"memory.max missing", events("1", "1"), noMaxFile, noLimit, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string) {
				if body == noEvents {
					return
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("memory.events", c.events)
			write("memory.max", c.max)
			cmd := exec.Command("bash", "--noprofile", "--norc", "-e", "-o", "pipefail", completedHook, dir)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				t.Fatalf("exit %d, want 0; stdout %q, stderr %q", exit.ExitCode(), stdout.String(), stderr.String())
			} else if err != nil {
				t.Fatal(err)
			}
			if stdout.String() != c.stdout || stderr.String() != c.stderr {
				t.Errorf("stdout %q, stderr %q; want %q, %q", stdout.String(), stderr.String(), c.stdout, c.stderr)
			}
		})
	}
}
