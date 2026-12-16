//go:build unix

package proxy

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// waitFor polls cond until it holds, failing the test if it still does not
// after within. what names the fact being waited on, so a timeout says what
// never happened.
func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	waitForOr(t, within, what, cond, nil)
}

// waitForOr is waitFor that, on a timeout and before failing, runs describe
// with t.Logf so the log says why the fact never happened. describe logs as it
// goes: a read that blocks loses nothing it printed before. A nil describe
// logs nothing.
func waitForOr(t *testing.T, within time.Duration, what string, cond func() bool, describe func(logf func(format string, args ...any))) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			if describe != nil {
				describe(t.Logf)
			}
			t.Fatalf("never happened within %s: %s", within, what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// processGone reports whether pid has been reaped: kill(pid, 0) fails with
// ESRCH. A zombie is not gone: kill succeeds on it until its parent waits,
// and the kernel reaps a thread-group leader only once every thread has
// exited.
func processGone(pid int) bool {
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

// waitForOrHelperEnv selects TestHelperWaitForOr's case in a re-executed test
// binary: "never" or "holds".
const (
	waitForOrHelperEnv = "RASPUTIN_TEST_WAITFOROR_HELPER"
	waitForOrMarker    = "WAITFOROR-DESCRIBE-MARKER"
	waitForOrPhrase    = "the helper's fixed fact"
)

// TestHelperWaitForOr is not a test: TestWaitForOr_LogsDescribeBeforeFailing
// re-executes the test binary to run it, because waitForOr ends a failing
// test with t.Fatalf.
func TestHelperWaitForOr(t *testing.T) {
	mode := os.Getenv(waitForOrHelperEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	waitForOr(t, 300*time.Millisecond, waitForOrPhrase, func() bool { return mode == "holds" },
		func(logf func(format string, args ...any)) { logf("%s", waitForOrMarker) })
}

// TC-1020-44: on a timeout waitForOr logs describe's output once, before the
// failure naming the fact; when the fact holds at once it passes and runs no
// describe. waitFor's other callers in the package run unchanged alongside.
func TestWaitForOr_LogsDescribeBeforeFailing(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(mode string) (string, error) {
		cmd := exec.Command(self, "-test.run=^TestHelperWaitForOr$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), waitForOrHelperEnv+"="+mode)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := run("never")
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("helper with a condition that never holds: err %v, want a non-zero exit:\n%s", err, out)
	}
	marker := strings.Index(out, waitForOrMarker)
	failed := strings.Index(out, "never happened within")
	if marker < 0 || failed < 0 || marker > failed {
		t.Fatalf("want the marker logged before \"never happened within\":\n%s", out)
	}
	if n := strings.Count(out, waitForOrMarker); n != 1 {
		t.Errorf("marker printed %d times, want once:\n%s", n, out)
	}
	if phrase := strings.Index(out[failed:], waitForOrPhrase); phrase < 0 {
		t.Errorf("the failure does not name %q after \"never happened within\":\n%s", waitForOrPhrase, out)
	}

	out, err = run("holds")
	if err != nil {
		t.Fatalf("helper with a condition that holds at once: %v:\n%s", err, out)
	}
	if strings.Contains(out, waitForOrMarker) {
		t.Errorf("describe ran although the condition held:\n%s", out)
	}
	if !strings.Contains(out, "--- PASS: TestHelperWaitForOr") {
		t.Errorf("helper did not pass:\n%s", out)
	}
}
