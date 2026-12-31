// Command jobgate is the runner image's job-started hook
// (geekdojo/geekdojo-brain#1224): the board check. The runner runs it, as
// ACTIONS_RUNNER_HOOK_JOB_STARTED's script, before any step or action code.
// It reads the job's event name and ref from the runner's environment and
// the repository's visibility and default branch from GitHub's event
// payload, and applies proto.AdmitsEvent:
//
//   - admitted: it exits 0 and writes nothing;
//   - refused, unreadable data, or any error: it writes one line,
//     proto.FormatJobRefusal, to the container's log (PID 1's stderr), kills
//     every process in the container it can signal, and exits 1.
//
// It refuses to kill outside the runner image, where
// RASPUTIN_JOBGATE_CONTAINER=1 is not set. It writes nothing to stdout.
package main

import (
	"io"
	"os"
	"path/filepath"
)

// reasonsPath is the container log: PID 1's stderr.
const reasonsPath = "/proc/1/fd/2"

func main() {
	reasons, err := os.OpenFile(reasonsPath, os.O_WRONLY|os.O_APPEND, 0)
	var w io.Writer = io.Discard
	if err == nil {
		w = reasons
	}
	os.Exit(run(os.Getenv, openEvent, w, killAll))
}

// openEvent opens the event file through an os.Root on its directory, so
// the name cannot climb out of the directory the runner wrote it in.
func openEvent(p string) (io.ReadCloser, error) {
	root, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Open(filepath.Base(p))
}
