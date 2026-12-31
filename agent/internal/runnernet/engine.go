package runnernet

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strings"
)

// LogStreamer follows a container's log, stdout and stderr together. The
// stream ends when the container exits or ctx ends.
type LogStreamer func(ctx context.Context, container string) (io.ReadCloser, error)

// readyLine is what Squid logs once it accepts connections.
const readyLine = "Accepting HTTP Socket connections"

// ExecLogs is the production LogStreamer: docker logs --follow.
func ExecLogs(ctx context.Context, container string) (io.ReadCloser, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, "docker", "logs", "--follow", container)
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("docker logs %s: %w", container, err)
	}
	go func() {
		// The exit status is not needed: the reader sees the stream end, and
		// WaitReady treats any end before the ready line as a failure.
		_ = cmd.Wait()
		_ = pw.Close()
	}()
	return &logStream{PipeReader: pr, cancel: cancel}, nil
}

type logStream struct {
	*io.PipeReader
	cancel context.CancelFunc
}

func (l *logStream) Close() error {
	l.cancel()
	return l.PipeReader.Close()
}

// DockerEngine runs a unit's Compose project with the docker CLI.
type DockerEngine struct {
	run  CmdRunner
	logs LogStreamer
}

// NewDockerEngine returns a DockerEngine over run and logs.
func NewDockerEngine(run CmdRunner, logs LogStreamer) (*DockerEngine, error) {
	if run == nil || logs == nil {
		return nil, errors.New("runnernet: NewDockerEngine needs a CmdRunner and a LogStreamer")
	}
	return &DockerEngine{run: run, logs: logs}, nil
}

// Up starts the project: docker compose -p <project> -f <path> up -d.
func (e *DockerEngine) Up(ctx context.Context, project, composePath string) error {
	if _, err := e.run(ctx, nil, "docker", "compose", "-p", project, "-f", composePath, "up", "-d"); err != nil {
		return fmt.Errorf("docker compose up %s: %w", project, err)
	}
	return nil
}

// Down removes the project: docker compose -p <project> down. It needs no
// file, so it works with no run directory.
func (e *DockerEngine) Down(ctx context.Context, project string) error {
	if _, err := e.run(ctx, nil, "docker", "compose", "-p", project, "down"); err != nil {
		return fmt.Errorf("docker compose down %s: %w", project, err)
	}
	return nil
}

// WaitReady follows the container's log until Squid's ready line. A stream
// that ends first means the container exited (or ctx's bound ended), and
// fails.
func (e *DockerEngine) WaitReady(ctx context.Context, container string) error {
	rc, err := e.logs(ctx, container)
	if err != nil {
		return fmt.Errorf("proxy log %s: %w", container, err)
	}
	defer func() { _ = rc.Close() }() // a read-only stream; nothing is lost on close
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if strings.Contains(sc.Text(), readyLine) {
			return nil
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("proxy %s was not ready within its bound: %w", container, err)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("proxy log %s: %w", container, err)
	}
	return fmt.Errorf("proxy %s exited before it logged %q", container, readyLine)
}

// Leftovers names every container and network of the unit that still exists:
// containers attached to one of its networks, named as its proxy or carrying
// its label, and networks named as its bridges or carrying its label.
// Matching is by whole names, never by prefix.
func (e *DockerEngine) Leftovers(ctx context.Context, id UnitID) ([]string, error) {
	n := names(id)
	nets := map[string]bool{n.Internal: true, n.Egress: true, n.Switch: true}
	var left []string

	out, err := e.run(ctx, nil, "docker", "ps", "-a", "--no-trunc", "--format", `{{.Names}}	{{.Label "`+LabelUnit+`"}}	{{.Networks}}`)
	if err != nil {
		return nil, fmt.Errorf("docker ps: %w", err)
	}
	for _, l := range lines(out) {
		// Split returns at least one field; two empty ones appended make
		// f[1] and f[2] safe for a short line. No loop pads it: a loop whose
		// condition is mutated (len(f) >= 3) appends without end and exhausts
		// the mutation gate's runner (F-1218-18).
		f := append(strings.Split(l, "\t"), "", "")
		hit := f[0] == n.Proxy || f[1] == string(id)
		for _, net := range strings.Split(f[2], ",") {
			if nets[strings.TrimSpace(net)] {
				hit = true
			}
		}
		if hit {
			left = append(left, "container "+f[0])
		}
	}

	out, err = e.run(ctx, nil, "docker", "network", "ls", "--format", `{{.Name}}	{{.Label "`+LabelUnit+`"}}`)
	if err != nil {
		return nil, fmt.Errorf("docker network ls: %w", err)
	}
	for _, l := range lines(out) {
		name, label, _ := strings.Cut(l, "\t")
		if nets[name] || label == string(id) {
			left = append(left, "network "+name)
		}
	}
	sort.Strings(left)
	return left, nil
}

func lines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}
