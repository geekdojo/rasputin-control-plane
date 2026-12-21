package radius

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// CmdRunner runs a binary and returns its combined output; production passes
// execrun.CombinedOutput.
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// StreamFunc starts a binary and returns its standard output as a stream,
// with the function that waits for it to exit; production passes ExecStream.
type StreamFunc func(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error)

// ExecStream is the production StreamFunc: name under ctx, its stdout piped.
// ctx ending kills the process, which ends the stream.
func ExecStream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: stdout: %w", name, strings.Join(args, " "), err)
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("%s %s: start: %w", name, strings.Join(args, " "), err)
	}
	return out, cmd.Wait, nil
}

// readyLine is radiusd's line once every listener is open.
const readyLine = "Ready to process requests"

// ContainerState is what docker inspect reports of the container.
type ContainerState struct {
	Exists, Running bool
	// Label is its GenerationLabel; "" when it has none.
	Label string
}

// Docker drives the container through the docker CLI.
type Docker struct {
	Bin    string
	Run    CmdRunner
	Stream StreamFunc
}

// Inspect reports the container's state. A container docker does not know
// is not an error: it is Exists false.
func (d Docker) Inspect(ctx context.Context) (ContainerState, error) {
	out, err := d.Run(ctx, d.Bin, "inspect", "--type", "container",
		"--format", `{{.State.Running}} {{index .Config.Labels "`+GenerationLabel+`"}}`, ContainerName)
	if err != nil {
		if strings.Contains(strings.ToLower(string(out)+err.Error()), "no such") {
			return ContainerState{}, nil
		}
		return ContainerState{}, fmt.Errorf("radius: docker inspect %s: %w", ContainerName, err)
	}
	running, label, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if label == "<no value>" {
		label = ""
	}
	return ContainerState{Exists: true, Running: running == "true", Label: label}, nil
}

// EnsureNetwork creates the container's bridge on networkSubnet, or checks
// the existing one holds that subnet.
func (d Docker) EnsureNetwork(ctx context.Context) error {
	out, err := d.Run(ctx, d.Bin, "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", NetworkName)
	if err == nil {
		if !strings.Contains(" "+string(out), " "+networkSubnet+" ") {
			return fmt.Errorf("radius: docker network %s exists with subnet %q, not %s", NetworkName, strings.TrimSpace(string(out)), networkSubnet)
		}
		return nil
	}
	if !strings.Contains(strings.ToLower(string(out)+err.Error()), "not found") && !strings.Contains(strings.ToLower(string(out)+err.Error()), "no such") {
		return fmt.Errorf("radius: docker network inspect %s: %w", NetworkName, err)
	}
	if _, err := d.Run(ctx, d.Bin, "network", "create", "--driver", "bridge", "--subnet", networkSubnet, NetworkName); err != nil {
		return fmt.Errorf("radius: docker network create %s: %w", NetworkName, err)
	}
	return nil
}

// Remove force-removes the container; one that does not exist is removed,
// and so is any on a host with no docker CLI at all (a dev box with RADIUS
// off), where no container can exist.
func (d Docker) Remove(ctx context.Context) error {
	out, err := d.Run(ctx, d.Bin, "rm", "-f", ContainerName)
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	if err != nil && !strings.Contains(strings.ToLower(string(out)+err.Error()), "no such") {
		return fmt.Errorf("radius: docker rm %s: %w", ContainerName, err)
	}
	return nil
}

// Start runs a detached container with args (RunArgs, labelled).
func (d Docker) Start(ctx context.Context, args []string) error {
	if _, err := d.Run(ctx, d.Bin, append([]string{"run", "-d"}, args...)...); err != nil {
		return fmt.Errorf("radius: docker run %s: %w", ContainerName, err)
	}
	return nil
}

// AwaitReady follows the container's log until radiusd's ready line. A log
// that ends first (the container stopped) is an error naming the container,
// and so is ctx ending. The stream is closed and waited for in every case.
func (d Docker) AwaitReady(ctx context.Context) error {
	return AwaitLine(ctx, d.Stream, d.Bin, ContainerName, readyLine)
}

// AwaitLine follows `docker logs --follow name` through stream until a line
// holds line.
func AwaitLine(ctx context.Context, stream StreamFunc, bin, name, line string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, wait, err := stream(ctx, bin, "logs", "--follow", name)
	if err != nil {
		return fmt.Errorf("radius: follow %s's log: %w", name, err)
	}
	found := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if strings.Contains(sc.Text(), line) {
				found <- true
				return
			}
		}
		found <- false
	}()
	var res error
	select {
	case ok := <-found:
		if !ok {
			res = fmt.Errorf("radius: %s's log ended without %q: the container stopped before it was ready", name, line)
		}
	case <-ctx.Done():
		res = fmt.Errorf("radius: %s was not ready (%q) when the wait ended: %w", name, line, ctx.Err())
	}
	cancel()
	_ = r.Close()
	// Logged nowhere on purpose: after the cancel above, the wait's error is
	// the follower being killed, and the answer is the line, found or not.
	_ = wait()
	return res
}
