package roster

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// ExecRun is the production CmdRunner.
func ExecRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// CmdRunner runs a command and returns its combined output.
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Systemctl restarts units with `systemctl restart`, which for a oneshot
// returns once its run has ended.
type Systemctl struct {
	Run CmdRunner
}

// RestartUnit restarts unit and waits for it.
func (s Systemctl) RestartUnit(ctx context.Context, unit string) error {
	out, err := s.Run(ctx, "systemctl", "restart", unit)
	if err != nil {
		if o := strings.TrimSpace(string(out)); o != "" {
			return fmt.Errorf("systemctl restart %s: %w: %s", unit, err, o)
		}
		return fmt.Errorf("systemctl restart %s: %w", unit, err)
	}
	return nil
}
