package runnernet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// CmdRunner runs a command with stdin and returns its standard output. A
// non-zero exit is an error that reports ExitCode() and carries stderr.
type CmdRunner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// ExecError is a command that ran and exited non-zero.
type ExecError struct {
	Name   string
	Code   int
	Stderr string
}

func (e *ExecError) Error() string {
	if e.Stderr == "" {
		return fmt.Sprintf("%s exited %d", e.Name, e.Code)
	}
	return fmt.Sprintf("%s exited %d: %s", e.Name, e.Code, e.Stderr)
}

// ExitCode is the command's exit status.
func (e *ExecError) ExitCode() int { return e.Code }

// ExecRun is the production CmdRunner: argv form, no shell, stdout returned
// and stderr carried in the error. The binaries are the package's literal
// names (iptables, ip6tables and their restore and save tools, docker), and
// every argument is built here from validated unit names, rule tokens and
// paths under the run directory.
func ExecRun(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var xe *exec.ExitError
	if errors.As(err, &xe) {
		return out.Bytes(), &ExecError{Name: name, Code: xe.ExitCode(), Stderr: strings.TrimSpace(errb.String())}
	}
	if err != nil {
		return out.Bytes(), fmt.Errorf("%s: %w", name, err)
	}
	return out.Bytes(), nil
}

// exitCode is err's exit status, or -1 when err is not a command exit.
func exitCode(err error) int {
	var c interface{ ExitCode() int }
	if errors.As(err, &c) {
		return c.ExitCode()
	}
	return -1
}

// IPTables is the Netfilter the agent uses: the iptables tools, waiting for
// the xtables lock (-w).
type IPTables struct {
	run CmdRunner
}

// NewIPTables returns an IPTables that runs commands through run.
func NewIPTables(run CmdRunner) (*IPTables, error) {
	if run == nil {
		return nil, errors.New("runnernet: NewIPTables needs a CmdRunner")
	}
	return &IPTables{run: run}, nil
}

func tool(f Family, suffix string) string {
	if f == IPv6 {
		return "ip6tables" + suffix
	}
	return "iptables" + suffix
}

// Restore commits input with <family>tables-restore -w --noflush.
func (t *IPTables) Restore(ctx context.Context, f Family, input []byte) error {
	name := tool(f, "-restore")
	if _, err := t.run(ctx, input, name, "-w", "--noflush"); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Check reports whether r is present (-C). Exit status 1 is absent; any other
// failure is an error.
func (t *IPTables) Check(ctx context.Context, r Rule) (bool, error) {
	name := tool(r.Family, "")
	_, err := t.run(ctx, nil, name, append([]string{"-w", "-t", r.Table, "-C", r.Chain}, r.Args...)...)
	switch {
	case err == nil:
		return true, nil
	case exitCode(err) == 1:
		return false, nil
	}
	return false, fmt.Errorf("%s -t %s -C %s: %w", name, r.Table, r.Chain, err)
}

// Delete removes one copy of r (-D).
func (t *IPTables) Delete(ctx context.Context, r Rule) error {
	name := tool(r.Family, "")
	if _, err := t.run(ctx, nil, name, append([]string{"-w", "-t", r.Table, "-D", r.Chain}, r.Args...)...); err != nil {
		return fmt.Errorf("%s -t %s -D %s: %w", name, r.Table, r.Chain, err)
	}
	return nil
}

// FlushChain empties one of the unit's own chains (-F).
func (t *IPTables) FlushChain(ctx context.Context, f Family, table, chain string) error {
	return t.chainOp(ctx, f, table, "-F", chain)
}

// DeleteChain deletes one of the unit's own chains (-X).
func (t *IPTables) DeleteChain(ctx context.Context, f Family, table, chain string) error {
	return t.chainOp(ctx, f, table, "-X", chain)
}

func (t *IPTables) chainOp(ctx context.Context, f Family, table, op, chain string) error {
	if _, ok := decodeChain(chain); !ok {
		// Never a built-in chain, never a whole table.
		return fmt.Errorf("runnernet: refusing %s on %q, which is not a unit chain", op, chain)
	}
	name := tool(f, "")
	if _, err := t.run(ctx, nil, name, "-w", "-t", table, op, chain); err != nil {
		return fmt.Errorf("%s -t %s %s %s: %w", name, table, op, chain, err)
	}
	return nil
}

// Save returns <family>tables-save output.
func (t *IPTables) Save(ctx context.Context, f Family) ([]byte, error) {
	name := tool(f, "-save")
	out, err := t.run(ctx, nil, name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// decodeChain returns the unit of one of the unit chain names.
func decodeChain(chain string) (UnitID, bool) {
	k, id, ok := decodeName(chain)
	if !ok || (k != kindWorkerChain && k != kindEgressChain) {
		return "", false
	}
	return id, true
}
