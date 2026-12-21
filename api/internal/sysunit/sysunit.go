// Package sysunit holds the one way the api restarts a systemd unit that may
// be sitting in failed or was skipped: the secret store's and the identity
// service's leaf reloads, and the full-disk recoveries
// (geekdojo/geekdojo-brain#979 moved it here from the composition root so the
// identity recovery reuses it rather than copying it). It also holds the one
// way the api reads a unit's state (Show), and the one way it lists the
// units of a pattern that run now (ActiveUnits).
package sysunit

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// RestartUnits runs systemctl reset-failed on reset, so a unit skipped on
// first boot or sitting in failed after a crash loop can start, then
// systemctl restart unit. The first error is returned and the restart is then
// not attempted.
func RestartUnits(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error),
	reset []string, unit string) error {
	if _, err := run(ctx, "systemctl", append([]string{"reset-failed"}, reset...)...); err != nil {
		return err
	}
	_, err := run(ctx, "systemctl", "restart", unit)
	return err
}

// Unit is one unit's systemd properties, as Show reads them.
type Unit struct {
	ActiveState  string
	SubState     string
	InvocationID string
}

// unitProps are the properties Show asks for, in one call.
var unitProps = []string{"ActiveState", "SubState", "InvocationID"}

// Show reads units' properties with one
// `systemctl show --property=ActiveState,SubState,InvocationID <units...>`,
// in the order the units are named. It moved here from identitystate
// (geekdojo/geekdojo-brain#1132), so the store migration reads the store
// unit's InvocationID through the same code as the identity monitor.
func Show(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error),
	units ...string) ([]Unit, error) {
	if len(units) == 0 {
		return nil, errors.New("sysunit: no unit named")
	}
	out, err := run(ctx, "systemctl", append([]string{"show", "--property=" + strings.Join(unitProps, ",")}, units...)...)
	if err != nil {
		return nil, fmt.Errorf("reading the state of %s: %w", strings.Join(units, " and "), err)
	}
	return ParseUnits(out, len(units))
}

// ParseUnits parses `systemctl show` output for n units: n blocks of
// KEY=VALUE lines, separated by a blank line, in the order the units were
// named. Each block must carry ActiveState, SubState and InvocationID (which
// is empty for a unit that never ran), and a non-empty ActiveState; anything
// else is an error.
func ParseUnits(out []byte, n int) ([]Unit, error) {
	blocks, err := showBlocks(out, n, unitProps)
	if err != nil {
		return nil, err
	}
	units := make([]Unit, n)
	for i, b := range blocks {
		if b["ActiveState"] == "" {
			return nil, fmt.Errorf("systemctl show printed an empty ActiveState for unit %d", i+1)
		}
		units[i] = Unit{ActiveState: b["ActiveState"], SubState: b["SubState"], InvocationID: b["InvocationID"]}
	}
	return units, nil
}

// showBlocks splits `systemctl show` output for n units into n blocks of
// KEY=VALUE lines, separated by a blank line, in the order the units were
// named, and requires every block to carry each of props.
func showBlocks(out []byte, n int, props []string) ([]map[string]string, error) {
	var blocks []map[string]string
	cur := map[string]string{}
	for i, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			if len(cur) > 0 {
				blocks = append(blocks, cur)
				cur = map[string]string{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("systemctl show line %d is not KEY=VALUE", i+1)
		}
		cur[k] = v
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}
	if len(blocks) != n {
		return nil, fmt.Errorf("systemctl show printed %d units, want %d", len(blocks), n)
	}
	for i, b := range blocks {
		for _, p := range props {
			if _, ok := b[p]; !ok {
				return nil, fmt.Errorf("systemctl show printed no %s for unit %d", p, i+1)
			}
		}
	}
	return blocks, nil
}

// Exit is one unit's record of how its runs ended, as ShowExits reads it
// (geekdojo/geekdojo-brain#1008). NRestarts counts the automatic restarts
// Restart= made since the unit was last started explicitly, which at boot
// means since boot; it survives the 100 ms restart a state sample misses.
// Result is how the current run is going, or how the last one ended
// ("success" when it did not fail). It does not survive a restart: systemd
// sets it back to "success" on every start, the automatic one included, so a
// failed run's Result is read only between that run's end and the restart.
type Exit struct {
	NRestarts int
	Result    string
}

// exitProps are the properties ShowExits asks for, in one call.
var exitProps = []string{"NRestarts", "Result"}

// ShowExits reads units' exit records with one
// `systemctl show --property=NRestarts,Result <units...>`, in the order the
// units are named. A missing property, an NRestarts that is not a count, an
// empty Result or the wrong number of units is an error, never a zero Exit:
// a reading that says nothing is not a clean one.
func ShowExits(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error),
	units ...string) ([]Exit, error) {
	if len(units) == 0 {
		return nil, errors.New("sysunit: no unit named")
	}
	out, err := run(ctx, "systemctl", append([]string{"show", "--property=" + strings.Join(exitProps, ",")}, units...)...)
	if err != nil {
		return nil, fmt.Errorf("reading the exits of %s: %w", strings.Join(units, " and "), err)
	}
	blocks, err := showBlocks(out, len(units), exitProps)
	if err != nil {
		return nil, err
	}
	exits := make([]Exit, len(units))
	for i, b := range blocks {
		n, err := strconv.Atoi(b["NRestarts"])
		if err != nil || n < 0 {
			return nil, fmt.Errorf("systemctl show printed NRestarts %q for unit %d, which is not a count", b["NRestarts"], i+1)
		}
		if b["Result"] == "" {
			return nil, fmt.Errorf("systemctl show printed an empty Result for unit %d", i+1)
		}
		exits[i] = Exit{NRestarts: n, Result: b["Result"]}
	}
	return exits, nil
}

// Memory is one unit's memory use and limit in bytes, as ShowMemory reads
// them (geekdojo/geekdojo-brain#1052). HasCurrent is false while systemd
// has no reading ("[not set]": the unit is not running, or memory accounting
// is off); HasMax is false for no limit ("infinity" or "[not set]").
type Memory struct {
	Current, Max       uint64
	HasCurrent, HasMax bool
}

// memoryProps are the properties ShowMemory asks for, in one call.
var memoryProps = []string{"MemoryCurrent", "MemoryMax"}

// ShowMemory reads units' memory with one
// `systemctl show --property=MemoryCurrent,MemoryMax <units...>`, in the order
// the units are named. A value that is neither a count, "[not set]" nor
// "infinity", a missing property or the wrong number of units is an error.
func ShowMemory(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error),
	units ...string) ([]Memory, error) {
	if len(units) == 0 {
		return nil, errors.New("sysunit: no unit named")
	}
	out, err := run(ctx, "systemctl", append([]string{"show", "--property=" + strings.Join(memoryProps, ",")}, units...)...)
	if err != nil {
		return nil, fmt.Errorf("reading the memory of %s: %w", strings.Join(units, " and "), err)
	}
	blocks, err := showBlocks(out, len(units), memoryProps)
	if err != nil {
		return nil, err
	}
	mem := make([]Memory, len(units))
	for i, b := range blocks {
		var m Memory
		if m.Current, m.HasCurrent, err = memoryValue(b["MemoryCurrent"]); err != nil {
			return nil, fmt.Errorf("systemctl show printed MemoryCurrent for unit %d: %w", i+1, err)
		}
		if m.Max, m.HasMax, err = memoryValue(b["MemoryMax"]); err != nil {
			return nil, fmt.Errorf("systemctl show printed MemoryMax for unit %d: %w", i+1, err)
		}
		mem[i] = m
	}
	return mem, nil
}

// memoryValue reads one memory property: a byte count, or absent.
func memoryValue(v string) (uint64, bool, error) {
	switch v {
	case "[not set]", "infinity":
		return 0, false, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("%q is not a byte count", v)
	}
	return n, true, nil
}

// IsActive reports whether unit is active or still starting, with one
// `systemctl is-active <unit>`. systemctl exits non-zero for every other
// state, so its printed state is read first; a failure that printed no known
// state is an error. It moved here from the composition root's identity
// units (geekdojo/geekdojo-brain#1008), so the identity copy's ready wait
// reads the unit through the same code.
func IsActive(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error),
	unit string) (bool, error) {
	out, err := run(ctx, "systemctl", "is-active", unit)
	switch strings.TrimSpace(string(out)) {
	case "active", "activating", "reloading":
		return true, nil
	case "inactive", "failed", "deactivating":
		return false, nil
	}
	if err == nil {
		err = errors.New("an unknown state")
	}
	return false, fmt.Errorf("reading whether %s is active: %w", unit, err)
}

// ActiveUnits lists the service units matching pattern that are active now,
// with one `systemctl list-units --type=service --state=active --plain
// --no-legend <pattern>` (geekdojo/geekdojo-brain#321: the repair page lists
// the serial way only while a serial login runs). No match is an empty
// result and a nil error.
func ActiveUnits(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error),
	pattern string) ([]string, error) {
	if _, err := path.Match(pattern, ""); err != nil {
		return nil, fmt.Errorf("sysunit: unit pattern %q: %w", pattern, err)
	}
	out, err := run(ctx, "systemctl", "list-units", "--type=service", "--state=active", "--plain", "--no-legend", pattern)
	if err != nil {
		return nil, fmt.Errorf("listing the active units of %s: %w", pattern, err)
	}
	return parseActive(out, pattern)
}

// parseActive parses list-units output strictly (F-321-45): blank lines are
// skipped, and every other line must be `<unit matching pattern> loaded
// active <sub> [description]`. Anything else, a stray warning included,
// is an error and no unit, so a caller never counts a line it can't read as
// a running unit.
func parseActive(out []byte, pattern string) ([]string, error) {
	units := []string{}
	for i, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 4 || f[1] != "loaded" || f[2] != "active" {
			return nil, fmt.Errorf("systemctl list-units line %d is not an active loaded unit", i+1)
		}
		if ok, _ := path.Match(pattern, f[0]); !ok { // the pattern was checked by ActiveUnits
			return nil, fmt.Errorf("systemctl list-units line %d names a unit outside %s", i+1, pattern)
		}
		units = append(units, f[0])
	}
	return units, nil
}
