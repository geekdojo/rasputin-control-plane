package proto

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The runner-pool worker's reach entries, parsed once (geekdojo/geekdojo-brain
// #1228, moved here from agent/internal/runnernet). The api checks an
// owner's entries with these parsers when the owner sets them, and the
// agent parses the same entries with the same parsers again when a worker
// starts, then applies what only the node knows (its LAN range, its own
// addresses, the cluster list and the hard denies). One parser, so the api
// accepts exactly what the node accepts.

// The egress modes of a RunnerWorkerReach. Nothing is inferred: an empty or
// other mode is refused.
const (
	RunnerEgressGitHub     = "github"
	RunnerEgressRegistries = "registries"
	RunnerEgressOpen       = "open"
)

// RunnerMeshRange is the private mesh's address range: every Mesh entry lies
// inside it.
const RunnerMeshRange = "100.64.0.0/10"

// The kinds of a parsed internet (egress) entry.
const (
	RunnerEgressKindIP    = "ip"
	RunnerEgressKindCIDR  = "cidr"
	RunnerEgressKindExact = "exact"
	RunnerEgressKindWild  = "wild"
	RunnerEgressKindAny   = "any"
)

// RunnerSwitchEntry is one Home network or Mesh entry. Port 0 means any port.
type RunnerSwitchEntry struct {
	Prefix netip.Prefix
	Port   uint16
}

// RunnerEgressEntry is one parsed internet entry: its kind and its
// normalized value.
type RunnerEgressEntry struct {
	Kind, Value string
}

// RunnerEntryError is a reach refusal that names an entry. Its message is for
// the owner who wrote the entry; LogRedacted is what a log line carries,
// because no entry value is ever logged.
type RunnerEntryError struct {
	Field string // "home", "mesh", "internet", "egress mode"
	Index int    // position in its list, from 1; 0 for the mode or a preset
	Msg   string
}

func (e *RunnerEntryError) Error() string { return e.Msg }

// LogRedacted names the field and position of the refused entry, never its
// value.
func (e *RunnerEntryError) LogRedacted() string {
	if e.Index == 0 {
		return fmt.Sprintf("the %s was refused", e.Field)
	}
	return fmt.Sprintf("%s entry %d was refused", e.Field, e.Index)
}

// NewRunnerEntryError is a RunnerEntryError with a formatted message.
func NewRunnerEntryError(field string, index int, format string, args ...any) error {
	return &RunnerEntryError{Field: field, Index: index, Msg: fmt.Sprintf(format, args...)}
}

// ParseRunnerSwitchEntry reads one Home network or Mesh entry,
// a.b.c.d[/n][:port], which must lie inside rng (named rngName in the
// refusal). field and label name the list in the refusal; idx is the entry's
// position from 1.
func ParseRunnerSwitchEntry(field, label string, idx int, raw string, rng netip.Prefix, rngName string) (RunnerSwitchEntry, error) {
	e := strings.TrimSpace(raw)
	if e == "" {
		return RunnerSwitchEntry{}, NewRunnerEntryError(field, idx, "%s %d is empty.", label, idx)
	}
	if strings.Contains(e, "[") || strings.Count(e, ":") > 1 {
		return RunnerSwitchEntry{}, NewRunnerEntryError(field, idx, "%s %q is an IPv6 address, and IPv6 is denied.", label, raw)
	}
	var port uint16
	if host, p, ok := strings.Cut(e, ":"); ok {
		n, err := strconv.Atoi(p)
		if err != nil || !allDigits(p) || n < 1 || n > 65535 {
			return RunnerSwitchEntry{}, NewRunnerEntryError(field, idx, "%s %q has the port %q, and a port must be 1 to 65535.", label, raw, p)
		}
		port, e = uint16(n), host
	}
	pfx, ok := parseIPv4Prefix(e)
	if !ok {
		return RunnerSwitchEntry{}, NewRunnerEntryError(field, idx, "%s %q is not an IPv4 address or CIDR.", label, raw)
	}
	if pfx.Masked() != pfx {
		return RunnerSwitchEntry{}, NewRunnerEntryError(field, idx, "%s %q has host bits set. Write it as %s.", label, raw, pfx.Masked())
	}
	if pfx.Bits() < rng.Bits() || !rng.Contains(pfx.Addr()) {
		return RunnerSwitchEntry{}, NewRunnerEntryError(field, idx, "%s %q is outside %s.", label, raw, rngName)
	}
	return RunnerSwitchEntry{Prefix: pfx, Port: port}, nil
}

// parseIPv4Prefix reads a.b.c.d or a.b.c.d/n; an address is a /32.
func parseIPv4Prefix(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return netip.Prefix{}, false
		}
		return p, true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, 32), true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ParseRunnerEgressEntry reads one internet entry under mode. idx is its
// position in the owner's list from 1, or 0 for a preset.
func ParseRunnerEgressEntry(idx int, raw, mode string) (RunnerEgressEntry, error) {
	const label = "Internet entry"
	e := strings.TrimSpace(raw)
	if e == "" {
		return RunnerEgressEntry{}, NewRunnerEntryError("internet", idx, "%s %d is empty.", label, idx)
	}
	if e == "*" {
		if mode != RunnerEgressOpen {
			return RunnerEgressEntry{}, NewRunnerEntryError("internet", idx, "%s \"*\" is the open mode, not an entry. Choose the open mode instead.", label)
		}
		return RunnerEgressEntry{Kind: RunnerEgressKindAny, Value: "*"}, nil
	}
	if strings.Contains(e, ":") {
		if strings.Contains(e, "[") || strings.Count(e, ":") > 1 {
			return RunnerEgressEntry{}, NewRunnerEntryError("internet", idx, "%s %q is an IPv6 address, and IPv6 is denied.", label, raw)
		}
		return RunnerEgressEntry{}, NewRunnerEntryError("internet", idx, "%s %q has a port. Internet entries take no port: they use 80 and 443 only.", label, raw)
	}
	if strings.Trim(e, "0123456789./") == "" {
		pfx, ok := parseIPv4Prefix(e)
		if !ok {
			return RunnerEgressEntry{}, NewRunnerEntryError("internet", idx, "%s %q is not a valid IPv4 address or CIDR.", label, raw)
		}
		if pfx.Masked() != pfx {
			return RunnerEgressEntry{}, NewRunnerEntryError("internet", idx, "%s %q has host bits set. Write it as %s.", label, raw, pfx.Masked())
		}
		if strings.Contains(e, "/") {
			return RunnerEgressEntry{Kind: RunnerEgressKindCIDR, Value: pfx.String()}, nil
		}
		return RunnerEgressEntry{Kind: RunnerEgressKindIP, Value: pfx.Addr().String()}, nil
	}
	if rest, ok := strings.CutPrefix(e, "*."); ok {
		n, err := hostName(idx, raw, rest)
		if err != nil {
			return RunnerEgressEntry{}, err
		}
		return RunnerEgressEntry{Kind: RunnerEgressKindWild, Value: n}, nil
	}
	n, err := hostName(idx, raw, e)
	if err != nil {
		return RunnerEgressEntry{}, err
	}
	return RunnerEgressEntry{Kind: RunnerEgressKindExact, Value: n}, nil
}

func hostName(idx int, raw, s string) (string, error) {
	const label = "Internet entry"
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 {
		return "", NewRunnerEntryError("internet", idx, "%s %q is not a host name.", label, raw)
	}
	labels := strings.Split(s, ".")
	for _, lb := range labels {
		if strings.Contains(lb, "*") {
			return "", NewRunnerEntryError("internet", idx, "%s %q has a '*' that is not the whole first label. Only *.name is allowed.", label, raw)
		}
		if !tileschema.ValidDNSLabel(lb) {
			return "", NewRunnerEntryError("internet", idx, "%s %q has the label %q, which is not a host-name label.", label, raw, lb)
		}
	}
	if allDigits(labels[len(labels)-1]) {
		return "", NewRunnerEntryError("internet", idx, "%s %q looks like a malformed IP address.", label, raw)
	}
	return s, nil
}
