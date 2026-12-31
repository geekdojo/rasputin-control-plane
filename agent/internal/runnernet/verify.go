package runnernet

import (
	"fmt"
	"strings"
)

// saved is parsed iptables-save output: table, then chain, then its rule
// lines ("-A <chain> ...") in order. Declared chains are present with no
// lines.
type saved map[string]map[string][]string

// parseSave parses iptables-save or ip6tables-save output. Anything it does
// not recognise refuses the whole output, because the order check must never
// pass on text it could not read.
func parseSave(b []byte) (saved, error) {
	out := saved{}
	table := ""
	sawCommit := false
	for i, l := range strings.Split(string(b), "\n") {
		n := i + 1
		l = strings.TrimRight(l, "\r")
		switch {
		case strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "*"):
			if table != "" {
				return nil, fmt.Errorf("save output line %d: table %s has no COMMIT", n, table)
			}
			table = strings.TrimPrefix(l, "*")
			if table == "" {
				return nil, fmt.Errorf("save output line %d: a table with no name", n)
			}
			if out[table] == nil {
				out[table] = map[string][]string{}
			}
		case l == "COMMIT":
			if table == "" {
				return nil, fmt.Errorf("save output line %d: COMMIT outside a table", n)
			}
			table, sawCommit = "", true
		case strings.HasPrefix(l, ":"):
			if table == "" {
				return nil, fmt.Errorf("save output line %d: a chain outside a table", n)
			}
			f := strings.Fields(strings.TrimPrefix(l, ":"))
			if len(f) == 0 {
				return nil, fmt.Errorf("save output line %d: a chain with no name", n)
			}
			if _, ok := out[table][f[0]]; !ok {
				out[table][f[0]] = nil
			}
		case strings.HasPrefix(l, "-A "):
			if table == "" {
				return nil, fmt.Errorf("save output line %d: a rule outside a table", n)
			}
			f := strings.Fields(l)
			if len(f) < 2 {
				return nil, fmt.Errorf("save output line %d: a rule with no chain", n)
			}
			out[table][f[1]] = append(out[table][f[1]], strings.Join(f, " "))
		default:
			return nil, fmt.Errorf("save output line %d is not a table, chain, rule or COMMIT", n)
		}
	}
	if table != "" {
		return nil, fmt.Errorf("save output: table %s has no COMMIT", table)
	}
	if !sawCommit {
		return nil, fmt.Errorf("save output has no table")
	}
	return out, nil
}

// checkOrder checks that each of ours is in chain, and that nothing ahead of
// it can let a packet past it: every earlier rule either drops, or is an
// exact rule of some valid unit (its jump, host deny or IPv6 drop). A rule
// that names a unit's object and is not one of those exact shapes, a jump to
// any other chain, an ACCEPT and a RETURN all fail (spike: "no ACCEPT ahead
// of it"). A DROP always passes: it cannot open a path, and Docker's own
// per-container raw drop names the bridge it guards.
func checkOrder(f Family, table, chain string, lines, ours []string) error {
	for _, want := range ours {
		at := -1
		for i, l := range lines {
			if l == want {
				at = i
				break
			}
		}
		if at < 0 {
			return fmt.Errorf("%s %s %s: rule %q is missing", familyName(f), table, chain, want)
		}
		for _, l := range lines[:at] {
			if !harmlessAhead(f, table, chain, l) {
				return fmt.Errorf("%s %s %s: %q is ahead of %q", familyName(f), table, chain, l, want)
			}
		}
	}
	return nil
}

func harmlessAhead(f Family, table, chain, line string) bool {
	tok := strings.Fields(line)
	if len(tok) < 3 {
		return false
	}
	if tok[len(tok)-2] == "-j" && tok[len(tok)-1] == "DROP" {
		return true
	}
	// Otherwise it must be the exact shape of a valid unit's rule.
	for _, t := range tok[2:] {
		if _, id, ok := decodeName(t); ok {
			for _, r := range topRules(id, true) {
				if r.Family == f && r.Table == table && r.Chain == chain && r.saveLine() == line {
					return true
				}
			}
		}
	}
	return false
}

func familyName(f Family) string {
	if f == IPv6 {
		return "ip6tables"
	}
	return "iptables"
}

// residueIn returns each line of save output that names one of the unit's
// objects as a whole token.
func residueIn(b []byte, id UnitID) []string {
	n := names(id)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		for _, t := range strings.Fields(l) {
			if n.has(strings.TrimPrefix(t, ":")) {
				out = append(out, strings.TrimSpace(l))
				break
			}
		}
	}
	return out
}
