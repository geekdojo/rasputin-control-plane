package runnernet

import (
	"regexp"
	"strings"
)

// UnitID names one worker's egress unit. Build one with ParseUnitID.
type UnitID string

var unitIDRE = regexp.MustCompile(`^[a-z0-9]{1,10}$`)

// ParseUnitID accepts 1 to 10 lowercase letters and digits. The alphabet has
// no '-', and every name family has a fixed prefix, so a name decodes to one
// type and one ID (F-1218-02).
func ParseUnitID(s string) (UnitID, error) {
	if !unitIDRE.MatchString(s) {
		return "", sentencef("The worker network unit ID %q is not 1 to 10 lowercase letters and digits.", s)
	}
	return UnitID(s), nil
}

func (id UnitID) valid() bool { return unitIDRE.MatchString(string(id)) }

// The name families. Each prefix has a fixed length, and the project and the
// container differ by the fixed "-proxy" suffix, which no ID can contain.
const (
	prefixInternal    = "rrpi"
	prefixEgress      = "rrpe"
	prefixSwitch      = "rrps"
	prefixWorkerChain = "RRP-w"
	prefixEgressChain = "RRP-e"
	prefixProject     = "rrp-"
	suffixProxy       = "-proxy"
)

// The kinds a name decodes to.
const (
	kindInternal    = "internal"
	kindEgress      = "egress"
	kindSwitch      = "switch"
	kindWorkerChain = "worker-chain"
	kindEgressChain = "egress-chain"
	kindProject     = "project"
	kindProxy       = "proxy"
)

// unitNames is every name a unit owns.
type unitNames struct {
	Internal, Egress, Switch string // bridges and Docker networks
	WorkerChain, EgressChain string // mangle chains
	Project, Proxy           string // Compose project and proxy container
}

func names(id UnitID) unitNames {
	s := string(id)
	return unitNames{
		Internal:    prefixInternal + s,
		Egress:      prefixEgress + s,
		Switch:      prefixSwitch + s,
		WorkerChain: prefixWorkerChain + s,
		EgressChain: prefixEgressChain + s,
		Project:     prefixProject + s,
		Proxy:       prefixProject + s + suffixProxy,
	}
}

// all is the set of names, for whole-token matching.
func (n unitNames) all() []string {
	return []string{n.Internal, n.Egress, n.Switch, n.WorkerChain, n.EgressChain, n.Project, n.Proxy}
}

func (n unitNames) has(tok string) bool {
	for _, x := range n.all() {
		if x == tok {
			return true
		}
	}
	return false
}

// decodeName returns the kind and unit of a name any unit could own, or false.
func decodeName(s string) (kind string, id UnitID, ok bool) {
	try := func(prefix, suffix, k string) bool {
		if !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, suffix) || len(s) < len(prefix)+len(suffix) {
			return false
		}
		cand := UnitID(s[len(prefix) : len(s)-len(suffix)])
		if !cand.valid() {
			return false
		}
		kind, id = k, cand
		return true
	}
	switch {
	case try(prefixInternal, "", kindInternal),
		try(prefixEgress, "", kindEgress),
		try(prefixSwitch, "", kindSwitch),
		try(prefixWorkerChain, "", kindWorkerChain),
		try(prefixEgressChain, "", kindEgressChain),
		try(prefixProject, suffixProxy, kindProxy),
		try(prefixProject, "", kindProject):
		return kind, id, true
	}
	return "", "", false
}
