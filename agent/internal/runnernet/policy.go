package runnernet

import (
	"net/netip"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// Spec is a pool's network policy as the start command carries it; #1219 maps
// its wire type onto this. Entries of a switch that is off are not used.
type Spec struct {
	Home    bool `json:"home"`
	Mesh    bool `json:"mesh"`
	Console bool `json:"console"`
	// HomeEntries and MeshEntries are a.b.c.d[/n][:port], IPv4, inside the
	// switch's range. None means the whole range on any port.
	HomeEntries []string `json:"homeEntries"`
	MeshEntries []string `json:"meshEntries"`
	// EgressEntries are IPv4 addresses, IPv4 CIDRs, exact names or *.name,
	// added to the mode's list.
	EgressEntries []string `json:"egressEntries"`
	// EgressMode is github, registries or open. Nothing is inferred.
	EgressMode string `json:"egressMode"`
}

// The egress modes.
const (
	ModeGitHub     = proto.RunnerEgressGitHub
	ModeRegistries = proto.RunnerEgressRegistries
	ModeOpen       = proto.RunnerEgressOpen
)

// meshRange is the tailnet's address range.
var meshRange = netip.MustParsePrefix(proto.RunnerMeshRange)

// presetGitHub is GitHub's "Communication requirements" for self-hosted
// runners, wildcards included, without the VNet-only entries
// (api.snapcraft.io, *.core.windows.net). From the spike's fixture, read
// 2026-12-30.
var presetGitHub = []string{
	"github.com",
	"api.github.com",
	"*.actions.githubusercontent.com",
	"codeload.github.com",
	"results-receiver.actions.githubusercontent.com",
	"*.blob.core.windows.net",
	"objects.githubusercontent.com",
	"objects-origin.githubusercontent.com",
	"github-releases.githubusercontent.com",
	"github-registry-files.githubusercontent.com",
	"*.pkg.github.com",
	"pkg-containers.githubusercontent.com",
	"ghcr.io",
	"github-cloud.githubusercontent.com",
	"github-cloud.s3.amazonaws.com",
	"dependabot-actions.githubapp.com",
	"release-assets.githubusercontent.com",
}

// presetRegistries is GitHub plus the common package registries.
var presetRegistries = append(append([]string(nil), presetGitHub...),
	"registry.npmjs.org",
	"pypi.org", "files.pythonhosted.org",
	"proxy.golang.org", "sum.golang.org", "go.dev", "dl.google.com",
	"crates.io", "index.crates.io", "static.crates.io",
	"rubygems.org", "index.rubygems.org",
	"repo.maven.apache.org", "repo1.maven.org",
	"api.nuget.org",
)

func preset(mode string) ([]string, bool) {
	switch mode {
	case ModeGitHub:
		return presetGitHub, true
	case ModeRegistries:
		return presetRegistries, true
	case ModeOpen:
		return nil, true
	}
	return nil, false
}

// SwitchEntry is one Home network or Mesh entry. Port 0 means any port.
type SwitchEntry = proto.RunnerSwitchEntry

// The kinds of internet entry.
const (
	egressIP    = proto.RunnerEgressKindIP
	egressCIDR  = proto.RunnerEgressKindCIDR
	egressExact = proto.RunnerEgressKindExact
	egressWild  = proto.RunnerEgressKindWild
	egressAny   = proto.RunnerEgressKindAny
)

type egressEntry struct {
	kind, value string
}

// Policy is a parsed Spec with the node's LAN prefix frozen into it at
// Prepare. A live unit's Policy never changes.
type Policy struct {
	Home, Mesh, Console bool
	HomeEntries         []SwitchEntry
	MeshEntries         []SwitchEntry
	Mode                string
	// LAN is the node's LAN prefix when the policy was parsed.
	LAN netip.Prefix

	egress      []egressEntry // the mode's list plus the owner's, de-duplicated
	ownerEgress int           // how many owner entries, for the log
	spec        Spec          // what it was parsed from, for policy.json
}

// anySwitch reports whether the worker gets a switch network.
func (p Policy) anySwitch() bool { return p.Home || p.Mesh || p.Console }

// ParsePolicy validates spec against the node's LAN prefix. It refuses a nil
// spec (no_policy), Home network on with no IPv4 LAN prefix (no_lan), and any
// entry or mode the unit cannot take (invalid_policy), with a sentence that
// names the entry.
func ParsePolicy(spec *Spec, lan netip.Prefix) (Policy, error) {
	if spec == nil {
		return Policy{}, refuse(ReasonNoPolicy, "", sentencef("No network policy was given for the worker."))
	}
	list, ok := preset(spec.EgressMode)
	if !ok {
		if spec.EgressMode == "" {
			return Policy{}, refuse(ReasonInvalidPolicy, "", entryErr("egress mode", 0, "The egress mode is empty. It must be github, registries or open."))
		}
		return Policy{}, refuse(ReasonInvalidPolicy, "", entryErr("egress mode", 0, "The egress mode %q is not github, registries or open.", spec.EgressMode))
	}
	p := Policy{Home: spec.Home, Mesh: spec.Mesh, Console: spec.Console, Mode: spec.EgressMode, spec: cloneSpec(*spec)}
	if lan.IsValid() && lan.Addr().Is4() {
		p.LAN = lan.Masked()
	}
	if spec.Home {
		if !p.LAN.IsValid() {
			return Policy{}, refuse(ReasonNoLAN, "", sentencef("Home network is on, but the node has no IPv4 LAN prefix."))
		}
		es, err := switchEntries("home", "Home network entry", spec.HomeEntries, p.LAN, "the LAN range "+p.LAN.String())
		if err != nil {
			return Policy{}, refuse(ReasonInvalidPolicy, "", err)
		}
		p.HomeEntries = es
	}
	if spec.Mesh {
		es, err := switchEntries("mesh", "Mesh entry", spec.MeshEntries, meshRange, "the mesh range "+meshRange.String())
		if err != nil {
			return Policy{}, refuse(ReasonInvalidPolicy, "", err)
		}
		p.MeshEntries = es
	}
	seen := map[egressEntry]bool{}
	for _, e := range list {
		ee, err := parseEgress(0, e, spec.EgressMode)
		if err != nil {
			// The presets are constants; a test pins that every one parses.
			return Policy{}, refuse(ReasonInvalidPolicy, "", err)
		}
		if !seen[ee] {
			seen[ee] = true
			p.egress = append(p.egress, ee)
		}
	}
	for i, e := range spec.EgressEntries {
		ee, err := parseEgress(i+1, e, spec.EgressMode)
		if err != nil {
			return Policy{}, refuse(ReasonInvalidPolicy, "", err)
		}
		p.ownerEgress++
		if !seen[ee] {
			seen[ee] = true
			p.egress = append(p.egress, ee)
		}
	}
	return p, nil
}

func cloneSpec(s Spec) Spec {
	s.HomeEntries = append([]string(nil), s.HomeEntries...)
	s.MeshEntries = append([]string(nil), s.MeshEntries...)
	s.EgressEntries = append([]string(nil), s.EgressEntries...)
	return s
}

// switchEntries parses a switch's entries; none is the whole range.
func switchEntries(field, label string, entries []string, rng netip.Prefix, rngName string) ([]SwitchEntry, error) {
	if len(entries) == 0 {
		return []SwitchEntry{{Prefix: rng}}, nil
	}
	var out []SwitchEntry
	for i, raw := range entries {
		e, err := proto.ParseRunnerSwitchEntry(field, label, i+1, raw, rng, rngName)
		if err != nil {
			return nil, err
		}
		dup := false
		for _, x := range out {
			if x == e {
				dup = true
			}
		}
		if !dup {
			out = append(out, e)
		}
	}
	return out, nil
}

// parseEgress reads one internet entry. idx is its position in the owner's
// list from 1, or 0 for a preset. The parser is proto's, shared with the api
// (geekdojo/geekdojo-brain#1228); this converts its result.
func parseEgress(idx int, raw, mode string) (egressEntry, error) {
	e, err := proto.ParseRunnerEgressEntry(idx, raw, mode)
	if err != nil {
		return egressEntry{}, err
	}
	return egressEntry{kind: e.Kind, value: e.Value}, nil
}
