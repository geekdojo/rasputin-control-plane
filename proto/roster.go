package proto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// The cluster roster (geekdojo/geekdojo-brain#1299).
//
// A compute node's SSH guard (rasputin-os, rasputin-ssh-guard) refuses SSH
// between the compute and every other cluster node. It learns which addresses
// belong to cluster nodes from one file the agent writes, the roster, which
// the api builds from inventory and Headscale and sends on roster.install.
//
// This file is the roster's one Go definition: its path, its format, the rule
// an address must meet, and its fingerprint. The shell guard checks the same
// format on its own, because it is the last boundary before root netfilter
// input; a reader on the node (the runner pool, #1213/#1218) reads the file
// through ParseRosterFileBMC and builds no second list. The file also lists
// each network BMC's address under its host's id with the role RosterRoleBMC
// (#1300), so a runner pool worker is denied the BMC like a node.

// RosterInstallVerb is the agent command that installs the roster on a
// compute: rasputin.node.<id>.cmd.roster.install.
const RosterInstallVerb = "roster.install"

// RosterInstallSubject is the cmd subject for roster.install on nodeID.
func RosterInstallSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, RosterInstallVerb)
}

// RosterFilePath is where the agent keeps the roster on a compute: on the
// persistent partition, so the guard applies it at boot before any container
// starts, root-owned at 0600 under the agent-state tree.
const RosterFilePath = "/var/lib/rasputin/agent-state/cluster-nodes"

// RosterHeader is the roster's first line, exactly.
const RosterHeader = "rasputin-cluster-nodes 1"

// RosterRoleBMC marks a roster line as a network BMC's address, listed under
// the node id of the BMC's host (geekdojo/geekdojo-brain#1300). It is a roster
// role only, never a node role: it is not in AllRoles, so ValidRole refuses it
// and no node can register with it. ParseRosterFile refuses a file that
// carries it, so a reader that does not know the mark refuses the whole file
// rather than reading the BMC as an ordinary node; a reader that applies it
// opts in through ParseRosterFileBMC.
const RosterRoleBMC NodeRole = "bmc"

// The registration-metadata keys the roster adds.
const (
	// MetadataClusterRoster is the fingerprint (RosterFingerprint) of the
	// roster the compute's guard has APPLIED, read from the guard's record;
	// on an image without the guard, the file's fingerprint. "" or absent
	// when the node holds none.
	MetadataClusterRoster = "clusterRoster"
	// MetadataSSHGuard is the guard's state as "<state>/<reason>", or the
	// bare state when it has no reason (see SSHGuardReport).
	MetadataSSHGuard = "sshGuard"
	// MetadataHostAddrs is every unicast address on the node's interfaces,
	// except loopback and the tailnet, Docker and runner interfaces, as
	// canonical strings. Every role reports it; the api trusts it only from
	// a controlplane or a firewall.
	MetadataHostAddrs = "hostAddrs"
	// MetadataBMCEndpointAddrs is the addresses the BMC host's agent last
	// resolved its network BMC's endpoint to, as canonical strings. Only the
	// configured BMC host that advertises CapabilityBMCTargets is trusted
	// for it; the api lists them as that node's RosterRoleBMC lines.
	MetadataBMCEndpointAddrs = "bmcEndpointAddrs"
)

// The SSH guard's states, as its outcome record and the agent report them.
const (
	SSHGuardApplied       = "applied"
	SSHGuardWaiting       = "waiting"
	SSHGuardClosed        = "closed"
	SSHGuardFailed        = "failed"
	SSHGuardNotApplicable = "not-applicable"
	// SSHGuardAbsent is the agent's report on an image whose guard unit
	// does not exist.
	SSHGuardAbsent = "absent"
)

// The failed reasons the agent itself reports, over the guard's own.
const (
	// SSHGuardReasonWrite: the roster could not be written to disk.
	SSHGuardReasonWrite = "write"
	// SSHGuardReasonDrift: the guard's applied roster still differs from the
	// file after two restarts.
	SSHGuardReasonDrift = "drift"
)

// SSHGuardReport is the MetadataSSHGuard value for state and reason: the
// bare state when reason is empty or "-".
func SSHGuardReport(state, reason string) string {
	if reason == "" || reason == "-" {
		return state
	}
	return state + "/" + reason
}

// ParseSSHGuardReport splits a MetadataSSHGuard value into state and reason.
func ParseSSHGuardReport(v string) (state, reason string) {
	state, reason, _ = strings.Cut(v, "/")
	return state, reason
}

// RosterInstallCmd carries the roster file. It holds addresses and node ids,
// no secret.
type RosterInstallCmd struct {
	File []byte `json:"file"`
}

// RosterInstallAck is the agent's answer to roster.install.
//
// OK means the file on disk is the one sent and the guard has applied it (or
// the image has no guard). Fingerprint is RosterFingerprint of the file the
// node now holds; GuardState and GuardReason are what it now reports under
// MetadataSSHGuard.
type RosterInstallAck struct {
	NodeID      string `json:"nodeId"`
	OK          bool   `json:"ok"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Changed is true when this install changed the file's bytes.
	Changed     bool   `json:"changed"`
	GuardState  string `json:"guardState,omitempty"`
	GuardReason string `json:"guardReason,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// RosterEntry is one node in the roster: its id, its role and every address
// the roster lists for it.
type RosterEntry struct {
	NodeID string
	Role   NodeRole
	Addrs  []netip.Addr
}

var (
	rosterNodeID = regexp.MustCompile(`^[a-z0-9-]+$`)
	rosterAddr   = regexp.MustCompile(`^(?:[0-9.]+|[0-9a-f:]+)$`)
)

// ValidRosterNodeID reports whether id may appear in the roster.
func ValidRosterNodeID(id string) bool { return rosterNodeID.MatchString(id) }

// ValidRosterAddr reports why a may not appear in the roster, or nil when it
// may. A roster address is a canonical unicast address: no zone, not an
// IPv4-mapped IPv6 address, not loopback, multicast or unspecified, and not
// IPv6 link-local. IPv4 link-local is allowed, because a node with
// LinkLocalAddressing=ipv4 can hold one.
func ValidRosterAddr(a netip.Addr) error {
	switch {
	case !a.IsValid():
		return errors.New("not an address")
	case a.Zone() != "":
		return errors.New("carries a zone")
	case a.Is4In6():
		return errors.New("is an IPv4-mapped IPv6 address")
	case a.IsLoopback():
		return errors.New("is a loopback address")
	case a.IsMulticast():
		return errors.New("is a multicast address")
	case a.IsUnspecified():
		return errors.New("is the unspecified address")
	case a.Is6() && a.IsLinkLocalUnicast():
		return errors.New("is an IPv6 link-local address")
	}
	return nil
}

// ParseRosterAddr parses s as a roster address: the canonical text of an
// address ValidRosterAddr accepts, so a dotted quad with no leading zeros or
// lowercase IPv6 in its shortest form.
func ParseRosterAddr(s string) (netip.Addr, error) {
	if !rosterAddr.MatchString(s) {
		return netip.Addr{}, errors.New("is not a dotted quad or lowercase IPv6 address")
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errors.New("is not an address")
	}
	if a.String() != s {
		return netip.Addr{}, errors.New("is not in canonical form")
	}
	if err := ValidRosterAddr(a); err != nil {
		return netip.Addr{}, err
	}
	return a, nil
}

// RenderRosterFile renders entries as the roster: the header, then one line
// "<node-id> <role> <address>" per address, sorted, each ending in a newline.
// A duplicate line is written once. It refuses an entry the roster cannot
// carry and a roster with no controlplane address, so what it renders always
// passes ParseRosterFileBMC, and passes ParseRosterFile when no entry has the
// RosterRoleBMC role.
func RenderRosterFile(entries []RosterEntry) ([]byte, error) {
	seen := map[string]bool{}
	var lines []string
	hasCP := false
	for _, e := range entries {
		if !ValidRosterNodeID(e.NodeID) {
			return nil, fmt.Errorf("roster: node id %q is not [a-z0-9-]+", e.NodeID)
		}
		if !ValidRole(e.Role) && e.Role != RosterRoleBMC {
			return nil, fmt.Errorf("roster: node %s has unknown role %q", e.NodeID, e.Role)
		}
		for _, a := range e.Addrs {
			if err := ValidRosterAddr(a); err != nil {
				return nil, fmt.Errorf("roster: node %s address %s %w", e.NodeID, a, err)
			}
			l := e.NodeID + " " + string(e.Role) + " " + a.String()
			if !seen[l] {
				seen[l] = true
				lines = append(lines, l)
			}
			if e.Role == RoleControlPlane {
				hasCP = true
			}
		}
	}
	if !hasCP {
		return nil, errors.New("roster: no controlplane address")
	}
	sort.Strings(lines)
	var b bytes.Buffer
	b.WriteString(RosterHeader + "\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	return b.Bytes(), nil
}

// ParseRosterFile parses a roster. It refuses the whole file on any line it
// does not accept, on CRLF line ends, on a node id listed under two roles, and
// on a file with no controlplane line. Errors name the line number, never the
// line's text, because the text is untrusted input.
//
// A RosterRoleBMC line is refused as an unknown role: a reader that does not
// apply BMC lines must not read one as a node. ParseRosterFileBMC accepts
// them.
//
// Entries come back sorted by node id, each node's addresses in the order
// their lines sort.
func ParseRosterFile(data []byte) ([]RosterEntry, error) {
	return parseRoster(data, false)
}

// ParseRosterFileBMC parses a roster as ParseRosterFile does and also accepts
// RosterRoleBMC lines. A node id may be listed under one node role and also
// under RosterRoleBMC (it is the BMC's host), or under RosterRoleBMC alone;
// two node roles for one id are still refused.
//
// Each id's RosterRoleBMC addresses come back as their own entry, after that
// id's node-role entry. Entries are sorted by node id.
func ParseRosterFileBMC(data []byte) ([]RosterEntry, error) {
	return parseRoster(data, true)
}

func parseRoster(data []byte, acceptBMC bool) ([]RosterEntry, error) {
	if len(data) == 0 {
		return nil, errors.New("roster: the file is empty")
	}
	if bytes.IndexByte(data, '\r') >= 0 {
		return nil, errors.New("roster: the file has CR characters (CRLF line ends are refused)")
	}
	text := string(data)
	text = strings.TrimSuffix(text, "\n")
	lines := strings.Split(text, "\n")
	if lines[0] != RosterHeader {
		return nil, errors.New("roster: line 1 is not the header " + RosterHeader)
	}
	byID := map[string]*RosterEntry{}
	bmcByID := map[string]*RosterEntry{}
	hasCP := false
	for i, l := range lines[1:] {
		n := i + 2
		f := strings.Split(l, " ")
		if len(f) != 3 {
			return nil, fmt.Errorf("roster: line %d does not have three fields", n)
		}
		if !ValidRosterNodeID(f[0]) {
			return nil, fmt.Errorf("roster: line %d has an invalid node id", n)
		}
		role := NodeRole(f[1])
		isBMC := role == RosterRoleBMC
		if (isBMC && !acceptBMC) || (!isBMC && !ValidRole(role)) {
			return nil, fmt.Errorf("roster: line %d has an unknown role", n)
		}
		a, err := ParseRosterAddr(f[2])
		if err != nil {
			return nil, fmt.Errorf("roster: line %d address %w", n, err)
		}
		m := byID
		if isBMC {
			m = bmcByID
		}
		e, ok := m[f[0]]
		if !ok {
			e = &RosterEntry{NodeID: f[0], Role: role}
			m[f[0]] = e
		} else if e.Role != role {
			return nil, fmt.Errorf("roster: line %d lists a node under a second role", n)
		}
		e.Addrs = append(e.Addrs, a)
		if role == RoleControlPlane {
			hasCP = true
		}
	}
	if !hasCP {
		return nil, errors.New("roster: no controlplane line")
	}
	out := make([]RosterEntry, 0, len(byID)+len(bmcByID))
	for _, m := range []map[string]*RosterEntry{byID, bmcByID} {
		for _, e := range m {
			sort.Slice(e.Addrs, func(i, j int) bool { return e.Addrs[i].String() < e.Addrs[j].String() })
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		// One id has at most one node-role entry and one BMC entry; the
		// node role sorts first.
		return out[j].Role == RosterRoleBMC && out[i].Role != RosterRoleBMC
	})
	return out, nil
}

// RosterFingerprint is the lowercase-hex SHA-256 of the roster's bytes: what
// the guard records as roster= (busybox sha256sum) and what a compute reports
// under MetadataClusterRoster.
func RosterFingerprint(file []byte) string {
	sum := sha256.Sum256(file)
	return hex.EncodeToString(sum[:])
}
