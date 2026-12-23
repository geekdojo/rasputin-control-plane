package radius

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

const (
	// ContainerName is the one RADIUS container's name.
	ContainerName = "rasputin-radius"
	// NetworkName is its bridge network's.
	NetworkName = "rasputin-radius"
	// networkSubnet is that bridge's fixed subnet; the container always
	// holds containerIP on it, so the listeners can bind one address.
	networkSubnet = "10.255.18.0/29"
	containerIP   = "10.255.18.2"
	// configMount is where the container sees its generation, read-only.
	configMount = "/etc/rasputin-radius"
	// radiusEntrypoint is radiusd in the image (it is not on the image's
	// PATH outside its entrypoint script).
	radiusEntrypoint = "/opt/sbin/radiusd"
	// GenerationLabel carries SpecHash on the running container.
	GenerationLabel = "rasputin.generation"

	mib = 1 << 20
	// radiusMemoryLimit is the container's memory limit: 4 × the
	// memory.peak CI-R9 measured, rounded up to a whole MiB. CI run
	// 50710038856 (geekdojo/rasputin-control-plane#680) measured
	// memory.peak = 47321088 bytes (45.13 MiB); 4 × that is 180.51 MiB.
	radiusMemoryLimit = 181 * mib
	// radiusPIDsLimit is 2 × (radiusMaxServers + the non-pool tasks CI-R9
	// measured). The same run measured pids.peak = 11, the pool's
	// start_servers 5 threads among them, so at most 6 tasks are outside
	// the pool: 2 × (32 + 6).
	radiusPIDsLimit = 2 * (radiusMaxServers + 6)
)

// MemoryLimit and PIDsLimit are the container's limits as docker inspect
// reports them (HostConfig.Memory, HostConfig.PidsLimit), for the CI cases
// that check the running container against them.
const (
	MemoryLimit = radiusMemoryLimit
	PIDsLimit   = radiusPIDsLimit
)

// Owner is the uid and gid the container runs as, and that owns its
// generation's files.
type Owner struct{ UID, GID int }

// ApplianceUID and ApplianceGID are the appliance's RADIUS uid and gid. No
// account in the image or on the host holds them, so the container's
// process can read its own generation and nothing else on the host.
const (
	ApplianceUID = 1812
	ApplianceGID = 1812
)

// RunInput is what RunArgs builds from.
type RunInput struct {
	// LANIPs are the addresses the ports are published on, by value.
	LANIPs []netip.Addr
	// RadSec publishes 2083/tcp too (Identity 9.4).
	RadSec bool
	// GenDir is the host directory mounted read-only at configMount.
	GenDir string
	Owner  Owner
	// Image is the reference docker run is given: an image ID on an
	// appliance, the digest-pinned reference elsewhere.
	Image string
	// BridgeHost is the name FreeRADIUS reaches the api by, <cid>.local:
	// mapped to the host's gateway (--add-host … :host-gateway, D-HOSTGW).
	BridgeHost string
}

// The UDP ports RADIUS publishes on each LAN IPv4: authentication and
// accounting (RFC 2865, RFC 2866). The RADIUS tab shows the same numbers
// (geekdojo/geekdojo-brain#1047).
const (
	AuthPort       = 1812
	AccountingPort = 1813
)

// RunArgs is the docker run argument list after "run -d": pure, with no
// label (WithLabel adds it after hashing). It maps BridgeHost to the host's
// gateway, so FreeRADIUS reaches the api's node listener. It publishes 1812/udp and
// 1813/udp, and 2083/tcp only with RadSec, on each LAN IPv4 by value, never
// on every address. It refuses no address, a loopback, unspecified or
// non-IPv4 one, root as the owner, and an empty generation or image.
func RunArgs(in RunInput) ([]string, error) {
	if len(in.LANIPs) == 0 {
		return nil, errNoLANIPv4
	}
	if in.GenDir == "" || in.Image == "" || in.BridgeHost == "" {
		return nil, errors.New("radius: run arguments need a generation directory, an image and the api's host name")
	}
	if in.Owner.UID <= 0 || in.Owner.GID <= 0 {
		return nil, fmt.Errorf("radius: the container must not run as root (uid %d, gid %d)", in.Owner.UID, in.Owner.GID)
	}
	args := []string{
		"--name", ContainerName,
		"--restart", "unless-stopped",
		"--network", NetworkName, "--ip", containerIP,
		"--add-host", in.BridgeHost + ":host-gateway",
	}
	for _, ip := range in.LANIPs {
		if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
			return nil, fmt.Errorf("%w: %s is not a usable LAN IPv4", errNoLANIPv4, ip)
		}
		s := ip.String()
		auth, acct := strconv.Itoa(AuthPort), strconv.Itoa(AccountingPort)
		args = append(args, "-p", s+":"+auth+":"+auth+"/udp", "-p", s+":"+acct+":"+acct+"/udp")
		if in.RadSec {
			args = append(args, "-p", s+":2083:2083/tcp")
		}
	}
	args = append(args,
		"--mount", mountPrefix+in.GenDir+",target="+configMount+",readonly",
		"--user", strconv.Itoa(in.Owner.UID)+":"+strconv.Itoa(in.Owner.GID),
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--memory", strconv.Itoa(radiusMemoryLimit),
		"--pids-limit", strconv.Itoa(radiusPIDsLimit),
		"--entrypoint", radiusEntrypoint,
		in.Image,
		"-f", "-l", "stdout", "-d", configMount,
	)
	return args, nil
}

// errNoLANIPv4 is RunArgs' refusal when nothing can be published.
var errNoLANIPv4 = errors.New("radius: no usable LAN IPv4 to publish on")

// WithLabel is args with one --label GenerationLabel=hash inserted before
// the image reference, every other argument unchanged and in order.
func WithLabel(args []string, hash string) []string {
	i := slices.Index(args, "--entrypoint")
	at := len(args)
	if i >= 0 && i+2 <= len(args) {
		at = i + 2
	}
	out := make([]string, 0, len(args)+2)
	out = append(out, args[:at]...)
	out = append(out, "--label", GenerationLabel+"="+hash)
	return append(out, args[at:]...)
}
