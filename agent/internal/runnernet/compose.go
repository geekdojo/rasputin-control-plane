package runnernet

import (
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// LabelUnit is the label on every Docker object a unit owns.
const LabelUnit = "rasputin.runnernet"

// ProxyAlias is the proxy's name on the internal network, and ProxyURL the
// address the worker's proxy variables carry.
const (
	ProxyAlias = "rrp-proxy"
	ProxyURL   = "http://" + ProxyAlias + ":3128"
)

const (
	squidConfName   = "squid.conf"
	composeName     = "compose.json"
	policyName      = "policy.json"
	squidConfTarget = "/etc/squid/rrp.conf"
	sysctlNoIPv6    = "net.ipv6.conf.all.disable_ipv6"
)

// unitDir is the unit's directory under runDir.
func unitDir(runDir string, id UnitID) string { return filepath.Join(runDir, names(id).Project) }

type composeFile struct {
	Name     string                    `json:"name"`
	Services map[string]composeService `json:"services"`
	Networks map[string]composeNetwork `json:"networks"`
}

type composeService struct {
	Image         string                       `json:"image"`
	ContainerName string                       `json:"container_name"`
	Entrypoint    []string                     `json:"entrypoint"`
	User          string                       `json:"user"`
	ReadOnly      bool                         `json:"read_only"`
	CapDrop       []string                     `json:"cap_drop"`
	SecurityOpt   []string                     `json:"security_opt"`
	MemLimit      string                       `json:"mem_limit"`
	MemswapLimit  string                       `json:"memswap_limit"`
	PidsLimit     int                          `json:"pids_limit"`
	Ulimits       map[string]int               `json:"ulimits"`
	Sysctls       map[string]string            `json:"sysctls"`
	Tmpfs         []string                     `json:"tmpfs"`
	Volumes       []composeVolume              `json:"volumes"`
	Networks      map[string]composeServiceNet `json:"networks"`
	Labels        map[string]string            `json:"labels"`
	PullPolicy    string                       `json:"pull_policy"`
}

type composeVolume struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

type composeServiceNet struct {
	Aliases []string `json:"aliases,omitempty"`
}

type composeNetwork struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver"`
	Internal   bool              `json:"internal"`
	EnableIPv6 bool              `json:"enable_ipv6"`
	DriverOpts map[string]string `json:"driver_opts"`
	Labels     map[string]string `json:"labels"`
}

// ProxyMemoryBytes is the proxy's memory limit, which a worker's admission
// adds to the worker's own budget (geekdojo/geekdojo-brain#1219).
const ProxyMemoryBytes = 96 << 20

// proxyMemLimit is ProxyMemoryBytes in Compose's notation.
const proxyMemLimit = "96m"

// RenderCompose is the unit's Compose project as JSON, which Compose reads as
// YAML. Every value goes through encoding/json, so a runDir holding quotes or
// newlines stays one string. The proxy carries the spike's hardening, and
// proxyLabels (the worker's scope labels, checked by Prepare) beside
// LabelUnit. The switch network is never declared here: Prepare creates it
// itself, so the worker, which is not a Compose service, can join it.
func RenderCompose(id UnitID, p Policy, proxyImage, runDir string, proxyLabels map[string]string) ([]byte, error) {
	if !id.valid() {
		return nil, fmt.Errorf("compose: invalid unit id %q", id)
	}
	if proxyImage == "" || strings.TrimSpace(runDir) == "" {
		return nil, fmt.Errorf("compose: proxy image and run directory are required")
	}
	n := names(id)
	labels := map[string]string{LabelUnit: string(id)}
	network := func(name string, internal bool) composeNetwork {
		return composeNetwork{
			Name: name, Driver: "bridge", Internal: internal, EnableIPv6: false,
			DriverOpts: map[string]string{"com.docker.network.bridge.name": name},
			Labels:     labels,
		}
	}
	nets := map[string]composeNetwork{
		n.Internal: network(n.Internal, true),
		n.Egress:   network(n.Egress, false),
	}
	proxy := map[string]string{LabelUnit: string(id)}
	for k, v := range proxyLabels {
		proxy[k] = v
	}
	f := composeFile{
		Name: n.Project,
		Services: map[string]composeService{"proxy": {
			Image: proxyImage,
			// F-1218-14: without it Compose names the container
			// rrp-<id>-proxy-1, and nothing addressing rrp-<id>-proxy finds it.
			ContainerName: n.Proxy,
			Entrypoint:    []string{"/usr/sbin/squid-gnutls", "-N", "-f", squidConfTarget},
			User:          "proxy",
			ReadOnly:      true,
			CapDrop:       []string{"ALL"},
			SecurityOpt:   []string{"no-new-privileges:true"},
			MemLimit:      proxyMemLimit,
			MemswapLimit:  proxyMemLimit,
			PidsLimit:     64,
			Ulimits:       map[string]int{"core": 0},
			Sysctls:       map[string]string{sysctlNoIPv6: "1"},
			Tmpfs:         []string{"/tmp:size=8m"},
			Volumes: []composeVolume{{
				Type: "bind", Source: filepath.Join(unitDir(runDir, id), squidConfName),
				Target: squidConfTarget, ReadOnly: true,
			}},
			Networks: map[string]composeServiceNet{
				n.Internal: {Aliases: []string{ProxyAlias}},
				n.Egress:   {},
			},
			Labels:     proxy,
			PullPolicy: "missing",
		}},
		Networks: nets,
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("compose: %w", err)
	}
	return append(b, '\n'), nil
}

// Attachment is how the worker joins its unit: a plain container on these
// networks with this environment, never a Compose service.
type Attachment struct {
	// Project is the unit's Compose project, and ComposePath its file.
	Project, ComposePath string
	// Networks are the worker's networks, in order: rrpi<id>, plus rrps<id>
	// with a switch on. The first is its NetworkMode.
	Networks []string
	// Env holds the proxy variables, and with a switch on NO_PROXY and
	// no_proxy for exactly what the switches open (F-1218-04).
	Env map[string]string
	// Sysctls disables IPv6 in the worker.
	Sysctls map[string]string
}

// clone is a copy that shares no map or slice with a.
func (a Attachment) clone() Attachment {
	a.Networks = slices.Clone(a.Networks)
	a.Env = maps.Clone(a.Env)
	a.Sysctls = maps.Clone(a.Sysctls)
	return a
}

// attachment builds the Attachment for a prepared unit.
func attachment(id UnitID, p Policy, inv Inventory, composePath string) Attachment {
	n := names(id)
	a := Attachment{
		Project:     n.Project,
		ComposePath: composePath,
		Networks:    []string{n.Internal},
		Env: map[string]string{
			"HTTP_PROXY": ProxyURL, "HTTPS_PROXY": ProxyURL,
			"http_proxy": ProxyURL, "https_proxy": ProxyURL,
		},
		Sysctls: map[string]string{sysctlNoIPv6: "1"},
	}
	if !p.anySwitch() {
		return a
	}
	a.Networks = append(a.Networks, n.Switch)
	var np []string
	seen := map[string]bool{}
	addS := func(s string) {
		if !seen[s] {
			seen[s] = true
			np = append(np, s)
		}
	}
	// Ports are dropped: proxy-bypass lists have no port syntax.
	if p.Home {
		for _, e := range p.HomeEntries {
			addS(e.Prefix.String())
		}
		for _, x := range inv.OtherLAN {
			addS(x.String())
		}
	}
	if p.Mesh {
		for _, e := range p.MeshEntries {
			addS(e.Prefix.String())
		}
		for _, x := range inv.OtherMesh {
			addS(x.String())
		}
	}
	if p.Console {
		for _, x := range inv.ControlPlane {
			addS(x.String())
		}
	}
	sort.Strings(np)
	v := strings.Join(np, ",")
	a.Env["NO_PROXY"], a.Env["no_proxy"] = v, v
	return a
}
