package mesh

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"gopkg.in/yaml.v3"
)

// The embedded relay's map, rendered into a file Headscale reads through
// derp.paths (geekdojo/geekdojo-brain#1039, H-DERPFILE). Headscale decodes
// the file with yaml.v3 into tailcfg.DERPMap (hscontrol/derp/derp.go at
// v0.29.7), whose fields carry no yaml tags, so each key is the Go field name
// lowercased. The fields are the ones Headscale's own GenerateRegion sets for
// the embedded region (derp_server.go at v0.29.7), so the region clients see
// is the one they saw before, except that its port is Headscale's listener
// port rather than server_url's.

// The embedded region's identity, as the rendered config names it
// (configTmpl's derp.server block).
const (
	relayRegionID   = 999
	relayRegionCode = "rasputin"
	relayRegionName = "Rasputin Embedded DERP"
	// relaySTUNPort is the STUN port runArgs publishes (stunPublish).
	relaySTUNPort = 3478
	// relayFileName is the file in the config directory, mounted at
	// /etc/headscale, that derp.paths names.
	relayFileName = "derp.yaml"
)

type relayMap struct {
	Regions map[int]relayRegion `yaml:"regions"`
}

type relayRegion struct {
	RegionID   int         `yaml:"regionid"`
	RegionCode string      `yaml:"regioncode"`
	RegionName string      `yaml:"regionname"`
	Nodes      []relayNode `yaml:"nodes"`
}

type relayNode struct {
	Name     string `yaml:"name"`
	RegionID int    `yaml:"regionid"`
	HostName string `yaml:"hostname"`
	DERPPort int    `yaml:"derpport"`
	STUNPort int    `yaml:"stunport"`
}

// renderRelayFile is the relay map announcing one node at host, serving
// DERP on derpPort and STUN on stunPort.
func renderRelayFile(host string, derpPort, stunPort int) ([]byte, error) {
	if host == "" {
		return nil, errors.New("render the relay map: no host")
	}
	for _, p := range []int{derpPort, stunPort} {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("render the relay map: port %d is out of range", p)
		}
	}
	m := relayMap{Regions: map[int]relayRegion{relayRegionID: {
		RegionID: relayRegionID, RegionCode: relayRegionCode, RegionName: relayRegionName,
		Nodes: []relayNode{{Name: strconv.Itoa(relayRegionID), RegionID: relayRegionID, HostName: host, DERPPort: derpPort, STUNPort: stunPort}},
	}}}
	b, err := yaml.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("render the relay map: %w", err)
	}
	return b, nil
}

// relayFilePath is the relay map's host path, beside config.yaml.
func (s *DockerSupervisor) relayFilePath() string {
	return filepath.Join(s.cfg.StateDir, "config", relayFileName)
}

// writeRelayFile renders the relay map at ServerURL's host and ListenAddr's
// port and writes it as writeConfig writes config.yaml, 0600: the container
// reads it as root. Start calls it before any docker command, so a failure
// leaves the container untouched.
func (s *DockerSupervisor) writeRelayFile() error {
	port, err := strconv.Atoi(portOf(s.cfg.ListenAddr))
	if err != nil {
		return fmt.Errorf("mesh supervisor: the listen port of %q: %w", s.cfg.ListenAddr, err)
	}
	rendered, err := renderRelayFile(serverURLHost(s.cfg.ServerURL), port, relaySTUNPort)
	if err != nil {
		return fmt.Errorf("mesh supervisor: %w", err)
	}
	out := s.relayFilePath()
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, rendered, 0o600); err != nil {
		return fmt.Errorf("mesh supervisor: write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, out); err != nil {
		return fmt.Errorf("mesh supervisor: write %s: %w", out, err)
	}
	return nil
}
