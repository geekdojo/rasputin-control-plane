package tileschema

import (
	"fmt"
	"strings"
)

// WebPublishHost is the only host address a tile may publish its web port on.
// The node proxy dials the web port on loopback and is the app's front door;
// a web port bound anywhere else is reachable around it (geekdojo/geekdojo-brain#551).
const WebPublishHost = "127.0.0.1"

// ValidateWebPortBind refuses a tile whose web port is published on any host
// address other than WebPublishHost, or is not published at all.
//
// A tile with no web port passes: there is nothing for the proxy to front.
// A stack on host networking that publishes no binding for the web port
// passes too, because it publishes nothing; it is on its own for networking.
// Ports other than the web port are not checked.
//
// The catalog publisher (corpus.BuildBundle) and tilelint call this on tiles.
// The control plane calls it only on a custom app's compose
// (geekdojo/geekdojo-brain#1091), never on a bundle it reads, so the embedded
// floor and cached bundles signed before the rule existed keep loading.
func ValidateWebPortBind(t Tile, f SafetyFacts) error {
	web := t.WebPort()
	if web == 0 {
		return nil
	}
	published := false
	for _, b := range f.PortBindings {
		if b.Published != web {
			continue
		}
		if b.HostIP != WebPublishHost {
			return fmt.Errorf("web port %d is published on %s, not loopback: write it as %q so only the node proxy reaches it",
				web, describeHost(b.HostIP), fmt.Sprintf("%s:%d:<container>", WebPublishHost, web))
		}
		published = true
	}
	if published || f.HostNetwork {
		return nil
	}
	return fmt.Errorf("web port %d is not published: add %q to the service that serves it",
		web, fmt.Sprintf("%s:%d:<container>", WebPublishHost, web))
}

// describeHost names a binding's host address for a refusal message.
func describeHost(hostIP string) string {
	if hostIP == "" {
		return "every interface"
	}
	return hostIP
}

// ComposeConfigs are the top-level compose configs and their mounts, as the
// publisher reads them from the compose it already parses. They are not on the
// wire: the reader has no YAML parser, so only the publisher can check them.
type ComposeConfigs struct {
	// EnvSources maps each config sourced from `environment:` to the variable
	// it names. A file-sourced config is not listed.
	EnvSources map[string]string
	// Mounts is every service's `configs:` entry.
	Mounts []ConfigMount
}

// ConfigMount is one service's use of a top-level config.
type ConfigMount struct {
	Service string
	Config  string
	// Mode is the mount's file mode, or nil when the entry sets none.
	Mode *int
}

// ValidateSSOCAConfig refuses an sso tile whose compose does not mount the
// controlplane CA read-only (app-sso.md §2.2, §3.2): a top-level config whose
// environment is PlatformCAPEMKey, mounted into at least one service with mode
// unset or 0444. Without it the app cannot verify the sign-in origin and
// sign-in fails for everyone.
//
// A tile without sso, or a preview tile with no compose, passes. Publisher
// only, like ValidateWebPortBind: ValidateTile never performs this check.
func ValidateSSOCAConfig(t Tile, c ComposeConfigs) error {
	if t.SSO == nil || strings.TrimSpace(t.ComposeYAML) == "" {
		return nil
	}
	want := fmt.Sprintf("configs: {rasputin_ca: {environment: %s}}, mounted with mode 0444", PlatformCAPEMKey)
	caConfigs := map[string]bool{}
	for name, env := range c.EnvSources {
		if env == PlatformCAPEMKey {
			caConfigs[name] = true
		}
	}
	if len(caConfigs) == 0 {
		return fmt.Errorf("an sso tile needs a top-level configs entry with environment %s: write %s into the service that runs the OIDC client", PlatformCAPEMKey, want)
	}
	mounted := false
	for _, m := range c.Mounts {
		if !caConfigs[m.Config] {
			continue
		}
		if m.Mode != nil && *m.Mode != 0o444 {
			return fmt.Errorf("configs %q (environment %s) is mounted into %q with mode %#o: mount it read-only, mode 0444", m.Config, PlatformCAPEMKey, m.Service, *m.Mode)
		}
		mounted = true
	}
	if !mounted {
		return fmt.Errorf("configs entry with environment %s is mounted into no service: write %s", PlatformCAPEMKey, want)
	}
	return nil
}
