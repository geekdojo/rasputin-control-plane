// Package tileschema is the app-catalog tile contract: the types a catalog
// publisher writes and the control plane reads, plus the validation both sides
// run against them.
//
// It is a MODULE, not an internal package, because it has two consumers in two
// repositories. rasputin-app-catalog imports it to validate a tile before
// publishing; rasputin-control-plane imports it to validate a tile before
// loading one into a running cluster. ADR-0006 Decision 8 requires exactly one
// implementation of the safety rules — a second one is that decision failing,
// and it fails silently because each side stays internally green.
//
// It deliberately does NOT live in proto/. That module is the api-to-agent wire
// contract; this is the publisher-to-control-plane content contract. Folding
// them together would make the catalog repo depend on NATS subject definitions
// it has no use for.
//
// Design: projects/rasputin/adr/0006-app-catalog-delivery.md (geekdojo-brain).
package tileschema

// Collections group tiles in the catalog UI. Order here is display order.
const (
	CollectionEssentials = "essentials"
	CollectionShowoff    = "show-off"
	CollectionEveryday   = "everyday"
	CollectionDongle     = "dongle"
)

// CollectionOrder maps a collection to its display rank.
var CollectionOrder = map[string]int{
	CollectionEssentials: 0,
	CollectionShowoff:    1,
	CollectionEveryday:   2,
	CollectionDongle:     3,
}

// Status gates installability. A preview tile is shown in the grid (so the
// catalog reflects the full roadmap) but cannot be installed until it clears
// the ACC-1 bench and flips to available.
const (
	StatusAvailable = "available"
	StatusPreview   = "preview"
)

// ValidExposure mirrors the app-access resolution tiers.
var ValidExposure = map[string]bool{"lan-only": true, "tailnet": true, "public": true}

// ValidArch, ValidPlacement, ValidCategory and ValidStatus are the closed
// vocabularies a tile's metadata fields draw from. An empty Status means
// available — the five originally-shipped tiles omit the field entirely.
var (
	ValidArch      = map[string]bool{"both": true, "arm64": true, "amd64": true}
	ValidPlacement = map[string]bool{"": true, "any": true, "prefer-x86": true, "prefer-arm64": true}
	ValidStatus    = map[string]bool{"": true, StatusAvailable: true, StatusPreview: true}
	ValidCategory  = map[string]bool{
		"": true, "media": true, "photos": true, "network": true, "monitoring": true,
		"automation": true, "productivity": true, "ai": true, "games": true,
		"data": true, "radio": true, "security": true, "tools": true,
	}
)

// KnownCapabilities is the set of Requires entries this implementation
// understands. ADR-0006 Decision 7's must-understand rule reads from it: a tile
// naming a capability absent here is REFUSED rather than loaded without it.
//
// It was empty until 2026-08-22 by design — the mechanism shipped before its
// first user precisely so that an older control plane already knew to refuse a
// future tile it could not reason about. That foresight is what makes the entry
// below safe to add now.
//
// privilege-tiers-v1 is the first (Decision 12d, #198). A tile taking any
// privilege above routine names it, so a control plane predating Decision 12
// refuses that tile rather than installing it with no tier, no badge and no
// consent. Bounded because #162 landed first: before per-tile refusal, one
// unknown capability cost a cluster its entire catalog.
//
// tile.web-port is the second (Decision 13, #387). Renaming Port.Primary to
// Port.Web is NOT an additive change, and Decision 7's tolerance is what makes
// that dangerous: an older reader ignores the field it does not recognise,
// finds no primary, and — with the count now relaxed to zero-or-one — concludes
// a web app is page-less. Jellyfin would load, install, and simply have no way
// to open it. A tile carrying this capability is refused instead, out loud, by
// any reader that cannot read its web port. Silent degradation is the failure
// mode Requires exists to prevent; this is the first rename to need it.
//
// tile.secrets is the third (Decision 11a, #520). ADR-0006's own text calls it
// the first entry — that was written while this map was still empty and is
// stale; the two above landed first. What is NOT stale is why it is here: a
// reader that cannot resolve ${secret:<name>} cannot tell that it failed to,
// because the token is an ordinary string. It would deploy the literal as a
// password. See CapabilityTileSecrets.
//
// tile.operator-secrets is the fourth (#780). A control plane that knows
// tile.secrets but not this would ignore operatorSecrets, derive a random value
// for each declared name, store it, and hand it to the app as the owner's key.
// Nothing would show that it went wrong. See CapabilityOperatorSecrets.
//
// tile.sso is the fifth (CapabilitySSO, geekdojo/geekdojo-brain#1025),
// switched on at 1.9 (geekdojo/geekdojo-brain#1029). A control plane that
// predates it refuses an sso tile rather than deploying it without platform
// values, a client, an access gate or the back-channel sign-out relay.
//
// tile.runner-pool is the sixth (CapabilityRunnerPool,
// geekdojo/geekdojo-brain#1227), at 1.10. A control plane that predates it
// would ignore the runnerPool block and load the tile as an ordinary app, with
// nothing tying the coordinator and worker images to the signed catalog; it
// refuses the tile instead.
//
// Since geekdojo/geekdojo-brain#897 it is BUILT from the capability history
// in contract.go, which records the minor each capability arrived in; add a
// capability there, not here. The exported map keeps its type for importers
// (ADR-0012).
var KnownCapabilities = knownCapabilitiesFrom(capabilityIntroducedIn)

// Port is a structured published port. The reverse proxy must route
// <app>.<zone> to a concrete host port without parsing compose, so a tile with
// a web UI declares its ports here and marks (at most) one of them Web.
type Port struct {
	Name      string `json:"name"`
	Container int    `json:"container"`
	Published int    `json:"published"`
	Protocol  string `json:"protocol,omitempty"` // "tcp" (default) | "udp"
	// Web marks the port serving this app's web UI — the one the node-local
	// reverse proxy fronts, and the one an OPEN affordance points at.
	//
	// It replaces the former Primary (ADR-0006 Decision 13, 2026-08-30), which
	// conflated two questions: "which port does the proxy front?" and "does
	// this app have a page at all?". A tile could only answer the first, so a
	// database or a game server had to nominate a port it did not want fronted
	// — which is exactly what the minecraft tile did with TCP 25565, earning
	// itself a certificate and an HTTPS route pointed at a game socket. Bryce,
	// 2026-08-30: "marking port 3306 (on mysql) as primary does not really
	// serve any purpose."
	//
	// NO web port is now a legitimate, declared shape: the app has no page, the
	// proxy fronts nothing for it, and the UI offers no OPEN.
	Web bool `json:"web,omitempty"`
	// TLS says the app speaks HTTPS on this port, so the proxy's upstream leg
	// must too. Absent means plaintext HTTP, which is what nearly every tile
	// serves behind a proxy.
	//
	// It has to be DECLARED because the port number does not imply it. Bryce,
	// 2026-08-30: "I have seen apps where the main site is on 443 and the admin
	// interface is on 8443." Guessing from the number ships a tile that half
	// works.
	//
	// This is the Caddy→container leg only. What the operator is handed is
	// unchanged and always https — the proxy terminates TLS with the app's
	// Mesh-CA leaf, and this port never appears in that URL.
	TLS bool `json:"tls,omitempty"`
}

// Tile is one catalog entry as AUTHORED — the hand-written tile.json. Facts
// that can only be derived by parsing the compose stack live in SafetyFacts,
// not here.
type Tile struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Tagline         string   `json:"tagline"`
	Description     string   `json:"description"`
	Collection      string   `json:"collection"`
	Arch            string   `json:"arch"`
	PlacementHint   string   `json:"placementHint"`
	RAMFloorMB      int      `json:"ramFloorMB"`
	NeedsHardware   string   `json:"needsHardware,omitempty"`
	NeedsFeedKey    []string `json:"needsFeedKey,omitempty"`
	ExposureDefault string   `json:"exposureDefault"`
	Ports           []Port   `json:"ports"`
	Category        string   `json:"category,omitempty"`
	Status          string   `json:"status,omitempty"`
	Website         string   `json:"website,omitempty"`
	Icon            string   `json:"icon,omitempty"`
	PostInstall     string   `json:"postInstall,omitempty"`

	// Requires names capabilities a reader must understand to load this tile
	// safely (ADR-0006 Decision 7). Unknown OPTIONAL fields are ignored;
	// unknown REQUIRED capabilities are fatal to this tile and only this tile.
	Requires []string `json:"requires,omitempty"`

	// Privilege is the tile's declaration of what its compose stack takes
	// (ADR-0006 Decision 12a). Absent means routine, which is what every tile
	// published before 2026-08-22 is by construction — they passed the five
	// absolute refusals Decision 12 replaces.
	//
	// It is AUTHORED, and checked against the derived SafetyFacts by
	// ValidateTileSafety. That pairing is the whole mechanism: the declaration
	// is what an owner reads and consents to, and the derivation is what keeps
	// it honest. See privilege.go.
	//
	// A POINTER, because `omitempty` does nothing for a struct: as a value
	// this emitted `"privilege":{}` on all 23 routine tiles in every published
	// bundle. Read it through DeclaredPrivilege rather than dereferencing.
	Privilege *Privilege `json:"privilege,omitempty"`

	// Volumes classifies every data volume the tile's stack declares — what
	// losing it would cost, and what it takes to copy it consistently
	// (storage.md §4.2, §4.3).
	//
	// Every entry MUST carry both fields; there is no default for either, and
	// ValidateTile refuses a volume missing one. The point of the refusal is
	// stated in backup.go: a default is silently correct for the seventeen
	// tiles where it does not matter and silently wrong for the one where it
	// does, so an unanswered question stops the publish rather than acquiring
	// an answer nobody chose.
	//
	// An EMPTY array is a tile that declares no volumes, and it is a legal
	// shape — every tile published before this field existed is one, and so is
	// a genuinely stateless app. What it is NOT is a promise that the stack has
	// no volumes: this contract classifies what a tile DECLARES, and reconciling
	// a declaration against the volumes its compose actually creates needs a
	// derived, signature-covered fact the publisher does not extract yet. That
	// is the catalog-side half, the same split as the privilege declaration
	// (#198 contract / #199 publisher lint).
	//
	// `omitempty`, so a tile with nothing to declare does not emit an empty
	// array into every published bundle — the same byte-stability reasoning
	// that made Privilege a pointer.
	Volumes []Volume `json:"volumes,omitempty"`

	// DeployBudgetSeconds is how long the agent may spend bringing THIS tile up
	// before the install is called failed. Absent (0) means the control plane's
	// default, which is what almost every tile should say.
	//
	// One budget for the whole catalog is a budget that fits none of it. A
	// single number has to clear the slowest stack on the slowest link — so it
	// gets set by immich, and then every fast tile inherits immich's patience.
	// FreshRSS pulls one small image; when it hangs, five minutes of DEPLOYING
	// tells the operator nothing that ninety seconds would not have told them
	// sooner, and sooner is the whole value. Declare this when a tile is
	// genuinely heavier or genuinely lighter than the default assumes, and say
	// why in the PR.
	//
	// Bounded on both sides — DeployBudgetMinSeconds..DeployBudgetMaxSeconds.
	// A tile cannot buy itself an unbounded deploy, and it cannot set a budget
	// so short that nothing could ever cold-pull inside it: a budget that
	// cannot succeed is not a fast failure, it is a broken tile wearing a
	// flaky network's clothes.
	DeployBudgetSeconds int `json:"deployBudgetSeconds,omitempty"`

	// OperatorSecrets declares the secrets the app's OWNER supplies, as
	// opposed to the ones the control plane derives (#780). Each is used in the
	// compose as an ordinary ${secret:<name>} token; declaring it here is what
	// stops the control plane deriving it. A tile declaring any must list
	// tile.operator-secrets in Requires. See OperatorSecret.
	OperatorSecrets []OperatorSecret `json:"operatorSecrets,omitempty"`

	// SSO declares app sign-in through the cluster's own sign-in (geekdojo/geekdojo-brain#1025,
	// app-sso.md §2.1). A tile carrying it must list tile.sso in Requires. A
	// POINTER, like Privilege, so a tile without sign-in emits nothing and
	// `"sso": null` reads as absent.
	SSO *SSO `json:"sso,omitempty"`

	// RunnerPool binds a runner-pool tile to its coordinator and worker images
	// (geekdojo/geekdojo-brain#1227). A tile carrying it must list
	// tile.runner-pool in Requires. A POINTER, like SSO, so a tile without it
	// emits nothing and `"runnerPool": null` reads as absent. See RunnerPool.
	RunnerPool *RunnerPool `json:"runnerPool,omitempty"`

	// ComposeYAML is loaded from the sibling docker-compose.yml, not tile.json.
	// A preview tile may omit it — it cannot be installed.
	ComposeYAML string `json:"-"`
}

// SafetyFacts are the security-relevant properties of a tile's compose stack,
// DERIVED BY THE PUBLISHER and carried in the signed bundle manifest.
//
// Why derived rather than re-parsed: the control plane deliberately treats
// compose as opaque bytes (api/internal/catalog never imports a YAML parser),
// and ADR-0006 Decision 4 exists to narrow what stands between an attacker-
// supplied bundle and the cluster. Putting a YAML parser there would widen it.
// The publisher already parses compose because it must; the bundle signature
// makes these derived facts exactly as trustworthy as the compose they came
// from, which is the property that lets the reader validate them cheaply —
// no YAML, no registry, no filesystem.
type SafetyFacts struct {
	// Images is every image reference in the stack, expected digest-pinned.
	Images []string `json:"images"`
	// Privileged is true if any service requests privileged mode.
	Privileged bool `json:"privileged"`
	// HostNetwork is true if any service uses host networking.
	HostNetwork bool `json:"hostNetwork"`
	// HostPIDOrIPC is true if any service shares the host PID or IPC namespace.
	HostPIDOrIPC bool `json:"hostPidOrIpc"`
	// CapAdd is every added Linux capability across the stack.
	CapAdd []string `json:"capAdd,omitempty"`
	// BindMounts is every host path bind-mounted into a container.
	BindMounts []string `json:"bindMounts,omitempty"`
	// Devices is every host device mapped into a container.
	Devices []string `json:"devices,omitempty"`

	// --- Added 2026-08-20 (#195). ---
	//
	// The fields above were the whole of the extractor's view, and a compose
	// key it does not read is a privilege the validator cannot see. Proven,
	// not theorised: buildah fails in a plain container with
	// unshare(CLONE_NEWUSER) denied, and one `security_opt: seccomp=unconfined`
	// line — no privileged, no cap_add, no mounts — makes it build images while
	// passing every gate. Capture is deliberately separate from policy: what we
	// permit is #196's call, but nothing can be enforced over facts nobody
	// collects, and these are signature-covered, so a tile's privilege is
	// visible to a reviewer and to the operator either way.

	// SecurityOpt is every security_opt entry, normalised to "key=value".
	// `seccomp=unconfined` removes the kernel syscall filter and
	// `apparmor=unconfined` the MAC policy — the closest a stack gets to
	// privileged without spelling it that way.
	SecurityOpt []string `json:"securityOpt,omitempty"`

	// UsernsMode is every user-namespace override. "host" disables the
	// remapping that stops container root being host root.
	UsernsMode []string `json:"usernsMode,omitempty"`

	// GroupAdd is every supplementary group joined. Membership of a host group
	// (docker, disk, video) is authority the image was not built with.
	GroupAdd []string `json:"groupAdd,omitempty"`

	// Sysctls is every kernel tunable a service sets, as "name=value".
	Sysctls []string `json:"sysctls,omitempty"`

	// VolumesFrom is every source a service inherits mounts from. It reaches
	// around BindMounts entirely: the inheriting service receives paths this
	// struct never recorded.
	VolumesFrom []string `json:"volumesFrom,omitempty"`

	// ReservedDevices is every deploy.resources.reservations.devices entry —
	// how GPUs are actually requested. Without it a stack reaches hardware
	// while declaring no `devices:`, and so no NeedsHardware.
	ReservedDevices []string `json:"reservedDevices,omitempty"`

	// NamespaceJoins is every namespace a service joins instead of creating,
	// as "<kind>:<target>" (e.g. "network:service:vpn", "pid:container:abc").
	// A `service:` target names a sibling inside the stack — the ordinary
	// VPN-sidecar shape. A `container:` target names something outside it,
	// which the signed bundle does not describe.
	NamespaceJoins []string `json:"namespaceJoins,omitempty"`

	// CgroupParent is every cgroup a service attaches to rather than its own.
	CgroupParent []string `json:"cgroupParent,omitempty"`

	// Tmpfs is every tmpfs mount path. Unbounded, it is host memory.
	Tmpfs []string `json:"tmpfs,omitempty"`

	// Ulimits is every resource limit a service overrides, as "name=value".
	Ulimits []string `json:"ulimits,omitempty"`

	// --- Added 2026-11-03 (geekdojo/geekdojo-brain#551). ---

	// PortBindings is every host port the stack publishes and the host address
	// it binds, sorted by (Published, HostIP) so the signed bytes reproduce.
	// ValidateWebPortBind reads it to keep the web port on loopback, where only
	// the node proxy reaches it.
	PortBindings []PortBinding `json:"portBindings,omitempty"`
}

// PortBinding is one host-side publish from a compose `ports:` entry.
type PortBinding struct {
	// HostIP is the host address the port binds. Empty means every interface,
	// which is what compose does when the entry names no address.
	HostIP string `json:"hostIp,omitempty"`
	// Published is the host port. Always a real port: the extractor refuses
	// any form without one.
	Published int `json:"published"`
}

// DeclaredPrivilege is the tile's declaration, or the zero value — routine,
// nothing declared — when it has none. Every caller should use this rather
// than the field, so "absent" and "declared routine" cannot diverge.
func (t Tile) DeclaredPrivilege() Privilege {
	if t.Privilege == nil {
		return Privilege{}
	}
	return *t.Privilege
}

// Available reports whether the tile can be installed now.
func (t Tile) Available() bool { return t.Status != StatusPreview }

// WebPort returns the published host port the reverse proxy fronts, or 0 if the
// tile declares no web port — a page-less app (a database, a game server, a
// headless sync backend). 0 is what makes an app headless the whole way down:
// no leaf is minted, no proxy route is rendered, and the UI offers no OPEN.
func (t Tile) WebPort() int {
	for _, p := range t.Ports {
		if p.Web {
			return p.Published
		}
	}
	return 0
}

// WebPortTLS reports whether the web port speaks HTTPS, so the proxy's upstream
// leg must too. False for a tile with no web port, which has no upstream leg.
func (t Tile) WebPortTLS() bool {
	for _, p := range t.Ports {
		if p.Web {
			return p.TLS
		}
	}
	return false
}
