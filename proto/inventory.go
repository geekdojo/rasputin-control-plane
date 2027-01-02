package proto

import "time"

// NodeRole classifies a node by what it does in the system. The MVS uses
// controlplane + firewall; compute and storage are reserved for nodes that
// land in later phases.
type NodeRole string

const (
	RoleControlPlane NodeRole = "controlplane"
	RoleFirewall     NodeRole = "firewall"
	RoleCompute      NodeRole = "compute"
	RoleStorage      NodeRole = "storage"
)

// AllRoles lists the role values recognized by the api. Unknown values are
// rejected on registration.
var AllRoles = []NodeRole{RoleControlPlane, RoleFirewall, RoleCompute, RoleStorage}

// MetadataConfigFaults is the registration-metadata key under which an agent
// reports operator-configuration values it REJECTED at startup — an
// unrecognised RASPUTIN_*_BACKEND, an invalid role, and so on.
//
// The agent survives these rather than exiting (agent/internal/configfault
// explains why at length: a node that will not start is unreachable, and the
// agent is the only repair path we have). Surviving quietly would trade a dead
// node for a lying one, so the rejection travels with the registration: the
// value is a []map[string]any of {variable, value, expected, effect}.
//
// Absent on a healthy node. Consumers must treat absence as "no faults" and an
// unknown shape as opaque — this is additive metadata, not a contract.
const MetadataConfigFaults = "configFaults"

// ValidRole reports whether r is one of AllRoles.
func ValidRole(r NodeRole) bool {
	for _, ok := range AllRoles {
		if ok == r {
			return true
		}
	}
	return false
}

// AcceptsApps reports whether user apps are placed on, and proxied from, a node
// of role r. It is the one statement of that rule: the api's placement checks
// and the agent's node-local app proxy gate both call it, so the two cannot
// drift apart. Only compute accepts apps.
//
// A controlplane is excluded because rasputin-api owns wildcard :443 there; a
// node-local Caddy on the same node would race it for the port at every boot
// (geekdojo/geekdojo-brain#831). Admitting a controlplane later — the one-node
// cluster the api's placement code anticipates — flips the api's placement
// checks and the agent's proxy gate together, so the port has to be shared
// first.
func AcceptsApps(r NodeRole) bool {
	return r == RoleCompute
}

// MaxClusterNodes is the deliberate cluster-size cap, controlplane included
// (product decision 2026-07-12). The UI's hex grid is designed around it —
// ui/components/NodeGrid.tsx MAX_NODES must stay in sync. The api enforces it
// in two places: bus-token minting (a mint that would commit a new node id
// past the cap is refused) and node registration (a registration that would
// insert a row past the cap is dropped — the backstop for preseeded matched
// sets and direct bus connects, which never pass through mint).
const MaxClusterNodes = 24

// NodeStatus is computed by the api from a node's last heartbeat. It is
// never sent by an agent.
type NodeStatus string

const (
	StatusOnline  NodeStatus = "online"
	StatusStale   NodeStatus = "stale"
	StatusOffline NodeStatus = "offline"
	// StatusOffBus: the heartbeat has lapsed as far as StatusOffline, but the
	// node's mesh device is still online — the machine is up and reachable
	// over the tailnet, and only its agent has dropped off the bus. Observed
	// on e3bench 2026-09-04 after a controlplane wipe: five nodes' agents had
	// their NATS connection permanently closed while tailscaled stayed
	// enrolled, and a flat OFFLINE sent the operator to the wrong place
	// (geekdojo/geekdojo-brain#401). Every consumer that gates on
	// StatusOnline still refuses this node — it is not on the bus — but the
	// refusal names the right cause.
	StatusOffBus NodeStatus = "off-bus"
)

// NodeRegisteredEvt is published by an agent on every NATS connect and
// reconnect. The api treats it as an idempotent upsert of the node row.
type NodeRegisteredEvt struct {
	NodeID       string   `json:"nodeId"`
	Role         NodeRole `json:"role"`
	Hostname     string   `json:"hostname"`
	AgentVersion string   `json:"agentVersion"`
	ImageVersion string   `json:"imageVersion"`
	// Architecture is the node's CPU arch ("amd64" | "arm64"), reported as the
	// agent binary's runtime.GOARCH (the agent ships per-arch, so this is the
	// node's arch). Drives arch-aware update deploys + the UI "Type" field.
	// Empty from pre-arch agents; consumers treat "" as unknown.
	Architecture string `json:"architecture,omitempty"`
	// LANIP is the node's LAN IPv4 — its default-route source address, computed
	// by the agent the same way the control plane computes its own. The CP
	// nameserver answers <hostname>.<cluster-id>.internal (and apps homed on this
	// node) with it (ADR-0004 §8). Because Rasputin makes no DHCP MAC
	// reservations, it changes on most reboots, so it is re-reported on every
	// reconnect (this event fires on every NATS connect). "" from a pre-LANIP
	// agent; consumers treat "" as unknown and never let it wipe a learned value.
	LANIP        string         `json:"lanIP,omitempty"`
	Capabilities []string       `json:"capabilities,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	// Storage is the agent's boot-time snapshot of the persistent data
	// partition. Nil from pre-storage agents; consumers treat nil as unknown
	// (and, like Architecture, never let a nil report wipe a learned value).
	Storage *StorageInfo `json:"storage,omitempty"`
	// BootID is the kernel's per-boot UUID (/proc/sys/kernel/random/boot_id)
	// for the boot publishing this registration — the same identity carried on
	// UpdatePrecheckAck, and documented there. Carried here so the update
	// saga's wait step can compare boot identity straight off the registration
	// event it is already subscribed to, without a second round trip.
	//
	// Note this event fires on every NATS *connect*, not every boot, so two
	// registrations with the same BootID are the normal case (an agent
	// reconnecting after an api restart). Equality means "same boot", nothing
	// more. Empty from a pre-bootId agent; consumers treat "" as unknown, never
	// as a mismatch (ADR-0005 Decision 3).
	BootID string    `json:"bootId,omitempty"`
	Ts     time.Time `json:"ts"`
}

// StorageInfo describes the node's persistent data partition
// (/var/lib/rasputin — the only writable storage on an appliance, where "/"
// is read-only squashfs). Snapshotted by the agent at startup: the values
// change materially only across a boot (the one-time growpart), so register
// cadence is the right freshness; live fill level is in the disk_* metrics.
type StorageInfo struct {
	// PersistentTotalBytes / PersistentFreeBytes are a statfs of the
	// persistent filesystem. A ~512 MiB total on a large disk is the
	// signature of a failed/skipped growpart (the historically silent
	// failure this field exists to surface).
	PersistentTotalBytes uint64 `json:"persistentTotalBytes"`
	PersistentFreeBytes  uint64 `json:"persistentFreeBytes"`
	// Growpart is the outcome keyword from the newest line of the
	// rasputin-os breadcrumb log (/var/lib/rasputin/growpart.log):
	// grown | already-full | deferred-trial | skipped | failed.
	// "" when the log is absent (pre-breadcrumb image, or dev).
	Growpart string `json:"growpart,omitempty"`
}

// HeartbeatEvt is published on rasputin.node.<id>.heartbeat every ~10s. Kept
// deliberately small — heartbeats add up.
type HeartbeatEvt struct {
	NodeID       string    `json:"nodeId"`
	Uptime       string    `json:"uptime"`
	AgentVersion string    `json:"agentVersion"`
	Ts           time.Time `json:"ts"`
}

// InventoryChangeType enumerates the change events the api emits on
// rasputin.inventory.<nodeId>.<change>.
type InventoryChangeType string

const (
	InventoryAdded   InventoryChangeType = "added"
	InventoryOnline  InventoryChangeType = "online"
	InventoryStale   InventoryChangeType = "stale"
	InventoryOffline InventoryChangeType = "offline"
	// InventoryOffBus is the transition into StatusOffBus — emitted when a
	// lapsed node's mesh device is (still, or again) online.
	InventoryOffBus  InventoryChangeType = "off-bus"
	InventoryUpdated InventoryChangeType = "updated"
	InventoryRemoved InventoryChangeType = "removed"
)

// InventoryChangeEvt is the payload published by the api on the inventory
// change subject. The full Node is included so subscribers don't have to
// re-fetch.
type InventoryChangeEvt struct {
	Change InventoryChangeType `json:"change"`
	Node   Node                `json:"node"`
	Ts     time.Time           `json:"ts"`
}

// Node is the api's view of an agent — the projection that gets returned
// from /api/nodes and embedded in InventoryChangeEvt.
type Node struct {
	ID           string   `json:"id"`
	Role         NodeRole `json:"role"`
	Hostname     string   `json:"hostname"`
	AgentVersion string   `json:"agentVersion"`
	ImageVersion string   `json:"imageVersion"`
	// ImageVersionConfirmedAt is when ImageVersion was last CONFIRMED — either
	// by the agent registering (it read the value off the rootfs it is running)
	// or by an update outcome verifying it. nil means the value is stale
	// evidence we have been explicitly told not to trust: an update reached a
	// terminal state without being able to establish what the node is running,
	// which is the c08 case — registered on the new slot, bootloader reverted,
	// never re-registered.
	//
	// Without this, "we don't know" was unrepresentable and the last optimistic
	// self-report stood forever, so a stranded node rendered as up to date.
	// Consumers must treat nil as needs-attention, never as agreement.
	// ADR-0005 Decision 4.
	ImageVersionConfirmedAt *time.Time `json:"imageVersionConfirmedAt,omitempty"`
	// Architecture is the node's CPU arch ("amd64" | "arm64"); "" if a pre-arch
	// agent never reported it. Surfaced in the UI and used to match the right
	// OS bundle on deploy.
	Architecture string `json:"architecture,omitempty"`
	// LANIP is the node's LAN IPv4, agent-reported on NodeRegisteredEvt (ADR-0004
	// §8). "" until a LANIP-reporting agent registers. What the CP nameserver
	// resolves this node's name (and its apps' names) to.
	LANIP        string         `json:"lanIP,omitempty"`
	Capabilities []string       `json:"capabilities,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	// Storage is the latest agent-reported persistent-partition snapshot;
	// nil until a storage-reporting agent registers.
	Storage   *StorageInfo `json:"storage,omitempty"`
	FirstSeen time.Time    `json:"firstSeen"`
	LastSeen  time.Time    `json:"lastSeen"`
	// Status is LAN liveness ONLY — it is computed from the agent heartbeat,
	// which travels over the LAN and never touches the tailnet. A node can be
	// StatusOnline and simultaneously not on the mesh at all. Do not present
	// this as "online" without saying online *how*; see Mesh.
	Status NodeStatus `json:"status"`
	// Mesh is the node's tailnet membership — a property independent of Status,
	// with a different failure mode and different consequences. Folding the two
	// into one indicator is what let 16 of 24 bench nodes sit off the mesh for
	// up to five weeks behind a green "NODES ONLINE 24 / 24", while every one
	// of them would have failed a tailnet-only app install
	// (geekdojo/geekdojo-brain#202).
	//
	// nil means UNDETERMINED, not "not on the mesh" — the mesh service may be
	// unconfigured or may never have reconciled. Consumers must render nil as
	// unknown and never as agreement, exactly as with ImageVersionConfirmedAt.
	Mesh *MeshMembership `json:"mesh,omitempty"`
	// Running is what else runs on the node: its apps, a runner pool
	// coordinator, the runner pools it belongs to and the BMC host
	// (geekdojo/geekdojo-brain#1229). Only GET /api/nodes fills it, for a
	// caller who may read apps. It has three states:
	//   - absent (nil) means "not listed", never "nothing runs here":
	//     GET /api/nodes/{id}, inventory change events on the bus, a caller
	//     without apps.read and a read that failed all leave it unset;
	//   - [] (empty, not nil) means the read covered the node and nothing
	//     else runs there;
	//   - a list names what runs there.
	// omitzero keeps nil off the wire and an empty slice on it as [], so the
	// two never look alike; a producer never sends null.
	Running []NodeWorkload `json:"running,omitzero"`
}

// MeshState is a node's tailnet membership, kept deliberately separate from
// NodeStatus so neither can be mistaken for the other.
type MeshState string

const (
	// MeshJoined: Headscale reports the node currently connected.
	MeshJoined MeshState = "joined"
	// MeshAbsent: the node is known to the mesh layer but not connected, or has
	// no tailnet enrollment at all. It cannot serve a tailnet-only app.
	MeshAbsent MeshState = "absent"
	// MeshUnknown: we could not establish membership — no mesh service, or no
	// reconcile has completed yet. Never render this as joined.
	MeshUnknown MeshState = "unknown"
)

// MeshMembership is the tailnet view of a node.
type MeshMembership struct {
	State MeshState `json:"state"`
	// Enrolled: Headscale has a device registered for this node at all. False
	// with State == MeshAbsent means the node never enrolled; true with
	// MeshAbsent means it enrolled and is not currently connected.
	Enrolled bool `json:"enrolled"`
	// Online is Headscale's connection state for the device as of the last
	// reconcile, and FALSE when that observation is older than the mesh
	// service's staleness bound (three reconcile intervals — see
	// mesh.Service.Membership). It is the input to StatusOffBus: a node whose
	// heartbeat has lapsed is off-bus only while this is true, so a cache the
	// reconcile stopped refreshing cannot keep calling a dead machine
	// reachable. State is the raw observation; Online is the bounded one.
	Online bool `json:"online"`
	// LastSeen is Headscale's last-seen for the node. Meaningful mainly when
	// State is MeshAbsent, where it separates "minutes" from "weeks" — the
	// distinction nobody could draw for five weeks.
	//
	// It is NOT the moment the node dropped. Headscale does not refresh it
	// while a node stays connected, so for a joined node it is the moment it
	// connected, and for a node that dropped after a long session it reads
	// older than the outage really is. Present it as last-seen, never as an
	// outage duration. nil when unknown.
	//
	// For an Online device it is never older than the reconcile that observed
	// it connected — Headscale saying "online" at that moment is evidence of a
	// session at that moment — so "mesh seen 40s ago" on an off-bus node reads
	// as recently as the observation really is.
	LastSeen *time.Time `json:"lastSeen,omitempty"`
	// TailnetIP is the node's 100.64.0.x address, "" when not enrolled. This is
	// the address cluster DNS and mesh routes point at, which is why an absent
	// node's routes resolve to somewhere unreachable.
	TailnetIP string `json:"tailnetIP,omitempty"`
}

// KnownAbsent reports a POSITIVE determination that the node is not on the
// mesh — we looked, and it was not there. Deliberately false for nil (we could
// not determine), so it is safe to gate a hard refusal on: an operator on a
// cluster with no mesh service configured must not be blocked from installing,
// and only a determination we actually made can justify saying no.
//
// This is the inverse of how the UI should read the same field. For DISPLAY,
// unknown must never be shown as healthy. For a BLOCK, unknown must never be
// treated as broken. Same data, opposite defaults, because the cost of being
// wrong runs the other way.
func (m *MeshMembership) KnownAbsent() bool {
	return m != nil && m.State == MeshAbsent
}
