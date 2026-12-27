package proto

import (
	"fmt"
	"time"
)

// MeshIntentKind enumerates the supported mesh intent types. v0 deliberately
// models only the two intent shapes that map cleanly to user-facing concepts;
// the long tail of Headscale's HuJSON policy surface passes through to
// Headplane untouched (see wiki design/control-plane/mesh.md §3).
type MeshIntentKind string

const (
	IntentPreAuthKey  MeshIntentKind = "preauth_key"
	IntentSubnetRoute MeshIntentKind = "subnet_route"
)

// AllMeshIntentKinds is the validation list for incoming POSTs.
var AllMeshIntentKinds = []MeshIntentKind{IntentPreAuthKey, IntentSubnetRoute}

// ValidMeshIntentKind reports whether k is one of the supported kinds.
func ValidMeshIntentKind(k MeshIntentKind) bool {
	for _, ok := range AllMeshIntentKinds {
		if ok == k {
			return true
		}
	}
	return false
}

// PreAuthKeySpec describes a single Headscale pre-auth key intent. The key's
// value is shown once, in the create response, and is not stored anywhere —
// Headscale will not return it again either.
type PreAuthKeySpec struct {
	User       string   `json:"user"`                 // Headscale user; defaults to "rasputin-operator" in v0
	Reusable   bool     `json:"reusable"`             // default false; single-use is safer
	Ephemeral  bool     `json:"ephemeral"`            // ephemeral nodes auto-expire on disconnect; useful for user devices on transient networks
	ExpiresIn  string   `json:"expiresIn"`            // duration string like "24h"; default 24h
	Tags       []string `json:"tags,omitempty"`       // ACL tags assigned at registration; defaults ["tag:user-device"]
	DeviceHint string   `json:"deviceHint,omitempty"` // human label shown to the user ("Rasputin Terminal")
}

// SubnetRouteSpec describes one route advertisement. NodeID is a Rasputin
// inventory id; the api translates it to a Headscale node id at apply
// time. CIDR is what the node will `--advertise-routes`.
type SubnetRouteSpec struct {
	NodeID string `json:"nodeId"`
	CIDR   string `json:"cidr"`
}

// MeshEnrollWork is the agent's budget for one mesh.enroll, from the cmd
// arriving to the ack going back: installing the controlplane CA, restarting
// tailscaled and waiting for its socket, and `tailscale up` — which blocks
// until tailscaled has logged in to Headscale, however long that takes.
//
// It was 30 s, hand-typed in the agent's handler, and it covered all of the
// above. On e3bench-compute1 (agent 2026.08.5-dev.142, 2026-09-05) a wiped
// controlplane came back and auto-enrolled the node the moment it
// re-registered: the cmd arrived at 00:19:24Z, the CA was installed and
// tailscaled restarted within the same second, and at 00:19:54Z — 30 s
// after the handler started its clock — the deadline killed `tailscale up`
// mid-login. exec.CommandContext's cancel is Process.Kill, the CLI had
// printed nothing, and the agent reported `tailscale up: signal: killed
// (stderr=)`: no deadline named, no hint of what the CLI was waiting on. A
// retry 51 s later succeeded. geekdojo/geekdojo-brain#402.
//
// Two minutes: the 30 s the preparation already had, plus 90 s for the
// login itself — enough for tailscaled's control-client backoff to come
// round more than once against a Headscale that is answering slowly, and
// short enough that one that is NOT answering is reported, by name and
// with the seconds, well inside the reconcile tick that retries it. The
// kill is never silent now, whatever the budget (see
// agent/internal/tailscale/real.go). The api's dispatch step waits this
// plus a margin (api/internal/mesh/jobs.go enrollDispatchTimeout) so the
// agent's own verdict, not an api timeout, is what the job records. Part
// of AgentWorkBudgetMax, as every agent-side budget is, so the reply grant
// outlives it.
const MeshEnrollWork = 2 * time.Minute

// MeshEnrollCmd is sent on rasputin.node.<id>.cmd.mesh.enroll. The agent
// runs `tailscale up --login-server=<loginServer> --auth-key=<authKey>`,
// optionally advertising routes.
type MeshEnrollCmd struct {
	LoginServer     string   `json:"loginServer"`
	AuthKey         string   `json:"authKey"`
	Hostname        string   `json:"hostname,omitempty"`
	AdvertiseRoutes []string `json:"advertiseRoutes,omitempty"`
	AcceptDNS       bool     `json:"acceptDns"`
	AcceptRoutes    bool     `json:"acceptRoutes"`
	// LegacyTrustBundlePEM is the node trust bundle (the controlplane CA,
	// plus the operator's CA when Headscale is theirs), carried ONLY to an
	// agent that predates trust.install (TrustInstallVerb), which takes its
	// trust from here and nowhere else. A current agent receives the bundle
	// on trust.install before mesh.enroll and gets none here. The json tag is
	// a compatibility name: older agents read it.
	LegacyTrustBundlePEM []byte `json:"meshCaPem,omitempty"`
}

// MeshEnrollAck reports the post-enrollment tailscale state.
type MeshEnrollAck struct {
	OK        bool     `json:"ok"`
	TailnetID string   `json:"tailnetId,omitempty"` // Headscale node id, if the agent could resolve it
	TailnetIP string   `json:"tailnetIp,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	Routes    []string `json:"routes,omitempty"`
	Backend   string   `json:"backend"` // "tailscale" or "mock"
	Detail    string   `json:"detail,omitempty"`
	// TrustFingerprint is the TrustFingerprint of the trust bundle the node
	// holds AFTER this enroll — what it will report under
	// MetadataTrustFingerprint from now on. Lets the saga log that the
	// delivery landed as the CA the api meant to deliver. Empty from a
	// pre-fingerprint agent.
	TrustFingerprint string `json:"trustFingerprint,omitempty"`
}

// MeshLeaveCmd asks the agent to leave the tailnet (tailscale logout +
// tailscale down). Used during decommission.
type MeshLeaveCmd struct{}

type MeshLeaveAck struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// MeshStatusCmd asks the agent for its current tailscale status. Result
// includes tailnet IP, peer count, whether the daemon is up. Read-only.
type MeshStatusCmd struct{}

type MeshStatusAck struct {
	OK        bool     `json:"ok"`
	Enrolled  bool     `json:"enrolled"`
	TailnetID string   `json:"tailnetId,omitempty"`
	TailnetIP string   `json:"tailnetIp,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	Routes    []string `json:"routes,omitempty"`
	PeerCount int      `json:"peerCount,omitempty"`
	// BackendState is tailscaled's own state as `tailscale status --json`
	// reports it ("Running", "NeedsLogin", "Starting", "Stopped", ...).
	// "NeedsLogin" means the node holds no usable login, which is what the
	// api's converge re-enrols on (geekdojo/geekdojo-brain#1035). An agent
	// that predates the field sends none, and the api reads that as "leave
	// it alone", never as "needs login".
	BackendState string `json:"backendState,omitempty"`
	Backend      string `json:"backend"`
	Detail       string `json:"detail,omitempty"`
}

// MeshChangeType enumerates the change events the api publishes on
// rasputin.mesh.<scope>.<change>. Scope is either a node id (for enrollment
// events) or "global" (for tailnet-wide state transitions).
type MeshChangeType string

const (
	MeshApplied        MeshChangeType = "applied"
	MeshInSync         MeshChangeType = "in_sync"
	MeshDrift          MeshChangeType = "drift"
	MeshReconciled     MeshChangeType = "reconciled"
	MeshNodeEnrolled   MeshChangeType = "node_enrolled"
	MeshNodeLeft       MeshChangeType = "node_left"
	MeshKeyCreated     MeshChangeType = "key_created"
	MeshKeyExpired     MeshChangeType = "key_expired"
	MeshUserDeviceSeen MeshChangeType = "user_device_seen"
)

// MeshChangeEvt is the payload published on each lifecycle transition.
type MeshChangeEvt struct {
	Scope        string         `json:"scope"` // node id or "global"
	Change       MeshChangeType `json:"change"`
	IntentHash   string         `json:"intentHash,omitempty"`
	ObservedHash string         `json:"observedHash,omitempty"`
	Detail       string         `json:"detail,omitempty"`
	NodeID       string         `json:"nodeId,omitempty"`
	TailnetID    string         `json:"tailnetId,omitempty"`
	Ts           time.Time      `json:"ts"`
}

// ----- Subject helpers ----------------------------------------------------

// MeshEnrollSubject returns the cmd subject for enrolling nodeID.
func MeshEnrollSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, "mesh.enroll")
}

// MeshLeaveSubject returns the cmd subject for leaving the tailnet on nodeID.
func MeshLeaveSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, "mesh.leave")
}

// MeshStatusSubject returns the cmd subject for tailnet status on nodeID.
func MeshStatusSubject(nodeID string) string {
	return NodeCmdSubject(nodeID, "mesh.status")
}

// MeshChangeSubject returns the publish subject for a mesh change.
// scope is either a node id (for per-node events) or "global" (for tailnet
// state-level events like applied / in_sync / drift).
func MeshChangeSubject(scope string, change MeshChangeType) string {
	return fmt.Sprintf("rasputin.mesh.%s.%s", scope, string(change))
}

// AllMeshChangesFilter is the wildcard the UI uses to receive every mesh
// change event over a WebSocket bridge.
const AllMeshChangesFilter = "rasputin.mesh.>"
