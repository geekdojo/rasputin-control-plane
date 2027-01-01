package proto

// The runner pool's coordinator operations (geekdojo/geekdojo-brain#1228). A
// runner-pool coordinator app calls them on its own relay socket, under
// /v1/pool/; the agent stamps the socket's app id on each call and carries
// it to the api as a RunnerPoolCall on RunnerPoolCallSubject(node), which
// the broker lets only that node publish. The api answers with a
// RunnerPoolReply on a reply subject under AppSecretReplyPrefix(node), the
// same lane the secret relay answers on.

// RunnerPoolOpVersion is the one version of the pool operations this api
// speaks. A call carrying any other version is refused as
// RunnerPoolUnsupportedVersion, with this value in SupportedVersions.
const RunnerPoolOpVersion = 1

// The pool operations, the Op of a RunnerPoolCall.
const (
	RunnerPoolCapacityOp     = "pool.capacity"
	RunnerPoolReserveOp      = "pool.reserve"
	RunnerPoolStartOp        = "pool.start"
	RunnerPoolReleaseOp      = "pool.release"
	RunnerPoolRetireOp       = "pool.retire"
	RunnerPoolReservationsOp = "pool.reservations"
)

// RunnerPoolCall is one pool operation as the agent carries it. AppID is the
// app the socket belongs to, stamped by the agent and never read from the
// coordinator's request.
type RunnerPoolCall struct {
	Version    int    `json:"version"`
	AppID      string `json:"appId"`
	Op         string `json:"op"`
	PoolID     string `json:"poolId,omitempty"`     // all but capacity
	Generation uint64 `json:"generation,omitempty"` // reserve, start
	AttemptID  string `json:"attemptId,omitempty"`  // start, release, retire
	TargetKey  string `json:"targetKey,omitempty"`  // reserve
	AfterSeq   uint64 `json:"afterSeq,omitempty"`   // reservations
}

// RunnerPoolCapacity is Capacity's answer: the pool, its settings
// generation, the running-job limit and how many boards are eligible now.
type RunnerPoolCapacity struct {
	PoolID     string `json:"poolId"`
	Generation uint64 `json:"generation"`
	Limit      int    `json:"limit"`
	Eligible   int    `json:"eligible"`
}

// RunnerPoolReservation is one row of the pool's reservation ledger.
// Generation is the settings generation it was reserved under.
//
// NodeClean is whether the row's board is free again: a row with NodeClean
// is kept only until GitHub stops counting its runner, and still counts
// against the pool's limit (geekdojo/geekdojo-brain#1229). CorrelationID
// names the cleanup record when RefusalCode is cleanup_unresolved.
type RunnerPoolReservation struct {
	AttemptID     string `json:"attemptId"`
	NodeID        string `json:"nodeId"`
	TargetKey     string `json:"targetKey"`
	Phase         string `json:"phase"`
	RefusalCode   string `json:"refusalCode,omitempty"`
	CorrelationID string `json:"correlationId,omitempty"`
	NodeClean     bool   `json:"nodeClean"`
	Generation    uint64 `json:"generation"`
	RunnerID      int64  `json:"runnerId,omitempty"`
	ScaleSetID    int64  `json:"scaleSetId,omitempty"`
}

// The phases of a reservation, by name and never by position (ARCH-ID).
// geekdojo/geekdojo-brain#1229 writes every phase but admitted, which
// #1230's admit step writes; exited is written from #1220's exit facts.
const (
	RunnerPoolPhaseReserved     = "reserved"
	RunnerPoolPhaseAdmitted     = "admitted"
	RunnerPoolPhaseStarting     = "starting"
	RunnerPoolPhaseStarted      = "started"
	RunnerPoolPhaseStartRefused = "start_refused"
	RunnerPoolPhaseReleasing    = "releasing"
	RunnerPoolPhaseRetiring     = "retiring"
	RunnerPoolPhaseExited       = "exited"
	RunnerPoolPhaseReleased     = "released"
)

// RunnerPoolReply is the api's answer to a RunnerPoolCall. Message is a
// sentence safe to hand the coordinator; CorrelationID names the api's log
// record of the call. Generation is the settings generation on every ok or
// accepted reply; Seq is the ledger's sequence number on every reply that
// changed a row, and on reservations.
type RunnerPoolReply struct {
	Code              string                  `json:"code"`
	Message           string                  `json:"message,omitempty"`
	CorrelationID     string                  `json:"correlationId"`
	Generation        uint64                  `json:"generation,omitempty"`
	Seq               uint64                  `json:"seq,omitempty"`
	Capacity          *RunnerPoolCapacity     `json:"capacity,omitempty"`
	Reservation       *RunnerPoolReservation  `json:"reservation,omitempty"`
	Reservations      []RunnerPoolReservation `json:"reservations,omitempty"`
	JobID             string                  `json:"jobId,omitempty"`
	CurrentGeneration uint64                  `json:"currentGeneration,omitempty"`
	SupportedVersions []int                   `json:"supportedVersions,omitempty"`
}

// The stable codes of a RunnerPoolReply, and of an error body the agent
// writes on the socket (ERR-BOUNDARY). Each is an assigned, permanent value
// (ARCH-ID).
const (
	RunnerPoolOK                 = "ok"
	RunnerPoolAccepted           = "accepted"
	RunnerPoolInvalid            = "invalid"
	RunnerPoolForbidden          = "forbidden"
	RunnerPoolStaleGrantCode     = "stale_grant"
	RunnerPoolUnbound            = "unbound"
	RunnerPoolPaused             = "paused"
	RunnerPoolStaleGeneration    = "stale_generation"
	RunnerPoolAtLimit            = "at_limit"
	RunnerPoolNoEligibleNode     = "no_eligible_node"
	RunnerPoolOtherScope         = "other_scope"
	RunnerPoolStarting           = "starting"
	RunnerPoolConflict           = "conflict"
	RunnerPoolNotFound           = "not_found"
	RunnerPoolUnsupported        = "unsupported"
	RunnerPoolUnsupportedVersion = "unsupported_version"
	RunnerPoolUnavailable        = "unavailable"
	// RunnerPoolTooLarge and RunnerPoolMethodNotAllowed are the agent's own
	// refusals; the api never sends them.
	RunnerPoolTooLarge         = "too_large"
	RunnerPoolMethodNotAllowed = "method_not_allowed"
)

// runnerPoolCallSuffix ends every pool call subject.
const runnerPoolCallSuffix = ".relay.app.pool"

// RunnerPoolCallSubject is where nodeID's agent publishes an app's pool call.
func RunnerPoolCallSubject(nodeID string) string {
	return "rasputin.node." + nodeID + runnerPoolCallSuffix
}

// RunnerPoolCallFilter is the api's subscription to every node's pool calls.
const RunnerPoolCallFilter = "rasputin.node.*" + runnerPoolCallSuffix

// RunnerPoolCallNode takes the node id back out of a subject built by
// RunnerPoolCallSubject. ok is false for any other shape.
func RunnerPoolCallNode(subject string) (nodeID string, ok bool) {
	return relayCallNode(subject, runnerPoolCallSuffix)
}

// Validate checks the reach's shape: the egress mode is set, and no list or
// entry is longer than its limit. It does not parse the entries; the api
// and the agent parse them with ParseRunnerSwitchEntry and
// ParseRunnerEgressEntry.
func (r RunnerWorkerReach) Validate() error { return r.validate() }

// NodeWorkload is one thing that runs on a node, as the app pickers show it
// (geekdojo/geekdojo-brain#1229): an app, a runner pool's coordinator, a
// runner pool the node belongs to, or the BMC host. It is information only:
// nothing is refused because of it. AppID and Name name the app, or the
// pool's app; JobRunning is set on a runner-pool entry while one of that
// pool's CI jobs runs on the node.
type NodeWorkload struct {
	Kind       string `json:"kind"`
	AppID      string `json:"appId,omitempty"`
	Name       string `json:"name,omitempty"`
	JobRunning bool   `json:"jobRunning,omitempty"`
}

// The kinds of a NodeWorkload, by name (ARCH-ID).
const (
	NodeWorkloadApp                   = "app"
	NodeWorkloadRunnerPoolCoordinator = "runner-pool-coordinator"
	NodeWorkloadRunnerPool            = "runner-pool"
	NodeWorkloadBMCHost               = "bmc-host"
)
