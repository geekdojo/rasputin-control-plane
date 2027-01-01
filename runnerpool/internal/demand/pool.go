// Package demand is the coordinator's demand engine
// (geekdojo/geekdojo-brain#1225): one SetListener per owned scale set, each
// running that set's message session, and one Scheduler holding the pool's
// single running-job limit across every set. The api's pool operations sit
// behind Pool, which the coordinator declares here; #1230's adapter maps
// #1228's proto types onto it. Until it lands, Unavailable is the shipped
// Pool and the coordinator listens, advertises 0 and launches nothing.
package demand

import (
	"context"
	"fmt"
)

// Capacity is what the api says the pool may run: its ID and generation,
// the owner's running-job limit, and the boards that can hold a pool worker,
// counting the boards that hold this pool's own live reservations (Needs 1).
type Capacity struct {
	PoolID     string
	Generation uint64
	Limit      int
	Eligible   int
}

// ReserveRequest asks the api's ledger for one board for one target.
type ReserveRequest struct {
	PoolID     string
	Generation uint64
	TargetKey  string
}

// StartRequest asks the api to start the worker of one reserved attempt.
type StartRequest struct {
	PoolID     string
	Generation uint64
	AttemptID  string
}

// Reservation is one row of the pool's ledger.
type Reservation struct {
	AttemptID   string
	TargetKey   string
	NodeID      string
	Phase       string
	RefusalCode string
	RunnerID    int64
	ScaleSetID  int64
}

// Snapshot is every row of the pool not in PhaseReleased, at ledger Seq.
type Snapshot struct {
	Seq  uint64
	Rows []Reservation
}

// The ledger's phases, as #1228 names them (ARCH-ID).
const (
	PhaseReserved     = "reserved"
	PhaseAdmitted     = "admitted"
	PhaseStarting     = "starting"
	PhaseStarted      = "started"
	PhaseStartRefused = "start_refused"
	PhaseReleasing    = "releasing"
	PhaseRetiring     = "retiring"
	PhaseExited       = "exited"
	PhaseReleased     = "released"
)

// The refusal codes the scheduler acts on by name. Any other code is still a
// refusal and is handled as the operation's refusals are.
const (
	CodeAtLimit         = "at_limit"
	CodeNoEligibleNode  = "no_eligible_node"
	CodePaused          = "paused"
	CodeStaleGeneration = "stale_generation"
	CodeUnsupported     = "unsupported"
	CodeUnavailable     = "unavailable"
	CodeNotFound        = "not_found"
	CodeStarting        = "starting"
	CodeConflict        = "conflict"
)

// Pool is the api's pool operations, declared by the coordinator (its
// consumer). A *Refusal error is the api's refusal; any other error is a
// transport error, whose outcome is unknown.
type Pool interface {
	// Capacity is the pool's current limit and eligible boards.
	Capacity(ctx context.Context) (Capacity, error)
	// Reserve takes one board for req.TargetKey; the ledger mints the
	// attempt ID and enforces Limit across every set (Needs 2).
	Reserve(ctx context.Context, req ReserveRequest) (Reservation, uint64, error)
	// Start asks for the attempt's worker. A nil error means the api
	// accepted it; the outcome arrives in Reservations (Needs 3).
	Start(ctx context.Context, req StartRequest) (uint64, error)
	// Release gives the attempt's board back. not_found counts as released.
	Release(ctx context.Context, poolID, attemptID string) (uint64, error)
	// Retire removes a started attempt's registration, then its worker. A
	// busy runner is refused with conflict (Needs 5).
	Retire(ctx context.Context, poolID, attemptID string) (uint64, error)
	// Reservations answers at once when the ledger is past afterSeq, and
	// otherwise holds for 10 s or less, then answers unchanged (Needs 6).
	Reservations(ctx context.Context, poolID string, afterSeq uint64) (Snapshot, error)
}

// Refusal is an api refusal of one Pool operation. It carries no message.
type Refusal struct {
	Op            string
	Code          string
	CorrelationID string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("demand: the api refused %s: code %q, correlation id %q", r.Op, r.Code, r.CorrelationID)
}
