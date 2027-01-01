// Package runnerpools is the runner pool's settings, its grant and its
// coordinator operations (geekdojo/geekdojo-brain#1228).
//
// An owner chooses a pool's boards (one architecture per pool), its network
// switches and its running-job limit through privileged, audited jobs. A
// coordinator app calls the pool operations (capacity, reserve, start,
// release, retire and reservations) over its relay socket; each is answered
// only for the app's own pool, from the node it runs on, and capacity,
// reserve and start only while the app's compose is a runner-pool version
// this control plane recorded from a signed catalog (Grant).
//
// Layers (ARCH-BL): the relay's pool handler (api/internal/apprelay) and the
// owner jobs are the endpoints; Service is the business service; Store is
// the model service for the settings and the recorded versions. The
// reservation ledger is geekdojo/geekdojo-brain#1229's: this package declares
// what it needs of it (Ledger), and until #1229 lands the composition root
// wires LedgerUnsupported, so every call that needs it answers unsupported.
package runnerpools

import (
	"context"
	"errors"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Binding is the recorded runner-pool version an app's compose matched: its
// compose hash, the catalog version it was recorded from, and the worker
// image that version's signed block names. Both digests a pool runs come from
// here, never from the current tile.
type Binding struct {
	ComposeSHA256  string                  `json:"composeSha256"`
	CatalogVersion int                     `json:"catalogVersion"`
	Worker         tileschema.ImageBinding `json:"worker"`
}

// Settings is one consistent read of a pool's settings, with the app's
// checked Binding: what the ledger reserves under.
type Settings struct {
	PoolID     string
	Arch       string
	Generation uint64
	Members    []string
	Reach      proto.RunnerWorkerReach
	Limit      int
	Binding    Binding
}

// ReserveRequest is one reservation the coordinator asked for.
type ReserveRequest struct {
	AppID     string
	TargetKey string
	Settings  Settings
}

// StartRecord is what the ledger holds of an admitted reservation: everything
// a start is built from. Generation is the settings generation and
// ComposeSHA256 the app's compose hash it was reserved under.
type StartRecord struct {
	PoolID        string
	NodeID        string
	TargetKey     string
	JobID         string
	Phase         string
	ComposeSHA256 string
	Generation    uint64
	Admission     proto.RunnerWorkerAdmitCmd
}

// Ledger is the reservation ledger (geekdojo/geekdojo-brain#1229). Every
// method that changes a row returns the ledger's sequence number after it.
type Ledger interface {
	Eligible(ctx context.Context, s Settings) (int, error)
	Reserve(ctx context.Context, r ReserveRequest) (proto.RunnerPoolReservation, uint64, error)
	StartRecord(ctx context.Context, attemptID string) (StartRecord, error)
	BeginStart(ctx context.Context, poolID, attemptID, jobID string) (uint64, error)
	FinishStart(ctx context.Context, attemptID string, res *runnerstart.Result, refusal *runnerstart.Refusal) error
	FinishStartByJob(ctx context.Context, jobID, code string) error
	Starting(ctx context.Context) ([]StartRecord, error)
	Release(ctx context.Context, poolID, attemptID string) (uint64, error)
	Retire(ctx context.Context, poolID, attemptID string) (uint64, error)
	List(ctx context.Context, poolID string, afterSeq uint64) (uint64, []proto.RunnerPoolReservation, error)
}

// The errors a Ledger returns that the service maps to a code. A Ledger may
// also return a *Refusal for its own policy codes (at_limit,
// no_eligible_node, other_scope), which passes through as is.
var (
	// ErrUnsupported: the control plane does not handle reservations yet.
	ErrUnsupported = errors.New("runnerpools: the reservation ledger is not available")
	// ErrNoReservation: the attempt names no reservation of the pool.
	ErrNoReservation = errors.New("runnerpools: no such reservation")
	// ErrAlreadyStarting: BeginStart found the row already starting.
	ErrAlreadyStarting = errors.New("runnerpools: the reservation is already starting")
	// ErrPastStarting: BeginStart found the row past starting.
	ErrPastStarting = errors.New("runnerpools: the reservation is past starting")
)

// The refusal codes the service hands FinishStart and FinishStartByJob, beside
// runnerstart's own. Each is an assigned, permanent value (ARCH-ID).
const (
	// RefusalSubmitFailed: the start job could not be recorded after
	// BeginStart.
	RefusalSubmitFailed runnerstart.Code = "submit_failed"
	// RefusalStaleGeneration: the settings changed between reserve and the
	// start job's step.
	RefusalStaleGeneration runnerstart.Code = "stale_generation"
	// RefusalStaleGrantCode: the app's compose changed, or its grant was lost,
	// between reserve and the start job's step.
	RefusalStaleGrantCode runnerstart.Code = "stale_grant"
	// CodeJobFailed is FinishStartByJob's code for a start job that ended
	// without finishing its row.
	CodeJobFailed = "job_failed"
)

// LedgerUnsupported is the Ledger until geekdojo/geekdojo-brain#1229 lands:
// every call answers ErrUnsupported, except Eligible, which counts no
// eligible board, and Starting, which has no rows.
type LedgerUnsupported struct{}

var _ Ledger = LedgerUnsupported{}

func (LedgerUnsupported) Eligible(context.Context, Settings) (int, error) { return 0, nil }

func (LedgerUnsupported) Reserve(context.Context, ReserveRequest) (proto.RunnerPoolReservation, uint64, error) {
	return proto.RunnerPoolReservation{}, 0, ErrUnsupported
}

func (LedgerUnsupported) StartRecord(context.Context, string) (StartRecord, error) {
	return StartRecord{}, ErrUnsupported
}

func (LedgerUnsupported) BeginStart(context.Context, string, string, string) (uint64, error) {
	return 0, ErrUnsupported
}

func (LedgerUnsupported) FinishStart(context.Context, string, *runnerstart.Result, *runnerstart.Refusal) error {
	return ErrUnsupported
}

func (LedgerUnsupported) FinishStartByJob(context.Context, string, string) error {
	return ErrUnsupported
}

func (LedgerUnsupported) Starting(context.Context) ([]StartRecord, error) { return nil, nil }

func (LedgerUnsupported) Release(context.Context, string, string) (uint64, error) {
	return 0, ErrUnsupported
}

func (LedgerUnsupported) Retire(context.Context, string, string) (uint64, error) {
	return 0, ErrUnsupported
}

func (LedgerUnsupported) List(context.Context, string, uint64) (uint64, []proto.RunnerPoolReservation, error) {
	return 0, nil, ErrUnsupported
}
