package identitystate

import (
	"context"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// RestoreLedger is the slice of the job ledger Restores reads. *jobs.Store
// satisfies it.
type RestoreLedger interface {
	ListAllJobsByKind(ctx context.Context, kind string) ([]*jobs.Job, error)
}

// Restores reads the newest identity restore from the ledger: the
// os.identity_rollback job whose outcome is restored, which the Monitor
// records once the OS has put the identity data back from its pre-update
// copy (geekdojo/geekdojo-brain#1033). Only root writes that outcome's
// source record, and no one can submit the kind, so a realm administrator
// cannot forge one.
type Restores struct {
	Ledger RestoreLedger
}

// LatestRestore is the id of the newest os.identity_rollback job with
// outcome restored, "" when there is none. The ledger lists newest first.
func (r Restores) LatestRestore(ctx context.Context) (string, error) {
	all, err := r.Ledger.ListAllJobsByKind(ctx, RollbackKind)
	if err != nil {
		return "", fmt.Errorf("identitystate: list the identity restores: %w", err)
	}
	for _, j := range all {
		if rollbackOutcome(j) == "restored" {
			return j.ID, nil
		}
	}
	return "", nil
}
