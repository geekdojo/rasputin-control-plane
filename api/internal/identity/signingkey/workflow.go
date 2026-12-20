package signingkey

import (
	"context"
	"encoding/json"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// RotateKind is the compromise rotation's job kind.
const RotateKind = "identity.rotate_signing_key"

// readiness is whether the identity service is ready
// (identitystate.Monitor.Ready).
type readiness interface {
	Ready(ctx context.Context) error
}

// rotator is the Keeper's rotation.
type rotator interface {
	RotateJob(ctx context.Context, jobID, token string) (Result, error)
}

// RotateSpec is the rotation's job spec: the token Confirm answered.
type RotateSpec struct {
	StateToken string `json:"stateToken"`
}

// RotateWorkflow is identity.rotate_signing_key's one step. It is not
// System: an iam operator submits it through POST
// /api/identity/signing-key/rotate or POST /api/jobs, so the step reads
// ready first and RotateJob re-checks the spec's token against the realm as
// it is now. stepTimeout only marks a run gone far outside normal as dead.
func RotateWorkflow(k rotator, ready readiness, stepTimeout time.Duration) jobs.Workflow {
	return jobs.Workflow{Kind: RotateKind, Steps: []jobs.WorkflowStep{{
		Name: "rotate", Timeout: stepTimeout,
		Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
			if err := ready.Ready(sc.Ctx); err != nil {
				return nil, err
			}
			var spec RotateSpec
			if len(sc.Spec) > 0 {
				if err := json.Unmarshal(sc.Spec, &spec); err != nil {
					return nil, errStale
				}
			}
			res, err := k.RotateJob(sc.Ctx, sc.JobID, spec.StateToken)
			if err != nil {
				return nil, err
			}
			return json.Marshal(res)
		},
	}}}
}
