package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// Removing one of a person's own devices (geekdojo/geekdojo-brain#1036): the
// request checks the owner, so a device id that isn't the account's never
// becomes a Job, and the Job checks it again when it runs.

// The request's refusals.
var (
	// ErrNotTheirDevice is a device that is missing or belongs to someone
	// else, which are never told apart.
	ErrNotTheirDevice = errors.New("mesh: not one of the account's devices")
	// ErrCoordinator wraps a device read the private network's coordinator
	// did not answer.
	ErrCoordinator = errors.New("mesh: the coordinator's devices can't be read")
)

// The removal Job's failure sentences (ERR-MESSAGE).
const (
	sentenceNotRemoved  = "The private network isn't answering, so the device wasn't removed. Try again."
	sentenceRemovalSpec = "Rasputin couldn't read this request, so nothing was changed."
)

// The removal step's name and outcomes.
const (
	stepRemove    = "remove"
	removeRemoved = "removed"
	removeAbsent  = "absent"
)

// DeviceLister reads a person's own devices (*Service).
type DeviceLister interface {
	DevicesOf(ctx context.Context, sub string) ([]PersonDevice, error)
}

// ChangeRequester decides an account change request (*accounts.Requests).
type ChangeRequester interface {
	Request(ctx context.Context, by authz.Submitter, sid string, in accounts.RequestInput) (accounts.Answer, error)
}

// DeviceRequestsDeps are a DeviceRequests' collaborators.
type DeviceRequestsDeps struct {
	Devices  DeviceLister
	Requests ChangeRequester
}

// DeviceRequests asks for a device's removal.
type DeviceRequests struct{ d DeviceRequestsDeps }

// NewDeviceRequests checks d and returns a DeviceRequests.
func NewDeviceRequests(d DeviceRequestsDeps) (*DeviceRequests, error) {
	if d.Devices == nil || d.Requests == nil {
		return nil, errors.New("mesh: NewDeviceRequests: a collaborator is nil")
	}
	return &DeviceRequests{d: d}, nil
}

// Request asks, for p, to remove accountID's device deviceID, with the
// acknowledgement's token ("" for none). A device that isn't the account's
// is ErrNotTheirDevice, and a device list that can't be read ErrCoordinator;
// the kind table then decides whether p may (accounts.Requests).
func (r *DeviceRequests) Request(ctx context.Context, p auth.Principal, accountID, deviceID, token string) (accounts.Answer, error) {
	ds, err := r.d.Devices.DevicesOf(ctx, accountID)
	if err != nil {
		return accounts.Answer{}, fmt.Errorf("%w: %w", ErrCoordinator, err)
	}
	own := false
	for _, d := range ds {
		own = own || d.ID == deviceID
	}
	if !own {
		return accounts.Answer{}, ErrNotTheirDevice
	}
	spec, err := json.Marshal(accounts.DeviceSpec{AccountID: accountID, DeviceID: deviceID})
	if err != nil {
		return accounts.Answer{}, fmt.Errorf("mesh: encode the removal: %w", err)
	}
	return r.d.Requests.Request(ctx, p.Submitter(), p.Session.SID,
		accounts.RequestInput{Kind: accounts.KindRemoveMeshDevice, Spec: spec, StateToken: token})
}

// DeviceRemover removes a person's own device (*Service).
type DeviceRemover interface {
	RemoveDeviceOf(ctx context.Context, sub, id string) (removed bool, err error)
}

// RemovalDeps are the removal workflow's collaborators.
type RemovalDeps struct {
	Devices DeviceRemover
	// Changed tells the account's open pages to read again
	// (auth.MeEvents.Changed).
	Changed func(sub string)
	Log     *slog.Logger
	// StepTimeout bounds the one step.
	StepTimeout time.Duration
}

// RemovalWorkflow is accounts.remove_mesh_device: one step, remove, which
// checks the owner again and removes the device. A device already gone, or
// no longer the account's, is the outcome absent, and nothing is removed.
func RemovalWorkflow(d RemovalDeps) (jobs.Workflow, error) {
	if d.Devices == nil || d.Changed == nil || d.Log == nil {
		return jobs.Workflow{}, errors.New("mesh: RemovalWorkflow: a collaborator is nil")
	}
	if d.StepTimeout <= 0 {
		return jobs.Workflow{}, fmt.Errorf("mesh: RemovalWorkflow: StepTimeout %v is not positive", d.StepTimeout)
	}
	d.Log = d.Log.With("component", "mesh")
	return jobs.Workflow{Kind: accounts.KindRemoveMeshDevice, Steps: []jobs.WorkflowStep{
		{Name: stepRemove, Timeout: d.StepTimeout, Do: d.remove},
	}}, nil
}

// remove is the one step.
func (d RemovalDeps) remove(sc *jobs.StepCtx) (json.RawMessage, error) {
	var spec accounts.DeviceSpec
	if err := json.Unmarshal(sc.Spec, &spec); err != nil || spec.AccountID == "" || spec.DeviceID == "" {
		if err == nil {
			err = errors.New("the spec names no account or no device")
		}
		return nil, d.failed(sc, spec.DeviceID, sentenceRemovalSpec, err)
	}
	removed, err := d.Devices.RemoveDeviceOf(jobs.ContextWithJobID(sc.Ctx, sc.JobID), spec.AccountID, spec.DeviceID)
	if err != nil {
		return nil, d.failed(sc, spec.DeviceID, sentenceNotRemoved, err)
	}
	outcome := removeAbsent
	if removed {
		outcome = removeRemoved
	}
	d.Changed(spec.AccountID)
	jobs.LogStep(d.Log, sc, slog.LevelInfo, stepRemove+": "+outcome, "event", "mesh.device_remove", "outcome", outcome, "hs_id", spec.DeviceID)
	return json.Marshal(map[string]string{"outcome": outcome})
}

// failed writes the failure's one ERROR record and returns the sentence the
// person reads as the Job's error.
func (d RemovalDeps) failed(sc *jobs.StepCtx, id, sentence string, err error) error {
	jobs.LogStep(d.Log, sc, slog.LevelError, stepRemove+": failed", "event", "mesh.device_remove_failed", "hs_id", id, "err", err.Error())
	return &accounts.StepError{Step: stepRemove, Sentence: sentence, Err: err}
}
