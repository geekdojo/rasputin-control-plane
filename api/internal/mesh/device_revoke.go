package mesh

import (
	"context"
	"errors"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
)

// DeviceExpirer signs a person's devices out of the private network
// (*Service).
type DeviceExpirer interface {
	ExpireDevicesOf(ctx context.Context, sub string) (accounts.Outcome, error)
}

// DeviceHook is the revocation's devices step (geekdojo/geekdojo-brain#1036):
// removed access, a disabled account and a deleted one each drop the
// coordinator's unfinished joins and sign the person's devices out. The
// devices are expired, never deleted.
type DeviceHook struct{ devices DeviceExpirer }

var _ accounts.Hook = (*DeviceHook)(nil)

// NewDeviceHook returns the hook. It refuses a missing collaborator.
func NewDeviceHook(d DeviceExpirer) (*DeviceHook, error) {
	if d == nil {
		return nil, errors.New("mesh: NewDeviceHook: a collaborator is nil")
	}
	return &DeviceHook{devices: d}, nil
}

// Revoke signs sub's devices out, the same for every kind the step runs.
func (h *DeviceHook) Revoke(ctx context.Context, sub string, _ accounts.RevokeKind) (accounts.Outcome, error) {
	return h.devices.ExpireDevicesOf(ctx, sub)
}
