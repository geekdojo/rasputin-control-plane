package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
)

// The device kinds whose secrets the store holds, as the RADIUS registry and
// the outside apps' service write them (devices/<kind>/<id>).
// TestDeviceSecretInventory_CoversEveryKind_TC1189_49 holds the two against
// what those packages write and what the secrets service admits.
const (
	radiusSecretKind  = "radius"
	outsideSecretKind = "outside-apps"
)

// deviceSecretInventory is every device secret the roll-forward copies
// (storemigrate.DeviceInventory). It lists every row, whatever its transport,
// state or secret_set, because a row can be out of step with the store after
// a crash; the migration skips a reference the store does not hold.
type deviceSecretInventory struct {
	radius interface {
		ListDevices(ctx context.Context) (int64, []radius.DeviceRow, error)
	}
	outside interface {
		List(ctx context.Context) ([]outside.Row, error)
	}
	jobs interface {
		ListJobsByStatus(ctx context.Context, statuses []jobs.Status) ([]*jobs.Job, error)
	}
}

// DeviceSecrets lists each reference once.
//
// A RADIUS add writes its secret before its row, so a device whose add is in
// flight is named by the job's spec. The jobs are read before the rows: an
// add that has ended by then has its row, and one that starts later is
// refused its write by the Hold.
func (d deviceSecretInventory) DeviceSecrets(ctx context.Context) ([]secrets.Ref, error) {
	var out []secrets.Ref
	seen := map[secrets.Ref]bool{}
	add := func(kind, id string) error {
		ref, err := secrets.DeviceSecret(kind, id)
		if errors.Is(err, secrets.ErrInvalidRef) {
			// A SAML client's id is its entity id, often a URL. An id that
			// makes no reference can hold no secret: this constructor is the
			// only way either package names one.
			return nil
		}
		if err != nil {
			return err
		}
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
		return nil
	}
	active, err := d.jobs.ListJobsByStatus(ctx, []jobs.Status{jobs.StatusQueued, jobs.StatusRunning})
	if err != nil {
		return nil, fmt.Errorf("device secrets: list the jobs in flight: %w", err)
	}
	for _, j := range active {
		if j.Kind != radius.KindDeviceAdd {
			continue
		}
		var spec radius.DeviceSpec
		if err := json.Unmarshal(j.Spec, &spec); err != nil {
			return nil, fmt.Errorf("device secrets: read job %s's spec: %w", j.ID, err)
		}
		if err := add(radiusSecretKind, spec.DeviceID); err != nil {
			return nil, err
		}
	}
	_, devices, err := d.radius.ListDevices(ctx)
	if err != nil {
		return nil, fmt.Errorf("device secrets: %w", err)
	}
	for _, r := range devices {
		if err := add(radiusSecretKind, r.ID); err != nil {
			return nil, err
		}
	}
	rows, err := d.outside.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("device secrets: %w", err)
	}
	for _, r := range rows {
		if err := add(outsideSecretKind, r.ClientID); err != nil {
			return nil, err
		}
	}
	return out, nil
}
