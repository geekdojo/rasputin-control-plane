package radius

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

// The device registry's three workflows (geekdojo/geekdojo-brain#1045). Each
// is one step. Add and edit run only with the value Submit held beside the
// job, so the generic POST /api/jobs, which holds none, cannot add or edit.
// Each change ends by submitting a converge. Each failure is one
// radius.job.failed record with the kind, a cause code and the job id: WARN
// for a refusal the job handled, ERROR for a failure.

// The registry's job kinds, already in the kind table under iam
// (authz/kinds.go).
const (
	KindDeviceAdd    = "radius.device_add"
	KindDeviceEdit   = "radius.device_edit"
	KindDeviceRemove = "radius.device_remove"
)

// The registry jobs' failure sentences (ERR-MESSAGE).
const (
	sentenceSecretSave   = "RADIUS couldn't save the device's shared secret in the secret store. Check that the secret store is running, then try again."
	sentenceRegistrySave = "RADIUS couldn't save the device. Try again."
	sentenceGearSign     = "RADIUS couldn't issue the device's certificate. Try again."
	sentenceDeviceRemove = "RADIUS couldn't remove the device. Try again."
	sentenceSecretDelete = "The device was removed, but its shared secret couldn't be deleted from the secret store. Remove the device again to finish."
)

// The causes a registry job's failure record carries.
const (
	causeSecret    = "secret"
	causeDuplicate = "duplicate"
	causeTransport = "transport"
	causeUnknown   = "unknown_device"
)

// The outcomes the registry jobs record.
const (
	outcomeAdded   = "added"
	outcomeEdited  = "edited"
	outcomeRemoved = "removed"
)

// Workflows are the three registry workflows. Each Kind is a constant in its
// literal, so the kind-table scan resolves it.
func (r *Registry) Workflows() []jobs.Workflow {
	step := func(do jobs.DoFn) []jobs.WorkflowStep {
		return []jobs.WorkflowStep{{Name: "apply", Timeout: jobStepTimeout, Do: do}}
	}
	return []jobs.Workflow{
		// Irreversible: a RadSec add mints and hands out a gear key, and a
		// UDP add's held secret is gone after a restart anyway.
		{Kind: KindDeviceAdd, OnTerminal: r.terminal, Steps: []jobs.WorkflowStep{
			{Name: "apply", Timeout: jobStepTimeout, Irreversible: true, Do: r.add},
		}},
		{Kind: KindDeviceEdit, OnTerminal: r.terminal, Steps: step(r.edit)},
		{Kind: KindDeviceRemove, Steps: step(r.remove)},
	}
}

// terminal drops whatever the job still holds, on success, failure and
// Recover alike.
func (r *Registry) terminal(_ context.Context, jobID string, _ bool, _ string) {
	r.holds.drop(jobID)
}

// refuse writes a handled refusal's one WARN record, with its sentence, and
// returns the sentence as the job's error.
func (r *Registry) refuse(sc *jobs.StepCtx, kind, cause, sentence string) error {
	jobs.LogStep(r.log, sc, slog.LevelWarn, kind+": refused", "event", "radius.job.failed", "kind", kind, "cause", cause,
		"sentence", sentence)
	return &Refusal{Sentence: sentence}
}

// fail writes a failure's one ERROR record, with its internal error, which
// names the reference and never a value.
func (r *Registry) fail(sc *jobs.StepCtx, kind, cause, sentence string, err error) error {
	return jobFailed(r.log, sc, kind, cause, sentence, err)
}

// done writes the step's one INFO line and returns its outcome.
func (r *Registry) done(sc *jobs.StepCtx, kind, outcome, deviceID string) (json.RawMessage, error) {
	b, err := json.Marshal(map[string]string{"outcome": outcome, "deviceId": deviceID})
	if err != nil {
		return nil, err
	}
	jobs.LogStep(r.log, sc, slog.LevelInfo, kind+": "+outcome, "event", kind+".step", "outcome", outcome, "device_id", deviceID)
	return b, nil
}

// begin decodes an add's or an edit's spec and takes its held value.
func (r *Registry) begin(sc *jobs.StepCtx, kind string) (DeviceRow, held, error) {
	var spec DeviceSpec
	if err := decodeSpec(sc.Spec, &spec); err != nil {
		return DeviceRow{}, held{}, err
	}
	row, err := spec.row()
	if err != nil {
		return DeviceRow{}, held{}, err
	}
	h, ok := r.holds.take(sc.JobID)
	if !ok {
		return DeviceRow{}, held{}, r.refuse(sc, kind, causeHeld, sentenceHeld)
	}
	return row, h, nil
}

// add writes the device's store entry, then its row (S15 part 2), then
// converges. A row that cannot be written deletes the entry again.
func (r *Registry) add(sc *jobs.StepCtx) (json.RawMessage, error) {
	const kind = KindDeviceAdd
	row, h, err := r.begin(sc, kind)
	if err != nil {
		return nil, err
	}
	defer h.destroy()
	if row.Transport == TransportRadSec {
		return r.addRadSec(sc, row, h)
	}
	ref, err := deviceRef(row.ID)
	if err != nil {
		return nil, ErrSpec
	}
	if _, err := r.d.Secrets.Create(sc.Ctx, registryActor, ref, h.password); err != nil {
		return nil, r.fail(sc, kind, causeSecret, sentenceSecretSave, fmt.Errorf("radius: create %s: %w", ref, err))
	}
	if err := r.d.Store.InsertDevice(sc.Ctx, row); err != nil {
		derr := r.d.Secrets.Delete(sc.Ctx, registryActor, ref)
		if errors.Is(err, ErrDuplicateAddress) && derr == nil {
			return nil, r.refuse(sc, kind, causeDuplicate, sentenceAddressTaken)
		}
		if derr != nil {
			err = errors.Join(err, fmt.Errorf("radius: delete %s after the failed insert: %w", ref, derr))
		}
		if errors.Is(err, ErrDuplicateAddress) {
			return nil, r.fail(sc, kind, causeDuplicate, sentenceAddressTaken, err)
		}
		return nil, r.fail(sc, kind, causeStore, sentenceRegistrySave, err)
	}
	if err := submitConvergeChild(r.log, r.d.Jobs, sc, kind); err != nil {
		return nil, err
	}
	return r.done(sc, kind, outcomeAdded, row.ID)
}

// addRadSec issues the device's gear certificate from the network-access
// CA (CN nas.<id>), encrypts it with its key and the controlplane CA under
// the held import password, inserts the row, and only then holds the file
// for its one download by the submitter's session, and converges. The key
// is never stored; an absent CA is the request's refusal (F-1045-04).
func (r *Registry) addRadSec(sc *jobs.StepCtx, row DeviceRow, h held) (json.RawMessage, error) {
	const kind = KindDeviceAdd
	ca, err := r.d.NetworkCA()
	if errors.Is(err, tlsca.ErrCAAbsent) {
		return nil, r.refuse(sc, kind, causeCA, sentenceRadSecCA)
	}
	if err != nil {
		return nil, r.fail(sc, kind, causeCA, sentenceRadSecCA, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), r.d.Rand)
	if err != nil {
		return nil, r.fail(sc, kind, causeSign, sentenceGearSign, fmt.Errorf("radius: generate the gear key: %w", err))
	}
	leaf, err := signClientLeaf(ca, GearLeafSpec(row.ID, ca.Cert.NotAfter), &key.PublicKey)
	if err != nil {
		return nil, r.fail(sc, kind, causeSign, sentenceGearSign, err)
	}
	p12, err := encodeP12(key, leaf, []*x509.Certificate{r.d.ControlplaneCA.Cert}, h.password, r.d.Rand)
	if err != nil {
		return nil, r.fail(sc, kind, causeEncode, sentenceEncode, err)
	}
	if err := r.d.Store.InsertDevice(sc.Ctx, row); err != nil {
		if errors.Is(err, ErrDuplicateAddress) {
			return nil, r.refuse(sc, kind, causeDuplicate, sentenceAddressTaken)
		}
		return nil, r.fail(sc, kind, causeStore, sentenceRegistrySave, err)
	}
	r.d.Downloads.Put(sc.JobID, sc.CreatedBy, h.session,
		DeviceFile{FileName: "rasputin-radsec-" + row.ID + ".p12", ContentType: ContentTypePKCS12, Body: p12})
	if err := submitConvergeChild(r.log, r.d.Jobs, sc, kind); err != nil {
		return nil, err
	}
	return r.done(sc, kind, outcomeAdded, row.ID)
}

// edit replaces the device's secret, when a new one is held, then its row,
// then converges. The device must still exist with the same transport.
func (r *Registry) edit(sc *jobs.StepCtx) (json.RawMessage, error) {
	const kind = KindDeviceEdit
	row, h, err := r.begin(sc, kind)
	if err != nil {
		return nil, err
	}
	defer h.destroy()
	have, err := r.d.Store.GetDevice(sc.Ctx, row.ID)
	switch {
	case errors.Is(err, ErrDeviceNotFound):
		return nil, r.refuse(sc, kind, causeUnknown, sentenceDeviceUnknown)
	case err != nil:
		return nil, r.fail(sc, kind, causeStore, sentenceRegistrySave, err)
	case have.Transport != row.Transport:
		return nil, r.refuse(sc, kind, causeTransport, sentenceTransportChange)
	}
	if row.Transport == TransportUDP && h.password.Len() > 0 {
		ref, err := deviceRef(row.ID)
		if err != nil {
			return nil, ErrSpec
		}
		_, err = r.d.Secrets.Replace(sc.Ctx, registryActor, ref, h.password)
		if errors.Is(err, secretstore.ErrNotFound) {
			_, err = r.d.Secrets.Create(sc.Ctx, registryActor, ref, h.password)
		}
		if err != nil {
			return nil, r.fail(sc, kind, causeSecret, sentenceSecretSave, fmt.Errorf("radius: replace %s: %w", ref, err))
		}
	}
	switch err := r.d.Store.UpdateDevice(sc.Ctx, row); {
	case errors.Is(err, ErrDeviceNotFound):
		return nil, r.refuse(sc, kind, causeUnknown, sentenceDeviceUnknown)
	case errors.Is(err, ErrDuplicateAddress):
		return nil, r.refuse(sc, kind, causeDuplicate, sentenceAddressTaken)
	case err != nil:
		return nil, r.fail(sc, kind, causeStore, sentenceRegistrySave, err)
	}
	if err := submitConvergeChild(r.log, r.d.Jobs, sc, kind); err != nil {
		return nil, err
	}
	return r.done(sc, kind, outcomeEdited, row.ID)
}

// remove deletes the row (an absent one is fine), then the store entry,
// always (S15 part 2): an absent entry is success, so a RadSec device, a
// re-run after a failed delete and an id with neither all finish
// (F-1045-03, F-1045-13). Then it converges.
func (r *Registry) remove(sc *jobs.StepCtx) (json.RawMessage, error) {
	const kind = KindDeviceRemove
	var spec DeviceRemoveSpec
	if err := decodeSpec(sc.Spec, &spec); err != nil || !ValidDeviceID(spec.DeviceID) {
		return nil, ErrSpec
	}
	ref, err := deviceRef(spec.DeviceID)
	if err != nil {
		return nil, ErrSpec
	}
	if err := r.d.Store.DeleteDevice(sc.Ctx, spec.DeviceID); err != nil {
		return nil, r.fail(sc, kind, causeStore, sentenceDeviceRemove, err)
	}
	if err := r.d.Secrets.Delete(sc.Ctx, registryActor, ref); err != nil {
		return nil, r.fail(sc, kind, causeSecret, sentenceSecretDelete, fmt.Errorf("radius: delete %s: %w", ref, err))
	}
	if err := submitConvergeChild(r.log, r.d.Jobs, sc, kind); err != nil {
		return nil, err
	}
	return r.done(sc, kind, outcomeRemoved, spec.DeviceID)
}
