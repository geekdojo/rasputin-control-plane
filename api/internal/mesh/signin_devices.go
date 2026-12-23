package mesh

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// A person's own devices (geekdojo/geekdojo-brain#1036, Identity 8.2): a
// device that joined the private network by signing in belongs to the
// account that signed in, matched by Headscale's owner id alone, which is
// the sign-in issuer and the account id. A sign-in name or an email is never
// compared. A device joined by key and a Rasputin node have no owner id, so
// nothing here reads, removes or signs one out.

// accountStepTimeout bounds a Job step that calls Headscale once per device
// of a person: it marks work gone far outside normal and decides nothing
// else.
const accountStepTimeout = 5 * time.Minute

// owedExpiryAlertID is the warning raised while a person whose access ended
// may still have a device on the private network.
const owedExpiryAlertID = "mesh-device-expiry-owed"

// The device revocation's outcomes, and the target it reports when the
// coordinator could not list the devices at all.
const (
	expiryNone        = "none"
	expiryEnded       = "ended"
	expiryPending     = "pending"
	targetCoordinator = "coordinator"
)

// PersonDevice is one of a person's own devices.
type PersonDevice struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"lastSeen,omitzero"`
	// SignedOut says the device's registration has expired: it has to sign
	// in again before it can use the private network.
	SignedOut bool `json:"signedOut"`
}

// ownerID is sub's owner id in Headscale, or "" when nobody can own a
// device: no sign-in issuer, or no account.
func (s *Service) ownerID(sub string) string {
	if s.cfg.SignInIssuer == "" || sub == "" {
		return ""
	}
	return s.cfg.SignInIssuer + "/" + sub
}

// DevicesOf is sub's own devices, read from Headscale now. It is empty, with
// no call, when nobody can have joined by signing in.
func (s *Service) DevicesOf(ctx context.Context, sub string) ([]PersonDevice, error) {
	owner := s.ownerID(sub)
	if owner == "" {
		return nil, nil
	}
	nodes, err := s.Client().ListNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("mesh: a person's devices: %w", err)
	}
	now := s.cfg.Now()
	var out []PersonDevice
	for _, n := range nodes {
		if n.OwnerID != owner {
			continue
		}
		out = append(out, PersonDevice{ID: n.ID, Name: n.GivenName, Online: n.Online, LastSeen: n.LastSeen,
			SignedOut: !n.Expiry.IsZero() && now.After(n.Expiry)})
	}
	return out, nil
}

// owns reports whether sub's devices, read now, hold id.
func (s *Service) owns(ctx context.Context, sub, id string) (bool, error) {
	ds, err := s.DevicesOf(ctx, sub)
	if err != nil {
		return false, err
	}
	for _, d := range ds {
		if d.ID == id {
			return true, nil
		}
	}
	return false, nil
}

// RemoveDeviceOf removes sub's device id from the private network. It reads
// the owner again first: a device that is missing or not sub's is left alone
// and answers false.
func (s *Service) RemoveDeviceOf(ctx context.Context, sub, id string) (removed bool, err error) {
	own, err := s.owns(ctx, sub, id)
	if err != nil || !own {
		return false, err
	}
	if err := s.Client().DeleteNode(ctx, id); err != nil {
		return false, fmt.Errorf("mesh: remove a person's device: %w", err)
	}
	// The device is gone from the private network, which is what was asked.
	// What is left is the api's own copy, so a failure here is logged and
	// the removal stands: the next mesh.reconcile refreshes the names.
	if err := s.store.DeleteDevice(ctx, id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.deviceLog(ctx).WarnContext(ctx, "a removed device's local row was not dropped", "hs_id", id, "err", err.Error())
	}
	if err := s.ReconcileAppDNS(ctx); err != nil {
		s.deviceLog(ctx).WarnContext(ctx, "private-network names were not refreshed after a device was removed; the next mesh.reconcile retries",
			"hs_id", id, "err", err.Error())
	}
	return true, nil
}

// ExpireDevicesOf ends sub's place on the private network, for an account
// whose access ended: the coordinator's unfinished joins are dropped, then
// every device of sub is signed out. The order is fixed. A join confirmed
// while the coordinator stops is a device by the time the devices are
// listed, and one not confirmed by then is gone. The owed row is written
// first and removed only once the drop and every sign-out are confirmed, so
// what the coordinator did not answer for is finished by a later
// mesh.reconcile. That is the outcome pending, not an error: the Job's later
// steps still run. It is an error only when the owed row can't be written.
func (s *Service) ExpireDevicesOf(ctx context.Context, sub string) (accounts.Outcome, error) {
	if s.ownerID(sub) == "" {
		return accounts.Outcome{Outcome: expiryNone}, nil
	}
	s.expiryMu.Lock()
	defer s.expiryMu.Unlock()
	log := s.deviceLog(ctx)
	if err := s.store.PutOwedExpiry(ctx, sub, s.cfg.Now()); err != nil {
		log.ErrorContext(ctx, "an ended access's device sign-out could not be recorded",
			"event", "mesh.device_expiry_unrecorded", "account_id", sub, "err", err.Error())
		return accounts.Outcome{}, err
	}
	targets, err := s.expireOwed(ctx, sub, s.dropJoins(ctx, log.With("account_id", sub)))
	if err != nil {
		log.ErrorContext(ctx, "a person's place on the private network is not confirmed ended; mesh.reconcile finishes it",
			"event", "mesh.device_expiry_owed", "account_id", sub, "err", err.Error())
		return accounts.Outcome{Outcome: expiryPending, Targets: targets}, nil
	}
	if len(targets) == 0 {
		return accounts.Outcome{Outcome: expiryNone}, nil
	}
	return accounts.Outcome{Outcome: expiryEnded, Targets: targets}, nil
}

// dropJoins drops the coordinator's unfinished joins and marks every owed
// row with it: each row was written after its account's access ended, so the
// one drop covers them all. The caller holds expiryMu.
func (s *Service) dropJoins(ctx context.Context, log *slog.Logger) error {
	dropped, err := s.sup.DropPendingJoins(ctx)
	switch {
	case !dropped:
		return fmt.Errorf("mesh: the unfinished joins are not confirmed dropped: %w", err)
	case err != nil:
		log.WarnContext(ctx, "the private network's coordinator dropped its unfinished joins and is not confirmed healthy again", "err", err.Error())
	}
	return s.store.MarkJoinsDropped(ctx)
}

// expireOwed expires each of sub's devices and removes sub's owed row once
// all are confirmed and the unfinished joins were dropped; dropErr is why
// they were not. Neither a failed drop nor a device that fails stops the
// others. The caller holds expiryMu.
func (s *Service) expireOwed(ctx context.Context, sub string, dropErr error) ([]accounts.TargetResult, error) {
	coordinator := accounts.TargetResult{Target: targetCoordinator, Result: accounts.Unreachable}
	ds, err := s.DevicesOf(ctx, sub)
	if err != nil {
		return []accounts.TargetResult{coordinator}, errors.Join(dropErr, err)
	}
	var targets []accounts.TargetResult
	var errs []error
	if dropErr != nil {
		targets, errs = append(targets, coordinator), append(errs, dropErr)
	}
	for _, d := range ds {
		res := accounts.Delivered
		if err := s.Client().ExpireNode(ctx, d.ID); err != nil {
			res = accounts.Unreachable
			errs = append(errs, err)
		}
		targets = append(targets, accounts.TargetResult{Target: d.ID, Result: res})
	}
	if len(errs) > 0 {
		return targets, errors.Join(errs...)
	}
	return targets, s.store.DeleteOwedExpiry(ctx, sub)
}

// FinishOwedExpiries signs out the devices of every account with an owed
// row, dropping the coordinator's unfinished joins once first when some row
// still needs it. It acts on the rows alone, never on elapsed time, and
// returns how many it finished and how many are still owed. Without a
// sign-in issuer it can tell nobody's device, so every row stays.
func (s *Service) FinishOwedExpiries(ctx context.Context) (finished, owed int, err error) {
	s.expiryMu.Lock()
	defer s.expiryMu.Unlock()
	rows, err := s.store.ListOwedExpiries(ctx)
	if err != nil {
		return 0, 0, err
	}
	if s.cfg.SignInIssuer == "" {
		return 0, len(rows), nil
	}
	log := s.deviceLog(ctx)
	var dropErr error
	if slices.ContainsFunc(rows, func(r OwedExpiry) bool { return !r.JoinsDropped }) {
		dropErr = s.dropJoins(ctx, log)
	}
	for _, r := range rows {
		rowErr := dropErr
		if r.JoinsDropped {
			rowErr = nil
		}
		if _, err := s.expireOwed(ctx, r.AccountID, rowErr); err != nil {
			owed++
			log.WarnContext(ctx, "a person's place on the private network is still not confirmed ended; the next mesh.reconcile retries",
				"account_id", r.AccountID, "err", err.Error())
			continue
		}
		finished++
		log.InfoContext(ctx, "a person's devices are signed out of the private network",
			"event", "mesh.device_expiry_finished", "account_id", r.AccountID)
	}
	return finished, owed, nil
}

// OwedExpiryAlerts is the one warning up while any owed row exists. It names
// no person.
func (s *Service) OwedExpiryAlerts(ctx context.Context, _ time.Time) []proto.Alert {
	rows, err := s.store.ListOwedExpiries(ctx)
	if err != nil {
		// Failing the whole alerts list would hide every other alert, so the
		// check is skipped and the reason logged.
		s.deviceLog(ctx).WarnContext(ctx, "owed device sign-outs not checked: the mesh store is unreadable", "err", err.Error())
		return nil
	}
	if len(rows) == 0 {
		return nil
	}
	return []proto.Alert{{
		ID:       owedExpiryAlertID,
		Severity: proto.AlertWarn,
		Source:   proto.AlertSourceNode,
		Title:    "Some devices may still be on the private network after their owner lost access.",
		Detail:   "Rasputin removes their access when the private network's coordinator answers.",
		Since:    rows[0].Since,
	}}
}

// deviceLog is the logger for a person's devices, with the id of the Job
// ctx runs for, if any.
func (s *Service) deviceLog(ctx context.Context) *slog.Logger {
	log := s.cfg.Log.With("component", "mesh")
	if id := jobs.JobIDFromContext(ctx); id != "" {
		log = log.With("job_id", id)
	}
	return log
}

// reconcileOwedExpiries is mesh.reconcile's finish_owed_expiries step. An
// expiry that still fails, or rows that can't be read, are logged and the
// reconcile goes on: the rows stay, and so does the warning.
func reconcileOwedExpiries(svc *Service) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
		finished, owed, err := svc.FinishOwedExpiries(ctx)
		if err != nil {
			svc.deviceLog(ctx).WarnContext(ctx, "the owed device sign-outs could not be read; the next mesh.reconcile retries", "err", err.Error())
			return json.Marshal(map[string]any{"outcome": "unread"})
		}
		return json.Marshal(map[string]any{"finished": finished, "owed": owed})
	}
}
