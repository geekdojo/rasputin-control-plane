package radius

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
)

// hookUsers is the account writes the network hook makes (*accounts.Users).
type hookUsers interface {
	EditNetworkDevices(ctx context.Context, sub string, edit func([]string) []string) error
	ClearNetworkVerifier(ctx context.Context, sub string) error
}

// signOffer ends a person's live RADIUS sessions their lost access no
// longer allows (*Disconnector, geekdojo/geekdojo-brain#1046).
type signOffer interface {
	SignOff(ctx context.Context, accountID string) (accounts.Outcome, error)
}

// NetworkHook is identity.revoke's network step (geekdojo/geekdojo-brain#1044,
// #1046). On a change of a person's network grants, with join gone every
// device record is deleted, so a certificate does not come back on a later
// re-grant, and with join, gear-read and gear-admin all gone the network
// password is cleared too. Then, for every kind the step runs, the person's
// live sessions their access no longer allows are signed off the network
// devices (SignOff), with the accounts lock free.
type NetworkHook struct {
	accounts credAccounts
	users    hookUsers
	lock     sync.Locker
	signOff  signOffer
}

// NewNetworkHook returns the hook. It refuses a missing collaborator.
func NewNetworkHook(a credAccounts, u hookUsers, lock sync.Locker, signOff signOffer) (*NetworkHook, error) {
	if a == nil || u == nil || lock == nil || signOff == nil {
		return nil, errors.New("radius: NewNetworkHook: a collaborator is missing")
	}
	return &NetworkHook{accounts: a, users: u, lock: lock, signOff: signOff}, nil
}

// The network step's outcomes.
const (
	hookNotNeeded = "not_needed"
	hookRemoved   = "removed"
)

// The targets the network step reports.
const (
	targetDevices  = "device_certificates"
	targetPassword = "network_password"
)

// Revoke removes what sub's network grants no longer allow, on a network
// change, then signs sub off the network devices for every kind the
// network step runs. Its outcome is removed when records were removed,
// else ended when a sign-off was sent, else not_needed. A read or a write
// that fails is an error, which fails the step.
func (h *NetworkHook) Revoke(ctx context.Context, sub string, kind accounts.RevokeKind) (accounts.Outcome, error) {
	var targets []accounts.TargetResult
	if kind == accounts.NetworkChange {
		var err error
		if targets, err = h.removeRecords(ctx, sub); err != nil {
			return accounts.Outcome{}, err
		}
	}
	switch kind {
	case accounts.RemoveAccess, accounts.Disable, accounts.Delete, accounts.NetworkChange:
	default:
		return accounts.Outcome{Outcome: hookNotNeeded}, nil
	}
	off, err := h.signOff.SignOff(ctx, sub)
	if err != nil {
		return accounts.Outcome{}, fmt.Errorf("radius: sign the person off the network devices: %w", err)
	}
	out := accounts.Outcome{Outcome: hookNotNeeded, Targets: append(targets, off.Targets...)}
	switch {
	case len(targets) > 0:
		out.Outcome = hookRemoved
	case off.Outcome == hookEnded:
		out.Outcome = hookEnded
	}
	return out, nil
}

// removeRecords reads sub's grants as they are now, under the accounts
// lock, and removes the device records and network password they no longer
// allow. An account that is gone has nothing to remove.
func (h *NetworkHook) removeRecords(ctx context.Context, sub string) ([]accounts.TargetResult, error) {
	h.lock.Lock()
	defer h.lock.Unlock()
	acct, err := h.accounts.ByID(ctx, sub)
	switch {
	case errors.Is(err, ErrAccountNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("radius: read the account's network grants: %w", err)
	}
	var targets []accounts.TargetResult
	if !acct.HasGrant(LevelJoin) && len(acct.Devices) > 0 {
		if err := h.users.EditNetworkDevices(ctx, sub, func([]string) []string { return nil }); err != nil {
			return nil, fmt.Errorf("radius: delete the device records: %w", err)
		}
		targets = append(targets, accounts.TargetResult{Target: targetDevices, Result: accounts.Delivered})
	}
	usesPassword := acct.HasGrant(LevelJoin) || acct.HasGrant(LevelGearRead) || acct.HasGrant(LevelGearAdmin)
	if !usesPassword && acct.Verifier.Len() > 0 {
		if err := h.users.ClearNetworkVerifier(ctx, sub); err != nil {
			return nil, fmt.Errorf("radius: clear the network password: %w", err)
		}
		targets = append(targets, accounts.TargetResult{Target: targetPassword, Result: accounts.Delivered})
	}
	return targets, nil
}
