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

// NetworkHook is identity.revoke's network step for a change of a person's
// network grants (geekdojo/geekdojo-brain#1044): with join gone every device
// record is deleted, so a certificate does not come back on a later
// re-grant; with join, gear-read and gear-admin all gone the network
// password is cleared too. Every other kind needs nothing here: a disabled
// or deleted account is refused by the decider, and Disconnect is Identity
// 9.5's.
type NetworkHook struct {
	accounts credAccounts
	users    hookUsers
	lock     sync.Locker
}

// NewNetworkHook returns the hook. It refuses a missing collaborator.
func NewNetworkHook(a credAccounts, u hookUsers, lock sync.Locker) (*NetworkHook, error) {
	if a == nil || u == nil || lock == nil {
		return nil, errors.New("radius: NewNetworkHook: a collaborator is missing")
	}
	return &NetworkHook{accounts: a, users: u, lock: lock}, nil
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

// Revoke reads sub's grants as they are now, under the accounts lock, and
// removes what they no longer allow. A read or a write that fails is an
// error, which fails the step.
func (h *NetworkHook) Revoke(ctx context.Context, sub string, kind accounts.RevokeKind) (accounts.Outcome, error) {
	if kind != accounts.NetworkChange {
		return accounts.Outcome{Outcome: hookNotNeeded}, nil
	}
	h.lock.Lock()
	defer h.lock.Unlock()
	acct, err := h.accounts.ByID(ctx, sub)
	switch {
	case errors.Is(err, ErrAccountNotFound):
		return accounts.Outcome{Outcome: hookNotNeeded}, nil
	case err != nil:
		return accounts.Outcome{}, fmt.Errorf("radius: read the account's network grants: %w", err)
	}
	var targets []accounts.TargetResult
	if !acct.HasGrant(LevelJoin) && len(acct.Devices) > 0 {
		if err := h.users.EditNetworkDevices(ctx, sub, func([]string) []string { return nil }); err != nil {
			return accounts.Outcome{}, fmt.Errorf("radius: delete the device records: %w", err)
		}
		targets = append(targets, accounts.TargetResult{Target: targetDevices, Result: accounts.Delivered})
	}
	usesPassword := acct.HasGrant(LevelJoin) || acct.HasGrant(LevelGearRead) || acct.HasGrant(LevelGearAdmin)
	if !usesPassword && acct.Verifier.Len() > 0 {
		if err := h.users.ClearNetworkVerifier(ctx, sub); err != nil {
			return accounts.Outcome{}, fmt.Errorf("radius: clear the network password: %w", err)
		}
		targets = append(targets, accounts.TargetResult{Target: targetPassword, Result: accounts.Delivered})
	}
	if len(targets) == 0 {
		return accounts.Outcome{Outcome: hookNotNeeded}, nil
	}
	return accounts.Outcome{Outcome: hookRemoved, Targets: targets}, nil
}
