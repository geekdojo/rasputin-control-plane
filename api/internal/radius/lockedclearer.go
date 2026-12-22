package radius

import (
	"context"
	"sync"
)

// LockedClearer is the decider's Clearer (F-1044-06): it takes the one
// accounts lock around the clear, as every other account write is made, so
// the decider's clear after 100 failures cannot interleave with a set, an
// issue or a revocation. The decider holds no lock of its own when it calls
// the clearer, so this cannot deadlock.
type LockedClearer struct {
	Users verifierClearer
	Lock  sync.Locker
}

// ClearNetworkVerifier clears accountID's verifier under the lock.
func (c LockedClearer) ClearNetworkVerifier(ctx context.Context, accountID string) error {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	return c.Users.ClearNetworkVerifier(ctx, accountID)
}
