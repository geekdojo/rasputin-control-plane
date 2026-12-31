package main

import (
	"context"
	"time"
)

// bmcRecheckInterval is how often the BMC host re-resolves its network BMC's
// endpoint (geekdojo/geekdojo-brain#1300), so the runner pool's bmc deny line
// follows a BMC that moved to a new DHCP lease. This is polling, which
// ARCH-FACTS forbids: it is the approved exception EXCEPTIONS.md EX-5
// (geekdojo/geekdojo-brain#1301), granted by Bryce on 2026-12-31 because no
// fact source for a moved BMC address exists. The other triggers (agent
// start, a backend swap, a Settings change) stay fact-driven. When a fact
// source exists, this ticker goes and the row is removed.
const bmcRecheckInterval = 60 * time.Second

// forwardTicks turns ticks into recheck signals on out until ctx is done.
// Each send is non-blocking: a tick that arrives while a signal is still
// pending is folded into it, so the forwarder never blocks. out is never
// closed.
func forwardTicks(ctx context.Context, ticks <-chan time.Time, out chan<- struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}
}
