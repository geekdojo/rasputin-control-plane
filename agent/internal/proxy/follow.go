package proxy

import "log/slog"

// addressFollower re-checks the node's listen addresses on every signal from
// an AddressWatcher and pushes the Caddy config only when they differ from the
// pair Caddy last accepted (Reconciler.reconcileIfAddressesChanged).
type addressFollower struct {
	r       *Reconciler
	changes <-chan struct{}
	logger  *slog.Logger
}

func newAddressFollower(r *Reconciler, changes <-chan struct{}, logger *slog.Logger) *addressFollower {
	return &addressFollower{r: r, changes: changes, logger: logger}
}

// run checks once per signal and returns when the channel closes.
func (f *addressFollower) run() {
	for range f.changes {
		f.check()
	}
}

// check is one signal's work. An unchanged pair logs nothing. A failed push
// records nothing, so the next signal, or the next Caddy start, retries it.
func (f *addressFollower) check() {
	c, err := f.r.reconcileIfAddressesChanged()
	if err != nil {
		f.logger.Warn("proxy: config push after an address change failed",
			"err", err.Error(), "tailnet", c.tailnet, "lan", c.lan)
		return
	}
	if !c.pushed {
		return
	}
	f.logger.Info("proxy: node addresses changed; config pushed",
		"tailnet_from", c.fromTailnet, "tailnet_to", c.tailnet,
		"lan_from", c.fromLAN, "lan_to", c.lan)
}
