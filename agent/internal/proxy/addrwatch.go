package proxy

import (
	"context"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/netlinkwatch"
)

// NetlinkAddressWatcher is the AddressWatcher the agent runs: the kernel's
// IPv4 address and route events, through the shared netlinkwatch
// subscription. The route group is joined because the LAN address is the
// default route's source address (host.PrimaryLANIP), and on a DHCP boot the
// default route arrives after the address does.
type NetlinkAddressWatcher struct {
	logger *slog.Logger
}

// NewNetlinkAddressWatcher returns a watcher that reports through logger when
// its subscription ends.
func NewNetlinkAddressWatcher(logger *slog.Logger) *NetlinkAddressWatcher {
	return &NetlinkAddressWatcher{logger: logger}
}

// Subscribe signals on the returned channel whenever an IPv4 address or route
// may have changed. The channel closes when ctx ends or the subscription
// fails; off Linux it returns an error wrapping errors.ErrUnsupported.
func (w *NetlinkAddressWatcher) Subscribe(ctx context.Context) (<-chan struct{}, error) {
	return netlinkwatch.Subscribe(ctx, netlinkwatch.Config{
		Groups: netlinkwatch.GroupIPv4IfAddr | netlinkwatch.GroupIPv4Route,
		OnStop: w.ended,
	})
}

// ended is the subscription's OnStop: a receive error ended it, so address
// changes are no longer followed until the agent restarts.
func (w *NetlinkAddressWatcher) ended(err error) {
	w.logger.Error("proxy: address subscription ended; address changes are no longer followed", "err", err.Error())
}
