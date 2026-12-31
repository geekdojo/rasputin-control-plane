package bmc

import (
	"context"
	"log"
	"net"
	"strings"
	"time"
)

// mdnsDialContext resolves `.local` names over mDNS before dialling.
//
// This exists because a chassis BMC is addressed by NAME, deliberately:
// it takes DHCP, and a lease is not an identity, so every layer of this
// project tells the operator to enter `turingpi.local` rather than an
// address. That advice was broken until 2026-07-28 — the driver used a
// plain transport, `.local` is link-local mDNS and the appliance has no
// resolver for it, so the one address form we recommend was the one form
// that could not connect. It went unnoticed because the bench always
// used a literal IP.
//
// The bus client has always dialled this way (agent/internal/bus). This
// is the same behaviour for the BMC's HTTP client: intercept `.local`,
// resolve it over mDNS, fall through to the OS resolver otherwise — so a
// real DNS name or an IP keeps working untouched.
//
// The resolution order is hostResolver.resolveHost's, the same one the BMC
// endpoint watch uses (geekdojo/geekdojo-brain#1300).
func mdnsDialContext(resolveTimeout, dialTimeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return systemHostResolver(resolveTimeout).dialContext(dialTimeout)
}

func (r hostResolver) dialContext(dialTimeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if host, port, err := net.SplitHostPort(address); err == nil &&
			strings.HasSuffix(strings.ToLower(host), ".local") {
			addrs, mdnsErr, rerr := r.resolveHost(ctx, host)
			if mdnsErr != nil {
				log.Printf("bmc: mDNS resolve %s failed (%v); falling back to the OS resolver", host, mdnsErr)
			}
			if rerr == nil && len(addrs) > 0 {
				address = net.JoinHostPort(addrs[0].String(), port)
			}
		}
		d := net.Dialer{Timeout: dialTimeout}
		return d.DialContext(ctx, network, address)
	}
}
