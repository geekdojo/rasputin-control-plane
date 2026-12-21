package proto

import "time"

// The bus connect timeouts.
//
// The api's embedded bus (api/internal/bus) and every agent that dials it
// (agent/internal/bus) must agree on how long a connect may take, or a login
// the server would still admit is given up on by the client. They live here,
// one copy, because both modules already require proto and the agent module
// cannot require the api module. proto depends only on tileschema, which
// depends on nothing.
//
// What nats-server allows a client, measured from its TCP accept:
//
//  1. the TLS handshake, bounded by BusTLSTimeout;
//  2. then the time until its CONNECT is admitted, bounded by the auth timer,
//     BusAuthTimeout, which also bounds the auth callout's reply.
//
// So the server may admit a connect up to BusTLSTimeout + BusAuthTimeout
// after TCP is up, and the client's own deadline, BusConnectTimeout, must be
// longer than that.
const (
	// BusTLSTimeout is the bus's TLS handshake bound, server.Options.TLSTimeout.
	// A few seconds, not nats-server's 0.5 s default: a Pi 4 has no AES or SHA
	// extensions and a boot-time handshake competes with everything else
	// coming up.
	BusTLSTimeout = 5 * time.Second

	// BusAuthTimeout is the auth timeout nats-server derives for the bus. The
	// api leaves server.Options.AuthTimeout unset, and for a TLS listener
	// nats-server then uses TLSTimeout + 1 s (server/opts.go,
	// getDefaultAuthTimeout, nats-server v2.15.3). This constant mirrors that
	// rule; api/internal/bus's tests fail if nats-server stops deriving it.
	BusAuthTimeout = BusTLSTimeout + time.Second

	// BusConnectTimeout is an agent's nats.Timeout: one deadline over the
	// INFO read, the TLS handshake and the CONNECT/PONG exchange, once TCP is
	// up. It is the server's whole allowance, BusTLSTimeout + BusAuthTimeout,
	// plus 4 s for the network and a slow node, so the client never gives up
	// on a login the server would still admit.
	BusConnectTimeout = BusTLSTimeout + BusAuthTimeout + 4*time.Second
)
