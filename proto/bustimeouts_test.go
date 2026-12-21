package proto

import (
	"testing"
	"time"
)

// TC-1189-44: the shared bus timeouts keep their order. The auth timeout is
// the one nats-server derives from the TLS timeout, and an agent's connect
// deadline outlasts the server's whole allowance for a connect.
func TestBusTimeouts(t *testing.T) {
	if BusTLSTimeout != 5*time.Second {
		t.Errorf("BusTLSTimeout = %v, want 5s", BusTLSTimeout)
	}
	if BusAuthTimeout != BusTLSTimeout+time.Second {
		t.Errorf("BusAuthTimeout = %v, want BusTLSTimeout + 1s = %v (nats-server getDefaultAuthTimeout)",
			BusAuthTimeout, BusTLSTimeout+time.Second)
	}
	if !(BusConnectTimeout > BusTLSTimeout+BusAuthTimeout) {
		t.Errorf("BusConnectTimeout = %v, want more than BusTLSTimeout + BusAuthTimeout = %v",
			BusConnectTimeout, BusTLSTimeout+BusAuthTimeout)
	}
}
