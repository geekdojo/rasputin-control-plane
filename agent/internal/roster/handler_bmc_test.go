package roster

import (
	"strings"
	"testing"
)

// rosterMarked carries a bmc line under c2, the BMC host (synthetic
// addresses only).
const rosterMarked = "rasputin-cluster-nodes 1\nc2 bmc 192.168.1.9\nc2 compute 192.168.1.22\ncp-1 controlplane 192.168.1.2\n"

// TC-1300-17: Install writes a marked roster, restarts the guard and acks
// OK; a marked roster with an invalid bmc address is refused, the file is
// left as it was, and a warn is logged.
func TestInstall_MarkedRoster_TC1300_17(t *testing.T) {
	r := newRig(t, true)
	r.writeRecord("waiting", "missing", "-")
	r.h.Report()
	ack := r.install(rosterMarked)
	if !ack.OK || !ack.Changed || ack.Fingerprint != fp(rosterMarked) {
		t.Fatalf("ack = %+v", ack)
	}
	if st := r.stat(); st.bytes != rosterMarked {
		t.Errorf("file = %q", st.bytes)
	}
	if restarts, _ := r.counts(); restarts != 1 {
		t.Errorf("restarts = %d, want 1", restarts)
	}

	r.reset()
	before := r.stat()
	bad := "rasputin-cluster-nodes 1\nc2 bmc 127.0.0.1\nc2 compute 192.168.1.22\ncp-1 controlplane 192.168.1.2\n"
	ack = r.install(bad)
	if ack.OK || !strings.Contains(ack.Detail, "line 2") {
		t.Errorf("invalid bmc address: ack = %+v", ack)
	}
	if r.stat() != before {
		t.Error("the file was touched by a refused install")
	}
	if restarts, _ := r.counts(); restarts != 0 {
		t.Errorf("restarts = %d after a refusal", restarts)
	}
	if !strings.Contains(r.logs.String(), "level=WARN") || !strings.Contains(r.logs.String(), "roster.install refused") {
		t.Errorf("log = %s", r.logs)
	}
}
