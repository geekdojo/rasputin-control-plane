package main

import (
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1299-39, TC-1299-41 (the publish path): a registration carries the
// guard's report and the host addresses under their keys, and leaves out an
// empty roster report rather than sending "".
func TestPublishRegistered_RosterFacts(t *testing.T) {
	nc := testBus(t)
	ev := registeredEvtFacts(t, nc, "n1", nil, nil, registrationFacts{
		Roster:    func() (string, string) { return "abc123", "applied" },
		HostAddrs: func() []string { return []string{"192.168.1.20", "203.0.113.7"} },
	})
	if ev.Metadata[proto.MetadataClusterRoster] != "abc123" || ev.Metadata[proto.MetadataSSHGuard] != "applied" {
		t.Errorf("metadata = %v", ev.Metadata)
	}
	addrs, _ := ev.Metadata[proto.MetadataHostAddrs].([]any)
	if len(addrs) != 2 || addrs[0] != "192.168.1.20" || addrs[1] != "203.0.113.7" {
		t.Errorf("hostAddrs = %v", ev.Metadata[proto.MetadataHostAddrs])
	}

	ev = registeredEvtFacts(t, nc, "n1", nil, nil, registrationFacts{
		Roster:    func() (string, string) { return "", "waiting/missing" },
		HostAddrs: func() []string { return nil },
	})
	if _, ok := ev.Metadata[proto.MetadataClusterRoster]; ok {
		t.Error("an empty clusterRoster was sent")
	}
	if ev.Metadata[proto.MetadataSSHGuard] != "waiting/missing" {
		t.Errorf("sshGuard = %v", ev.Metadata[proto.MetadataSSHGuard])
	}
	if _, ok := ev.Metadata[proto.MetadataHostAddrs]; ok {
		t.Error("hostAddrs sent with no list")
	}

	ev = registeredEvtFacts(t, nc, "n1", nil, nil, registrationFacts{})
	for _, k := range []string{proto.MetadataClusterRoster, proto.MetadataSSHGuard, proto.MetadataHostAddrs} {
		if _, ok := ev.Metadata[k]; ok {
			t.Errorf("%s sent with no source", k)
		}
	}
}
