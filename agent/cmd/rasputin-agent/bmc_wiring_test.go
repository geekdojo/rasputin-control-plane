package main

import (
	"context"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1300-30: forwardTicks, driven with a test-owned tick channel and no
// wall clock. One tick gives one signal; three ticks with no reader leave
// one pending signal and every tick send completes; after a drain one more
// tick gives one more signal; a cancelled ctx makes it return without
// closing recheck. bmcRecheckInterval is the 60 s of EXCEPTIONS.md EX-5.
func TestForwardTicks_TC1300_30(t *testing.T) {
	if bmcRecheckInterval != 60*time.Second {
		t.Errorf("bmcRecheckInterval = %v, want the 60 s EX-5 records", bmcRecheckInterval)
	}
	ticks := make(chan time.Time) // unbuffered: a send completes only when the forwarder takes it
	recheck := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		forwardTicks(ctx, ticks, recheck)
		close(done)
	}()
	tick := func(i int) {
		t.Helper()
		select {
		case ticks <- time.Time{}:
		case <-time.After(10 * time.Second):
			t.Fatalf("tick %d: the forwarder blocked", i)
		}
	}
	// waitPending waits until recheck holds one signal: the forwarder sends
	// after it takes the tick, so the send may land a moment later.
	waitPending := func() {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for len(recheck) != 1 {
			if time.Now().After(deadline) {
				t.Fatal("no pending signal")
			}
			time.Sleep(time.Millisecond)
		}
	}

	// (1) One tick, one signal.
	tick(1)
	waitPending()
	<-recheck
	// (2) Three ticks with no reader: each send completes, one signal pends.
	for i := 1; i <= 3; i++ {
		tick(i)
	}
	// A fourth send completes only once the third tick's signal attempt is
	// done, so the count below is final.
	tick(4)
	if n := len(recheck); n != 1 {
		t.Errorf("%d pending signals after four ticks, want 1", n)
	}
	// (3) Drained, one more tick gives one more signal.
	<-recheck
	tick(5)
	waitPending()
	// (4) Cancel: it returns, and recheck is not closed.
	<-recheck
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("forwardTicks did not return on cancel")
	}
	select {
	case _, ok := <-recheck:
		if !ok {
			t.Error("recheck was closed")
		}
	default:
	}
}

// TC-1300-24 (and TC-1300-11's metadata half): an advertisement carrying
// EndpointAddrs puts them under proto.MetadataBMCEndpointAddrs; an
// advertisement without them (BitScope) and a nil advertisement carry no
// such key.
func TestPublishRegistered_BMCEndpointAddrs_TC1300_24(t *testing.T) {
	nc := testBus(t)
	ev := registeredEvt(t, nc, "tp-host", &bmc.Advertisement{Targets: []string{"n-a"}, EndpointAddrs: []string{"192.168.1.9", "fd00::9"}})
	got, ok := ev.Metadata[proto.MetadataBMCEndpointAddrs].([]any)
	if !ok || len(got) != 2 || got[0] != "192.168.1.9" || got[1] != "fd00::9" {
		t.Errorf("metadata %s = %v", proto.MetadataBMCEndpointAddrs, ev.Metadata[proto.MetadataBMCEndpointAddrs])
	}
	for name, adv := range map[string]*bmc.Advertisement{"bitscope": {Targets: []string{"n-a"}}, "nil": nil} {
		ev := registeredEvt(t, nc, "n-"+name, adv)
		if _, ok := ev.Metadata[proto.MetadataBMCEndpointAddrs]; ok {
			t.Errorf("%s advertisement: the key is present", name)
		}
	}
}
