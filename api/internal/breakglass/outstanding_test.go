package breakglass

import (
	"context"
	"testing"
	"time"
)

// TC-1052-14 (breakglass half): Outstanding reads true while a code is issued
// and not redeemed, false before, after a redemption and after an
// administrator's sign-in; it reads under the service's lock.
func TestOutstanding_TC_1052_14(t *testing.T) {
	r := newRig(t)
	if r.svc.Outstanding() {
		t.Fatal("outstanding before any code")
	}
	code := r.issue(t)
	if !r.svc.Outstanding() {
		t.Fatal("not outstanding after an issue")
	}
	if _, err := r.redeem(code, consoleOrigin, src); err != nil {
		t.Fatal(err)
	}
	if r.svc.Outstanding() {
		t.Error("outstanding after the redemption")
	}
	r.issue(t)
	r.svc.AdminSignedIn(context.Background())
	if r.svc.Outstanding() {
		t.Error("outstanding after an administrator signed in")
	}

	// Under the lock: a reader waits for whoever holds it.
	r.issue(t)
	r.svc.mu.Lock()
	got := make(chan bool, 1)
	go func() { got <- r.svc.Outstanding() }()
	select {
	case <-got:
		r.svc.mu.Unlock()
		t.Fatal("Outstanding returned while the service's lock was held")
	case <-time.After(50 * time.Millisecond):
	}
	r.svc.mu.Unlock()
	if !<-got {
		t.Error("not outstanding after the issue")
	}
}
