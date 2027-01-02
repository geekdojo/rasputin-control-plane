package main

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// forgetSpy records Forget in calls.
type forgetSpy struct{ calls *[]string }

func (f forgetSpy) Forget(node string) { *f.calls = append(*f.calls, "Forget("+node+")") }

// TC-1230-18 (the wiring half): a registration reaching the Recoverer calls
// the preloader's Forget for the node before cleanup.Recover, and returns
// Recover's answer. TC-1229-29 pins that newRunnerPoolService builds the
// Recoverer over forgetThenRecover(preloader, cleanup.Recover).
func TestForgetThenRecover_TC1230_18(t *testing.T) {
	var calls []string
	errRecover := errors.New("recover failed")
	recover := func(_ context.Context, node string) error {
		calls = append(calls, "Recover("+node+")")
		return errRecover
	}
	err := forgetThenRecover(forgetSpy{&calls}, recover)(context.Background(), "n1")
	if !errors.Is(err, errRecover) {
		t.Errorf("err = %v, want Recover's", err)
	}
	if want := []string{"Forget(n1)", "Recover(n1)"}; !slices.Equal(calls, want) {
		t.Errorf("calls %v, want %v", calls, want)
	}
}
