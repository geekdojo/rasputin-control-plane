package identitystate

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

const blankSentence = "Sign-in data is missing: the sign-in service's database started empty on a cluster that has accounts. Restore a backup."

// TC-1010-09: a replaced realm on an otherwise ready service is blank:
// both readinesses refuse and one critical identity:blank alert stands.
// While the reading is not ready the realm is not read.
func TestState_RealmReplaced_TC1010_09(t *testing.T) {
	x := newFixture(t)
	x.w.set(func(w *world) { w.realmReplaced = true })
	if got := x.state(t); got != Blank {
		t.Fatalf("state = %s, want blank", got)
	}
	var nr *NotReadyError
	if err := x.m.Ready(t.Context()); !errors.As(err, &nr) || nr.State != Blank {
		t.Errorf("Ready = %v, want NotReadyError{blank}", err)
	}
	if err := x.m.ServiceOnly().Ready(t.Context()); !errors.As(err, &nr) || nr.State != Blank {
		t.Errorf("ServiceOnly().Ready = %v, want NotReadyError{blank}", err)
	}
	a := x.m.Alerts(t.Context(), fixedNow)
	if len(a) != 1 || a[0].ID != "identity:blank" || a[0].Severity != proto.AlertCrit || a[0].Title != blankSentence {
		t.Errorf("alerts = %+v", a)
	}
	if got := x.w.realmCalls; len(got) == 0 || got[0] != kcActive.InvocationID {
		t.Errorf("RealmReplaced called with %v, want Keycloak's invocation", got)
	}
	for name, set := range map[string]func(w *world){
		"starting":      func(w *world) { w.units.KC = kcStartPost },
		"database down": func(w *world) { w.units.DB = Unit{ActiveState: "failed"} },
		"held":          func(w *world) { w.units.KC = kcInactive; w.startHold = StartHold{Refused: true, Reason: "x"} },
	} {
		t.Run(name, func(t *testing.T) {
			y := newFixture(t)
			y.w.set(func(w *world) { w.realmReplaced = true })
			y.w.set(set)
			if got := y.state(t); got == Blank || got == Ready {
				t.Fatalf("state = %s", got)
			}
			if len(y.w.realmCalls) != 0 {
				t.Errorf("RealmReplaced called on a reading that is not ready: %v", y.w.realmCalls)
			}
		})
	}
}

// TC-1010-10: a realm read that fails closes sign-in as realm-unchecked on
// every reading, without blocking the service-only readiness, and with one
// WARN per outage; a later match is ready again.
func TestState_RealmUnchecked_TC1010_10(t *testing.T) {
	const want = "Sign-in is closed because the control plane cannot check that its sign-in service still holds this cluster's sign-in data."
	x := newFixture(t)
	if got := x.state(t); got != Ready {
		t.Fatalf("state = %s, want ready", got)
	}
	x.w.set(func(w *world) { w.realmErr = errors.New("admin login refused"); w.realmCalls = nil })
	for i := range 2 {
		if got := x.state(t); got != RealmUnchecked {
			t.Fatalf("reading %d: state = %s, want realm-unchecked", i, got)
		}
		var nr *NotReadyError
		if err := x.m.Ready(t.Context()); !errors.As(err, &nr) || nr.State != RealmUnchecked {
			t.Errorf("Ready = %v", err)
		}
		a := x.m.Alerts(t.Context(), fixedNow)
		if len(a) != 1 || a[0].ID != "identity:realm-unchecked" || a[0].Severity != proto.AlertCrit || a[0].Title != want {
			t.Errorf("alerts = %+v", a)
		}
		if err := x.m.ServiceOnly().Ready(t.Context()); err != nil {
			t.Errorf("ServiceOnly().Ready = %v, want nil", err)
		}
	}
	if n := len(x.w.realmCalls); n != 8 {
		t.Errorf("RealmReplaced called %d time(s) over 8 readings: a result was cached", n)
	}
	if n := len(x.rec.Matching(slog.LevelWarn, "identity realm check could not finish")); n != 1 {
		t.Errorf("%d WARN(s), want 1", n)
	}
	x.w.set(func(w *world) { w.realmErr = nil })
	if got := x.state(t); got != Ready {
		t.Fatalf("after the read succeeds: state = %s", got)
	}
	if a := x.m.Alerts(t.Context(), fixedNow); len(a) != 0 {
		t.Errorf("alerts after recovery = %+v", a)
	}
}
