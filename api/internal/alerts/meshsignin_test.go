package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1035-14 (the alerts half): List includes the SetMeshSignInAlerts
// source's warning, with List's ctx and the injected clock's now, and leaves
// it out while no source is set.
func TestList_MeshSignInAlertsHook(t *testing.T) {
	f := newFixture(t)
	f.markSetupComplete(t)
	fixed := time.Now().UTC().Truncate(time.Second)
	f.svc.SetNow(func() time.Time { return fixed })

	quiet, err := f.svc.List(f.ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if got := alertIDs(quiet); len(got) != 0 {
		t.Fatalf("List ids with no source = %v, want none", got)
	}

	type ctxKey struct{}
	ctx := context.WithValue(f.ctx, ctxKey{}, "list")
	var gotCtx context.Context
	var gotNow time.Time
	f.svc.SetMeshSignInAlerts(func(c context.Context, now time.Time) []proto.Alert {
		gotCtx, gotNow = c, now
		return []proto.Alert{{ID: "mesh-signin-paused", Severity: proto.AlertWarn, Source: proto.AlertSourceNode,
			Title: "Adding devices by signing in is paused until the private network's coordinator restarts.", Since: now}}
	})
	loud, err := f.svc.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if got := alertIDs(loud); len(got) != 1 || got[0] != "mesh-signin-paused" {
		t.Fatalf("List ids = %v, want mesh-signin-paused", got)
	}
	if gotCtx != ctx || !gotNow.Equal(fixed) {
		t.Fatalf("the source got ctx %v and now %v, want List's ctx and %v", gotCtx, gotNow, fixed)
	}
}
