package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1042-08 (List half): with the RADIUS source set, its alert is in List's
// snapshot, and the source gets List's ctx and the injected clock's now.
func TestList_RadiusAlertsHook(t *testing.T) {
	f := newFixture(t)
	f.markSetupComplete(t)
	fixed := time.Now().UTC().Truncate(time.Second)
	f.svc.SetNow(func() time.Time { return fixed })
	type ctxKey struct{}
	ctx := context.WithValue(f.ctx, ctxKey{}, "list")
	var gotCtx context.Context
	var gotNow time.Time
	f.svc.SetRadiusAlerts(func(c context.Context, now time.Time) []proto.Alert {
		gotCtx, gotNow = c, now
		return []proto.Alert{{ID: "radius:not-running", Severity: proto.AlertCrit, Source: proto.AlertSourceSecurity,
			Title: "RADIUS is enabled but not running.", Since: now}}
	})
	got, err := f.svc.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if ids := alertIDs(got); len(ids) != 1 || ids[0] != "radius:not-running" {
		t.Fatalf("List ids = %v, want radius:not-running", ids)
	}
	if gotCtx != ctx || !gotNow.Equal(fixed) {
		t.Fatalf("the source got ctx %v and now %v, want List's ctx and %v", gotCtx, gotNow, fixed)
	}
}
