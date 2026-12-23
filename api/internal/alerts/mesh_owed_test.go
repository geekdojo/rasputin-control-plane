package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1036-14 (the alerts half): List holds the SetMeshOwedAlerts source's
// warning while the source gives it, and not once it stops or with none set.
func TestList_MeshOwedAlertsHook_TC1036_14(t *testing.T) {
	f := newFixture(t)
	f.markSetupComplete(t)
	list := func() []string {
		t.Helper()
		as, err := f.svc.List(f.ctx)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		return alertIDs(as)
	}
	if got := list(); len(got) != 0 {
		t.Fatalf("no source: %v", got)
	}
	owed := true
	f.svc.SetMeshOwedAlerts(func(_ context.Context, now time.Time) []proto.Alert {
		if !owed {
			return nil
		}
		return []proto.Alert{{ID: "mesh-device-expiry-owed", Severity: proto.AlertWarn, Source: proto.AlertSourceNode, Since: now}}
	})
	if got := list(); len(got) != 1 || got[0] != "mesh-device-expiry-owed" {
		t.Errorf("owed: %v", got)
	}
	owed = false
	if got := list(); len(got) != 0 {
		t.Errorf("no longer owed: %v", got)
	}
}
