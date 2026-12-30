package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1299-26 (the alerts half): List holds the SetSSHGuardAlerts source's
// alerts while the source gives them, and not once it stops or with none set.
func TestList_SSHGuardAlertsHook_TC1299_26(t *testing.T) {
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
	failed := true
	f.svc.SetSSHGuardAlerts(func(_ context.Context, now time.Time) []proto.Alert {
		if !failed {
			return nil
		}
		return []proto.Alert{{ID: "ssh-guard:c1", Severity: proto.AlertCrit, Source: proto.AlertSourceNode, Since: now}}
	})
	if got := list(); len(got) != 1 || got[0] != "ssh-guard:c1" {
		t.Errorf("failed: %v", got)
	}
	failed = false
	if got := list(); len(got) != 0 {
		t.Errorf("applied again: %v", got)
	}
}
