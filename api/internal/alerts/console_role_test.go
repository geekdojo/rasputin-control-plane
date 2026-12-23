package alerts

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1286-23 (condition 5): the put-back alert is one persisted firing
// warning per role and time under the security source, with its exact
// labels, title and detail; it is not a rule alert, so a rule sync leaves
// it; it clears only on Ack or Dismiss; with no store it is a no-op.
func TestRaiseConsoleRoleRestored_TC1286_23(t *testing.T) {
	ctx := context.Background()
	svc, store := nodeKeyService(t)
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if err := svc.RaiseConsoleRoleRestored(ctx, "r-0123456789ab", "Helpers", at); err != nil {
		t.Fatal(err)
	}
	rows, err := store.List(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	r := rows[0]
	want := map[string]string{"alertname": "ConsoleRoleRestored", "severity": "warning", "source": "security",
		"roleId": "r-0123456789ab", "restoredAt": strconv.FormatInt(at.UnixMilli(), 10)}
	if len(r.Labels) != len(want) {
		t.Errorf("labels %v, want %v", r.Labels, want)
	}
	for k, v := range want {
		if r.Labels[k] != v {
			t.Errorf("label %s = %q, want %q", k, r.Labels[k], v)
		}
	}
	if r.Status != "firing" || r.Severity != proto.AlertWarn || toAlert(r).Source != proto.AlertSourceSecurity {
		t.Errorf("status %q severity %q source %q", r.Status, r.Severity, toAlert(r).Source)
	}
	if r.Title != "The role Helpers was missing from the sign-in service and was put back." {
		t.Errorf("title %q", r.Title)
	}
	if r.Detail != "The sign-in service removed it from everyone who held it when it went missing. Give Helpers back to the people and groups who should have it." {
		t.Errorf("detail %q", r.Detail)
	}
	if strings.HasPrefix(r.ID, RuleAlertIDPrefix) || r.ID != ConsoleRoleRestoredID(fingerprintFromLabels(r.Labels)) {
		t.Errorf("id %q", r.ID)
	}
	if err := svc.SyncRuleAlerts(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if g, err := store.Get(ctx, r.ID); err != nil || g.Status != "firing" {
		t.Errorf("after a rule sync: %+v %v", g, err)
	}
	// The same role and time is the same row; a later put-back is another.
	if err := svc.RaiseConsoleRoleRestored(ctx, "r-0123456789ab", "Helpers", at); err != nil {
		t.Fatal(err)
	}
	if rows, _ := store.List(ctx); len(rows) != 1 {
		t.Errorf("a second raise of the same put-back made %d rows", len(rows))
	}
	if err := svc.RaiseConsoleRoleRestored(ctx, "r-0123456789ab", "Helpers", at.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	rows, _ = store.List(ctx)
	if len(rows) != 2 {
		t.Fatalf("%d rows after a later put-back, want 2", len(rows))
	}
	if a, err := svc.Ack(ctx, r.ID); err != nil || a == nil {
		t.Errorf("Ack: %v", err)
	}
	other := rows[0]
	if other.ID == r.ID {
		other = rows[1]
	}
	if a, err := svc.Dismiss(ctx, other.ID); err != nil || a == nil {
		t.Errorf("Dismiss: %v", err)
	}
	if err := (&Service{}).RaiseConsoleRoleRestored(ctx, "r-0123456789ab", "Helpers", at); err != nil {
		t.Errorf("no store: %v", err)
	}
}
