package alerts

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1289-31 (geekdojo/geekdojo-brain#1289; decision 2026-12-24): the
// new-operation alert is one persisted firing warning under the security
// source, which every alert reader sees (a persisted alert has no
// audience), with its labels, title and detail; the detail names each
// operation with what it allows and the built-in roles that have it, and
// no custom role or person; it clears on Ack and on Dismiss.
func TestRaiseOperationsAdded_TC1289_31(t *testing.T) {
	ctx := context.Background()
	svc, store := nodeKeyService(t)
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	reboot, metrics := view(t, "node.reboot"), view(t, "metrics.read")
	if err := svc.RaiseOperationsAdded(ctx, "v0.9.0", []authz.OperationView{metrics, reboot}, at); err != nil {
		t.Fatal(err)
	}
	rows, err := store.List(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	r := rows[0]
	want := map[string]string{"alertname": "OperationsAdded", "severity": "warning", "source": "security",
		"operations": itoa(metrics.No) + "," + itoa(reboot.No)}
	if len(r.Labels) != len(want) {
		t.Errorf("labels %v, want %v", r.Labels, want)
	}
	for k, v := range want {
		if r.Labels[k] != v {
			t.Errorf("label %s = %q, want %q", k, r.Labels[k], v)
		}
	}
	if r.Status != "firing" || r.Severity != proto.AlertWarn || toAlert(r).Source != proto.AlertSourceSecurity ||
		r.ID != OperationsAddedID(fingerprintFromLabels(r.Labels)) {
		t.Errorf("status %q severity %q source %q id %q", r.Status, r.Severity, toAlert(r).Source, r.ID)
	}
	if r.Title != "Rasputin v0.9.0 adds 2 operations that custom roles don't have." {
		t.Errorf("title %q", r.Title)
	}
	wantDetail := "Operation " + itoa(metrics.No) + ", metrics.read: " + metrics.Sentence + ". Built-in roles that have it: Administrator, Operator, Viewer. " +
		"Operation " + itoa(reboot.No) + ", node.reboot: " + reboot.Sentence + ". Built-in roles that have it: Administrator. " +
		"Custom roles don't get new operations. Add them to any role that should have them."
	if r.Detail != wantDetail {
		t.Errorf("detail %q\nwant   %q", r.Detail, wantDetail)
	}
	if strings.Contains(r.Detail, "r-") {
		t.Errorf("the detail names a custom role: %q", r.Detail)
	}
	if got := operationsAddedTitle("", 1); got != "This release of Rasputin adds 1 operation that custom roles don't have." {
		t.Errorf("one operation, no release: %q", got)
	}
	// The same operations again are the same row.
	if err := svc.RaiseOperationsAdded(ctx, "v0.9.0", []authz.OperationView{metrics, reboot}, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if rows, _ := store.List(ctx); len(rows) != 1 {
		t.Errorf("a repeated raise made %d rows", len(rows))
	}
	if _, err := svc.Ack(ctx, r.ID); err != nil {
		t.Errorf("Ack: %v", err)
	}
	if g, err := store.Get(ctx, r.ID); err != nil || g.AckedAt == nil {
		t.Errorf("after Ack: %+v, %v", g, err)
	}
	if err := svc.RaiseOperationsAdded(ctx, "v0.9.1", []authz.OperationView{reboot}, at); err != nil {
		t.Fatal(err)
	}
	rows, _ = store.List(ctx)
	for _, x := range rows {
		if x.ID != r.ID {
			if _, err := svc.Dismiss(ctx, x.ID); err != nil {
				t.Errorf("Dismiss: %v", err)
			}
			if g, err := store.Get(ctx, x.ID); err != nil || g.DismissedAt == nil {
				t.Errorf("after Dismiss: %+v, %v", g, err)
			}
		}
	}
	if err := (&Service{}).RaiseOperationsAdded(ctx, "v0.9.0", []authz.OperationView{reboot}, at); err != nil {
		t.Errorf("no store: %v", err)
	}
}

func view(t *testing.T, name string) authz.OperationView {
	t.Helper()
	for _, v := range authz.OperationList() {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("no operation %s", name)
	return authz.OperationView{}
}

func itoa(o authz.Operation) string { return strconv.Itoa(int(o)) }
