package setup

import (
	"context"
	"errors"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// TC-1285-16 (the setup half): DecideInstallReport reads
// setup.install_report. An operator, a viewer, no role and the zero
// Submitter are refused with ErrInstallReportNotPermitted and the stored
// value stays pending; an Administrator's decision is recorded.
func TestInstallReport_TC1285_16_Operation(t *testing.T) {
	f := newReportFixture(t)
	f.finish(t)
	for name, by := range map[string]authz.Submitter{
		"operator": authz.Person(authz.Subject{Sub: "o", Roles: []string{"operator"}}),
		"viewer":   authz.Person(authz.Subject{Sub: "v", Roles: []string{"viewer"}}),
		"no role":  authz.Person(authz.Subject{Sub: "n"}),
		"zero":     {},
	} {
		ok, err := f.svc.DecideInstallReport(context.Background(), by, decision(t, "report", "search"))
		if !errors.Is(err, ErrInstallReportNotPermitted) || ok {
			t.Errorf("%s: %v, %v; want ErrInstallReportNotPermitted", name, ok, err)
		}
		if v := f.value(t); v != "pending" {
			t.Fatalf("%s: stored %q, want pending (nothing written)", name, v)
		}
	}
	if !f.decide(t, admin("a"), "report", "search") || f.value(t) == "pending" {
		t.Errorf("the Administrator's decision was not recorded: %q", f.value(t))
	}
}
